//! Loopback HTTP/1.1 API server backed live by Android 17 `QuickAccessService`.
//!
//! Serves JSON + binary read/write/thumbnail endpoints (`/_api/health`, `/_api/stat`, `/_api/list`,
//! `/_api/read`, `/_api/thumb`, `/_api/create`, `/_api/write`, `/_api/delete`, `/_api/rename`,
//! `/_api/move`) for the native macOS `NSFileProviderReplicatedExtension` (`RelayFileProvider.appex`).

use crate::quickaccess::QuickAccessDocument;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};

/// RPC requests forwarded from the HTTP/FileProvider server to the active `DeviceLink` session.
pub enum QuickAccessRpc {
    GetDocument {
        path: String,
        reply: oneshot::Sender<Result<QuickAccessDocument, String>>,
    },
    GetChildDocuments {
        path: String,
        reply: oneshot::Sender<Result<Vec<QuickAccessDocument>, String>>,
    },
    OpenDocument {
        path: String,
        chunks: mpsc::Sender<Result<Vec<u8>, String>>,
    },
    GetThumbnail {
        path: String,
        width: u32,
        height: u32,
        reply: oneshot::Sender<Result<Vec<u8>, String>>,
    },
    CreateDocument {
        parent_path: String,
        display_name: String,
        mime_type: String,
        reply: oneshot::Sender<Result<QuickAccessDocument, String>>,
    },
    WriteDocument {
        path: String,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    DeleteDocument {
        path: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    RenameDocument {
        path: String,
        new_name: String,
        reply: oneshot::Sender<Result<QuickAccessDocument, String>>,
    },
    MoveDocument {
        path: String,
        dest_parent_path: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

#[derive(Clone)]
struct CachedEntries<T> {
    fetched_at: Instant,
    value: T,
}

#[derive(Default)]
struct DavCache {
    docs: HashMap<String, CachedEntries<QuickAccessDocument>>,
    children: HashMap<String, CachedEntries<Vec<QuickAccessDocument>>>,
}

const CACHE_TTL: Duration = Duration::from_secs(3);
const OPEN_DOC_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub struct QuickAccessClient {
    tx: mpsc::Sender<QuickAccessRpc>,
    connected: Arc<AtomicBool>,
    cache: Arc<Mutex<DavCache>>,
}

impl QuickAccessClient {
    pub fn new(tx: mpsc::Sender<QuickAccessRpc>, connected: Arc<AtomicBool>) -> Self {
        Self {
            tx,
            connected,
            cache: Arc::new(Mutex::new(DavCache::default())),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    async fn invalidate_cache(&self) {
        let mut cache = self.cache.lock().await;
        cache.docs.clear();
        cache.children.clear();
    }

    pub async fn get_document(&self, path: &str) -> Result<QuickAccessDocument, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        {
            let cache = self.cache.lock().await;
            if let Some(hit) = cache.docs.get(path) {
                if hit.fetched_at.elapsed() < CACHE_TTL {
                    return Ok(hit.value.clone());
                }
            }
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::GetDocument {
                path: path.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let doc = tokio::time::timeout(Duration::from_secs(6), rrx)
            .await
            .map_err(|_| "QuickAccess GetDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())??;
        let mut cache = self.cache.lock().await;
        cache.docs.insert(
            path.to_string(),
            CachedEntries {
                fetched_at: Instant::now(),
                value: doc.clone(),
            },
        );
        Ok(doc)
    }

    pub async fn get_child_documents(&self, path: &str) -> Result<Vec<QuickAccessDocument>, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        {
            let cache = self.cache.lock().await;
            if let Some(hit) = cache.children.get(path) {
                if hit.fetched_at.elapsed() < CACHE_TTL {
                    return Ok(hit.value.clone());
                }
            }
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::GetChildDocuments {
                path: path.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let list = tokio::time::timeout(Duration::from_secs(8), rrx)
            .await
            .map_err(|_| "QuickAccess GetChildDocuments timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())??;
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        for d in &list {
            if let Some(id) = &d.document_id {
                cache.docs.insert(
                    normalize_qa_path(id),
                    CachedEntries {
                        fetched_at: now,
                        value: d.clone(),
                    },
                );
            }
        }
        cache.children.insert(
            path.to_string(),
            CachedEntries {
                fetched_at: now,
                value: list.clone(),
            },
        );
        Ok(list)
    }

    pub async fn open_document_stream(
        &self,
        path: &str,
    ) -> Result<mpsc::Receiver<Result<Vec<u8>, String>>, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (ctx, crx) = mpsc::channel(256);
        self.tx
            .send(QuickAccessRpc::OpenDocument {
                path: path.to_string(),
                chunks: ctx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        Ok(crx)
    }

    pub async fn get_thumbnail(
        &self,
        path: &str,
        width: u32,
        height: u32,
    ) -> Result<Vec<u8>, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::GetThumbnail {
                path: path.to_string(),
                width,
                height,
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        tokio::time::timeout(Duration::from_secs(12), rrx)
            .await
            .map_err(|_| "QuickAccess GetThumbnail timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?
    }

    pub async fn create_document(
        &self,
        parent_path: &str,
        display_name: &str,
        mime_type: &str,
    ) -> Result<QuickAccessDocument, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::CreateDocument {
                parent_path: parent_path.to_string(),
                display_name: display_name.to_string(),
                mime_type: mime_type.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(10), rrx)
            .await
            .map_err(|_| "QuickAccess CreateDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?;
        if res.is_ok() {
            self.invalidate_cache().await;
        }
        res
    }

    pub async fn write_document(&self, path: &str, data: Vec<u8>) -> Result<(), String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::WriteDocument {
                path: path.to_string(),
                data,
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(60), rrx)
            .await
            .map_err(|_| "QuickAccess WriteDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?;
        if res.is_ok() {
            self.invalidate_cache().await;
        }
        res
    }

    pub async fn delete_document(&self, path: &str) -> Result<(), String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::DeleteDocument {
                path: path.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(10), rrx)
            .await
            .map_err(|_| "QuickAccess DeleteDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?;
        if res.is_ok() {
            self.invalidate_cache().await;
        }
        res
    }

    pub async fn rename_document(
        &self,
        path: &str,
        new_name: &str,
    ) -> Result<QuickAccessDocument, String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::RenameDocument {
                path: path.to_string(),
                new_name: new_name.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(10), rrx)
            .await
            .map_err(|_| "QuickAccess RenameDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?;
        if res.is_ok() {
            self.invalidate_cache().await;
        }
        res
    }

    pub async fn move_document(&self, path: &str, dest_parent_path: &str) -> Result<(), String> {
        if !self.is_connected() {
            return Err("DeviceLink not connected".to_string());
        }
        let (rtx, rrx) = oneshot::channel();
        self.tx
            .send(QuickAccessRpc::MoveDocument {
                path: path.to_string(),
                dest_parent_path: dest_parent_path.to_string(),
                reply: rtx,
            })
            .await
            .map_err(|_| "DeviceLink not connected".to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(10), rrx)
            .await
            .map_err(|_| "QuickAccess MoveDocument timeout".to_string())?
            .map_err(|_| "DeviceLink closed".to_string())?;
        if res.is_ok() {
            self.invalidate_cache().await;
        }
        res
    }
}

/// Bind and serve the loopback FileProvider HTTP API server until cancelled.
pub async fn serve_webdav(port: u16, client: QuickAccessClient) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("FileProvider API bind 127.0.0.1:{port} failed: {e}"))?;
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("FileProvider API accept error: {e}"))?;
        let c = client.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, c).await;
        });
    }
}

async fn handle_connection(stream: TcpStream, client: QuickAccessClient) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    loop {
        let mut req_line = String::new();
        let n = reader
            .read_line(&mut req_line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        let req_line = req_line.trim_end_matches(&['\r', '\n'][..]);
        if req_line.is_empty() {
            continue;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let raw_target = parts.next().unwrap_or("/");

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut hline = String::new();
            let hn = reader
                .read_line(&mut hline)
                .await
                .map_err(|e| e.to_string())?;
            if hn == 0 {
                break;
            }
            let hline = hline.trim_end_matches(&['\r', '\n'][..]);
            if hline.is_empty() {
                break;
            }
            if let Some((k, v)) = hline.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let (target_path, query_str) = raw_target
            .split_once('?')
            .map(|(p, q)| (p, Some(q)))
            .unwrap_or((raw_target, None));

        let mut req_body = Vec::new();
        if let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            let max_body = if target_path == "/_api/write" {
                128 * 1024 * 1024
            } else {
                2 * 1024 * 1024
            };
            if cl > 0 && cl <= max_body {
                req_body = vec![0u8; cl];
                reader
                    .read_exact(&mut req_body)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }

        let keep_alive = headers
            .get("connection")
            .map(|c| !c.eq_ignore_ascii_case("close"))
            .unwrap_or(true);
        let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
        let stream = reader.get_mut();

        // JSON/binary read+write API endpoints for native macOS FileProvider extension
        if !target_path.starts_with("/_api/") {
            write_simple(stream, "404 Not Found", conn_hdr).await?;
            stream.flush().await.map_err(|e| e.to_string())?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        let qa_path = query_str
            .and_then(|q| extract_query_param(q, "path"))
            .map(|p| normalize_qa_path(&percent_decode(&p)))
            .unwrap_or_else(|| "/".to_string());

        match (method, target_path) {
            ("GET", "/_api/health") => {
                let body = serde_json::json!({
                    "connected": client.is_connected()
                })
                .to_string();
                write_json(stream, "200 OK", &body, conn_hdr).await?;
            }
            ("GET", "/_api/stat") => match client.get_document(&qa_path).await {
                Ok(doc) => {
                    let body = serde_json::to_string(&doc).unwrap_or_else(|_| "{}".into());
                    write_json(stream, "200 OK", &body, conn_hdr).await?;
                }
                Err(e) if e.contains("not connected") || e.contains("timeout") => {
                    write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                }
                Err(_) => {
                    write_simple(stream, "404 Not Found", conn_hdr).await?;
                }
            },
            ("GET", "/_api/list") => match client.get_child_documents(&qa_path).await {
                Ok(list) => {
                    let body = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
                    write_json(stream, "200 OK", &body, conn_hdr).await?;
                }
                Err(e) if e.contains("not connected") || e.contains("timeout") => {
                    write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                }
                Err(_) => {
                    write_simple(stream, "404 Not Found", conn_hdr).await?;
                }
            },
            ("GET", "/_api/read") => match client.open_document_stream(&qa_path).await {
                Ok(rx) => {
                    let ok =
                        stream_chunked_document(stream, "application/octet-stream", conn_hdr, rx)
                            .await?;
                    if !ok {
                        return Ok(());
                    }
                }
                Err(_) => {
                    write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                }
            },
            ("GET", "/_api/thumb") => {
                let w = query_str
                    .and_then(|q| extract_query_param(q, "w"))
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(256)
                    .clamp(32, 512);
                let h = query_str
                    .and_then(|q| extract_query_param(q, "h"))
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(256)
                    .clamp(32, 512);
                match client.get_thumbnail(&qa_path, w, h).await {
                    Ok(bytes) if !bytes.is_empty() => {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\n\
                             Content-Type: image/webp\r\n\
                             Content-Length: {}\r\n\
                             Connection: {conn_hdr}\r\n\r\n",
                            bytes.len()
                        );
                        stream
                            .write_all(resp.as_bytes())
                            .await
                            .map_err(|e| e.to_string())?;
                        stream
                            .write_all(&bytes)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(_) => {
                        write_simple(stream, "204 No Content", conn_hdr).await?;
                    }
                    Err(e) if e.contains("not connected") || e.contains("timeout") => {
                        write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                    }
                    Err(_) => {
                        write_simple(stream, "404 Not Found", conn_hdr).await?;
                    }
                }
            }
            ("POST", "/_api/create") => {
                let parent = query_str
                    .and_then(|q| extract_query_param(q, "parent"))
                    .map(|p| normalize_qa_path(&percent_decode(&p)))
                    .unwrap_or_else(|| "/".to_string());
                let name = query_str
                    .and_then(|q| extract_query_param(q, "name"))
                    .map(|n| percent_decode(&n))
                    .unwrap_or_default();
                let mime = query_str
                    .and_then(|q| extract_query_param(q, "mime"))
                    .map(|m| percent_decode(&m))
                    .unwrap_or_else(|| "application/octet-stream".to_string());
                if name.is_empty() {
                    write_simple(stream, "400 Bad Request", conn_hdr).await?;
                } else {
                    match client.create_document(&parent, &name, &mime).await {
                        Ok(doc) => {
                            let body =
                                serde_json::to_string(&doc).unwrap_or_else(|_| "{}".into());
                            write_json(stream, "200 OK", &body, conn_hdr).await?;
                        }
                        Err(e) if e.contains("not connected") || e.contains("timeout") => {
                            write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                        }
                        Err(e) => {
                            let body = serde_json::json!({ "error": e }).to_string();
                            write_json(stream, "500 Internal Server Error", &body, conn_hdr)
                                .await?;
                        }
                    }
                }
            }
            ("PUT", "/_api/write") | ("POST", "/_api/write") => {
                match client.write_document(&qa_path, req_body).await {
                    Ok(()) => {
                        write_json(stream, "200 OK", r#"{"ok":true}"#, conn_hdr).await?;
                    }
                    Err(e) if e.contains("not connected") || e.contains("timeout") => {
                        write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                    }
                    Err(e) => {
                        let body = serde_json::json!({ "error": e }).to_string();
                        write_json(stream, "500 Internal Server Error", &body, conn_hdr).await?;
                    }
                }
            }
            ("POST", "/_api/delete") | ("DELETE", "/_api/delete") => {
                match client.delete_document(&qa_path).await {
                    Ok(()) => {
                        write_json(stream, "200 OK", r#"{"ok":true}"#, conn_hdr).await?;
                    }
                    Err(e) if e.contains("not connected") || e.contains("timeout") => {
                        write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                    }
                    Err(e) => {
                        let body = serde_json::json!({ "error": e }).to_string();
                        write_json(stream, "500 Internal Server Error", &body, conn_hdr).await?;
                    }
                }
            }
            ("POST", "/_api/rename") => {
                let new_name = query_str
                    .and_then(|q| extract_query_param(q, "name"))
                    .map(|n| percent_decode(&n))
                    .unwrap_or_default();
                if new_name.is_empty() {
                    write_simple(stream, "400 Bad Request", conn_hdr).await?;
                } else {
                    match client.rename_document(&qa_path, &new_name).await {
                        Ok(doc) => {
                            let body =
                                serde_json::to_string(&doc).unwrap_or_else(|_| "{}".into());
                            write_json(stream, "200 OK", &body, conn_hdr).await?;
                        }
                        Err(e) if e.contains("not connected") || e.contains("timeout") => {
                            write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                        }
                        Err(e) => {
                            let body = serde_json::json!({ "error": e }).to_string();
                            write_json(stream, "500 Internal Server Error", &body, conn_hdr)
                                .await?;
                        }
                    }
                }
            }
            ("POST", "/_api/move") => {
                let dest = query_str
                    .and_then(|q| extract_query_param(q, "dest"))
                    .map(|d| normalize_qa_path(&percent_decode(&d)))
                    .unwrap_or_else(|| "/".to_string());
                match client.move_document(&qa_path, &dest).await {
                    Ok(()) => {
                        write_json(stream, "200 OK", r#"{"ok":true}"#, conn_hdr).await?;
                    }
                    Err(e) if e.contains("not connected") || e.contains("timeout") => {
                        write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
                    }
                    Err(e) => {
                        let body = serde_json::json!({ "error": e }).to_string();
                        write_json(stream, "500 Internal Server Error", &body, conn_hdr).await?;
                    }
                }
            }
            _ => {
                write_simple(stream, "404 Not Found", conn_hdr).await?;
            }
        }

        stream.flush().await.map_err(|e| e.to_string())?;
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let hdr = format!("{:x}\r\n", data.len());
    stream
        .write_all(hdr.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(data).await.map_err(|e| e.to_string())?;
    stream.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

/// Stream a QuickAccess `OpenDocument` channel as HTTP/1.1 `Transfer-Encoding: chunked`.
/// Returns `Ok(true)` if the connection remains usable for keep-alive, or `Ok(false)` when
/// the socket must be closed (either because a streamed response used `Connection: close`
/// or because a mid-stream failure aborted before the terminal `0\r\n\r\n` chunk).
async fn stream_chunked_document(
    stream: &mut TcpStream,
    mime: &str,
    conn_hdr: &str,
    mut rx: mpsc::Receiver<Result<Vec<u8>, String>>,
) -> Result<bool, String> {
    // Wait for first chunk (or immediate EOF for empty files) before committing to 200 OK.
    let first = match tokio::time::timeout(OPEN_DOC_IDLE_TIMEOUT, rx.recv()).await {
        Ok(Some(Ok(chunk))) => Some(chunk),
        Ok(Some(Err(e))) => {
            if e.contains("not connected") || e.contains("timeout") || e.contains("disconnected") {
                write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
            } else {
                write_simple(stream, "404 Not Found", conn_hdr).await?;
            }
            return Ok(true);
        }
        Ok(None) => None,
        Err(_) => {
            write_simple(stream, "503 Service Unavailable", conn_hdr).await?;
            return Ok(true);
        }
    };

    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {mime}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    if let Some(chunk) = first {
        write_http_chunk(stream, &chunk).await?;
        loop {
            match tokio::time::timeout(OPEN_DOC_IDLE_TIMEOUT, rx.recv()).await {
                Ok(Some(Ok(c))) => write_http_chunk(stream, &c).await?,
                Ok(Some(Err(_))) | Err(_) => {
                    // Abort without writing the terminal 0-length chunk so HTTP clients
                    // treat the truncated stream as an error instead of saving partial data.
                    return Ok(false);
                }
                Ok(None) => break,
            }
        }
    }

    stream
        .write_all(b"0\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(false)
}

async fn write_simple(stream: &mut TcpStream, status: &str, conn_hdr: &str) -> Result<(), String> {
    let resp =
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n");
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

async fn write_json(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    conn_hdr: &str,
) -> Result<(), String> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(body.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn normalize_qa_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.is_empty() {
        "/".to_string()
    } else if without_trailing.starts_with('/') {
        without_trailing.to_string()
    } else {
        format!("/{without_trailing}")
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_path_and_query_parsing() {
        assert_eq!(normalize_qa_path("/DCIM/Camera/"), "/DCIM/Camera");
        assert_eq!(normalize_qa_path("/"), "/");
        assert_eq!(percent_decode("/My%20File%20%281%29.jpg"), "/My File (1).jpg");
        assert_eq!(
            extract_query_param("path=%2FDCIM&x=1", "path"),
            Some("%2FDCIM".to_string())
        );
    }

    #[tokio::test]
    async fn webdav_chunked_stream_completes_and_aborts_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1) Multi-chunk success
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (tx, rx) = mpsc::channel(4);
            tx.send(Ok(b"hello ".to_vec())).await.unwrap();
            tx.send(Ok(b"world!".to_vec())).await.unwrap();
            drop(tx);
            let keep_alive = stream_chunked_document(&mut s, "application/octet-stream", "keep-alive", rx)
                .await
                .unwrap();
            assert!(!keep_alive);
            drop(s);

            // 2) Mid-stream error omits terminal 0-length chunk
            let (mut s2, _) = listener.accept().await.unwrap();
            let (tx2, rx2) = mpsc::channel(4);
            tx2.send(Ok(b"partial".to_vec())).await.unwrap();
            tx2.send(Err("disconnected".into())).await.unwrap();
            drop(tx2);
            let keep_alive2 = stream_chunked_document(&mut s2, "application/octet-stream", "keep-alive", rx2)
                .await
                .unwrap();
            assert!(!keep_alive2);
            drop(s2);
        });

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let mut resp1 = Vec::new();
        c1.read_to_end(&mut resp1).await.unwrap();
        let text1 = String::from_utf8(resp1).unwrap();
        assert!(text1.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text1.contains("Transfer-Encoding: chunked\r\n"));
        assert!(text1.ends_with("6\r\nhello \r\n6\r\nworld!\r\n0\r\n\r\n"));

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let mut resp2 = Vec::new();
        c2.read_to_end(&mut resp2).await.unwrap();
        let text2 = String::from_utf8(resp2).unwrap();
        assert!(text2.contains("7\r\npartial\r\n"));
        assert!(!text2.ends_with("0\r\n\r\n"));

        srv.await.unwrap();
    }
}
