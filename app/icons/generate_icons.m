#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>

static NSBezierPath *macOSSquirclePath(NSRect r, CGFloat cornerRadius) {
    // Smooth continuous-style rounded rect matching macOS Big Sur+ icon silhouette
    return [NSBezierPath bezierPathWithRoundedRect:r xRadius:cornerRadius yRadius:cornerRadius];
}

static NSImage *renderIconVariant(NSString *symbolName,
                                  NSFontWeight symWeight,
                                  CGFloat symPointSize,
                                  NSColor *topColor,
                                  NSColor *bottomColor,
                                  NSColor *glowColor,
                                  NSColor *symbolColor,
                                  NSColor *borderColor,
                                  BOOL darkTheme) {
    CGFloat canvas = 1024.0;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:(NSInteger)canvas
                      pixelsHigh:(NSInteger)canvas
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    rep.size = NSMakeSize(canvas, canvas);

    NSGraphicsContext *ctx = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
    [NSGraphicsContext saveGraphicsState];
    [NSGraphicsContext setCurrentContext:ctx];
    ctx.imageInterpolation = NSImageInterpolationHigh;

    // macOS HIG standard icon grid: 824x824 squircle centered in 1024x1024 canvas
    CGFloat inset = 100.0;
    NSRect iconRect = NSMakeRect(inset, inset, canvas - inset * 2.0, canvas - inset * 2.0);
    CGFloat radius = 185.0;
    NSBezierPath *squircle = macOSSquirclePath(iconRect, radius);

    // Outer macOS icon drop shadow
    [NSGraphicsContext saveGraphicsState];
    NSShadow *outerShadow = [[NSShadow alloc] init];
    outerShadow.shadowColor = [NSColor colorWithCalibratedWhite:0.0 alpha:darkTheme ? 0.42 : 0.28];
    outerShadow.shadowOffset = NSMakeSize(0, -18);
    outerShadow.shadowBlurRadius = 32;
    [outerShadow set];
    [bottomColor setFill];
    [squircle fill];
    [NSGraphicsContext restoreGraphicsState];

    // Clip to squircle for gradient, ambient glow, inner bevel, and symbol
    [NSGraphicsContext saveGraphicsState];
    [squircle addClip];

    // Background vertical gradient
    NSGradient *bgGrad = [[NSGradient alloc] initWithStartingColor:topColor endingColor:bottomColor];
    [bgGrad drawInRect:iconRect angle:-90.0];

    // Subtle top-center radial glow for depth
    if (glowColor) {
        NSGradient *glow = [[NSGradient alloc]
            initWithStartingColor:glowColor
                      endingColor:[glowColor colorWithAlphaComponent:0.0]];
        NSPoint center = NSMakePoint(NSMidX(iconRect), NSMaxY(iconRect) - 160.0);
        [glow drawFromCenter:center
                      radius:0.0
                    toCenter:center
                      radius:540.0
                     options:0];
    }

    // Subtle top glass sheen
    NSGradient *sheen = [[NSGradient alloc]
        initWithStartingColor:[NSColor colorWithCalibratedWhite:1.0 alpha:darkTheme ? 0.12 : 0.35]
                  endingColor:[NSColor colorWithCalibratedWhite:1.0 alpha:0.0]];
    [sheen drawInRect:NSMakeRect(NSMinX(iconRect), NSMidY(iconRect), NSWidth(iconRect), NSHeight(iconRect) * 0.5)
                angle:-90.0];

    // Inner rim highlight stroke
    NSRect innerRect = NSInsetRect(iconRect, 3.0, 3.0);
    NSBezierPath *innerPath = macOSSquirclePath(innerRect, radius - 3.0);
    innerPath.lineWidth = 6.0;
    [borderColor setStroke];
    [innerPath stroke];

    // SF Symbol centered cleanly
    NSImage *sym = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:nil];
    NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration
        configurationWithPointSize:symPointSize
                            weight:symWeight
                             scale:NSImageSymbolScaleLarge];
    sym = [sym imageWithSymbolConfiguration:cfg];

    // Tint symbol onto a crisp transparent bitmap so NSShadow renders cleanly on it
    NSSize symSz = sym.size;
    CGFloat maxDim = 490.0;
    CGFloat scale = MIN(maxDim / MAX(symSz.width, 1.0), maxDim / MAX(symSz.height, 1.0));
    NSSize drawSz = NSMakeSize(round(symSz.width * scale), round(symSz.height * scale));
    NSRect drawRect = NSMakeRect(
        round(NSMidX(iconRect) - drawSz.width * 0.5),
        round(NSMidY(iconRect) - drawSz.height * 0.5),
        drawSz.width,
        drawSz.height
    );

    NSImage *tinted = [NSImage imageWithSize:drawSz flipped:NO drawingHandler:^BOOL(NSRect dst) {
        [sym drawInRect:dst fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
        [symbolColor set];
        NSRectFillUsingOperation(dst, NSCompositingOperationSourceAtop);
        return YES;
    }];

    [NSGraphicsContext saveGraphicsState];
    NSShadow *symShadow = [[NSShadow alloc] init];
    symShadow.shadowColor = [NSColor colorWithCalibratedWhite:0.0 alpha:darkTheme ? 0.38 : 0.14];
    symShadow.shadowOffset = NSMakeSize(0, -10);
    symShadow.shadowBlurRadius = 22;
    [symShadow set];
    [tinted drawInRect:drawRect fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    [NSGraphicsContext restoreGraphicsState];

    [NSGraphicsContext restoreGraphicsState]; // unclip
    [NSGraphicsContext restoreGraphicsState];

    NSImage *out = [[NSImage alloc] initWithSize:NSMakeSize(canvas, canvas)];
    [out addRepresentation:rep];
    return out;
}

static void savePNG(NSImage *img, NSString *path) {
    NSBitmapImageRep *rep = (NSBitmapImageRep *)img.representations.firstObject;
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:path atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *outDir = (argc >= 2) ? @(argv[1]) : @".";
        [[NSFileManager defaultManager] createDirectoryAtPath:outDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];

        // 1. Minimalist Status Bar Phone - Obsidian Dark
        NSImage *v1 = renderIconVariant(
            @"iphone",
            NSFontWeightRegular,
            340.0,
            [NSColor colorWithSRGBRed:0.17 green:0.19 blue:0.24 alpha:1.0],
            [NSColor colorWithSRGBRed:0.07 green:0.08 blue:0.11 alpha:1.0],
            [NSColor colorWithSRGBRed:0.42 green:0.56 blue:0.95 alpha:0.20],
            [NSColor colorWithCalibratedWhite:0.98 alpha:1.0],
            [NSColor colorWithCalibratedWhite:1.0 alpha:0.14],
            YES
        );
        savePNG(v1, [outDir stringByAppendingPathComponent:@"variant_1_obsidian.png"]);

        // 2. Minimalist Status Bar Phone - Porcelain Light
        NSImage *v2 = renderIconVariant(
            @"iphone",
            NSFontWeightRegular,
            340.0,
            [NSColor colorWithSRGBRed:0.99 green:0.99 blue:1.00 alpha:1.0],
            [NSColor colorWithSRGBRed:0.89 green:0.91 blue:0.95 alpha:1.0],
            [NSColor colorWithSRGBRed:1.00 green:1.00 blue:1.00 alpha:0.65],
            [NSColor colorWithSRGBRed:0.12 green:0.14 blue:0.18 alpha:1.0],
            [NSColor colorWithCalibratedWhite:0.0 alpha:0.08],
            NO
        );
        savePNG(v2, [outDir stringByAppendingPathComponent:@"variant_2_porcelain.png"]);

        // 3. Status Bar Phone - macOS Cobalt Blue
        NSImage *v3 = renderIconVariant(
            @"iphone",
            NSFontWeightMedium,
            340.0,
            [NSColor colorWithSRGBRed:0.25 green:0.54 blue:0.99 alpha:1.0],
            [NSColor colorWithSRGBRed:0.10 green:0.30 blue:0.84 alpha:1.0],
            [NSColor colorWithSRGBRed:0.55 green:0.82 blue:1.00 alpha:0.35],
            [NSColor colorWithCalibratedWhite:1.0 alpha:1.0],
            [NSColor colorWithCalibratedWhite:1.0 alpha:0.24],
            YES
        );
        savePNG(v3, [outDir stringByAppendingPathComponent:@"variant_3_cobalt.png"]);

        // 4. Live Wireless Relay - Phone + Radiowaves (Deep Teal / Emerald)
        NSImage *v4 = renderIconVariant(
            @"iphone.radiowaves.left.and.right",
            NSFontWeightMedium,
            275.0,
            [NSColor colorWithSRGBRed:0.09 green:0.24 blue:0.29 alpha:1.0],
            [NSColor colorWithSRGBRed:0.04 green:0.11 blue:0.15 alpha:1.0],
            [NSColor colorWithSRGBRed:0.16 green:0.85 blue:0.68 alpha:0.28],
            [NSColor colorWithSRGBRed:0.88 green:0.99 blue:0.96 alpha:1.0],
            [NSColor colorWithSRGBRed:0.30 green:0.92 blue:0.78 alpha:0.22],
            YES
        );
        savePNG(v4, [outDir stringByAppendingPathComponent:@"variant_4_signal.png"]);

        // 5. Mac + Phone Continuity Bridge - Midnight Indigo
        NSImage *v5 = renderIconVariant(
            @"laptopcomputer.and.iphone",
            NSFontWeightRegular,
            250.0,
            [NSColor colorWithSRGBRed:0.22 green:0.20 blue:0.46 alpha:1.0],
            [NSColor colorWithSRGBRed:0.09 green:0.09 blue:0.20 alpha:1.0],
            [NSColor colorWithSRGBRed:0.58 green:0.46 blue:1.00 alpha:0.30],
            [NSColor colorWithSRGBRed:0.96 green:0.97 blue:1.00 alpha:1.0],
            [NSColor colorWithCalibratedWhite:1.0 alpha:0.18],
            YES
        );
        savePNG(v5, [outDir stringByAppendingPathComponent:@"variant_5_bridge.png"]);

        // Render clean 5-up comparison sheet (1600 x 460)
        NSArray<NSImage *> *imgs = @[v1, v2, v3, v4, v5];
        NSArray<NSString *> *titles = @[
            @"1 · Obsidian",
            @"2 · Porcelain",
            @"3 · Cobalt",
            @"4 · Signal",
            @"5 · Bridge"
        ];
        NSArray<NSString *> *subs = @[
            @"Status bar glyph · dark",
            @"Status bar glyph · light",
            @"Status bar glyph · blue",
            @"Phone + wireless waves",
            @"Mac + phone continuity"
        ];

        CGFloat W = 1560.0, H = 430.0;
        NSBitmapImageRep *sheetRep = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL
                          pixelsWide:(NSInteger)W
                          pixelsHigh:(NSInteger)H
                       bitsPerSample:8
                     samplesPerPixel:4
                            hasAlpha:YES
                            isPlanar:NO
                      colorSpaceName:NSCalibratedRGBColorSpace
                         bytesPerRow:0
                        bitsPerPixel:0];
        sheetRep.size = NSMakeSize(W, H);
        NSGraphicsContext *sctx = [NSGraphicsContext graphicsContextWithBitmapImageRep:sheetRep];
        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext setCurrentContext:sctx];
        sctx.imageInterpolation = NSImageInterpolationHigh;

        // Clean neutral dark-slate backdrop
        NSGradient *bg = [[NSGradient alloc]
            initWithStartingColor:[NSColor colorWithSRGBRed:0.12 green:0.13 blue:0.16 alpha:1.0]
                      endingColor:[NSColor colorWithSRGBRed:0.08 green:0.09 blue:0.11 alpha:1.0]];
        [bg drawInRect:NSMakeRect(0, 0, W, H) angle:-90.0];

        CGFloat padX = 40.0;
        CGFloat colW = (W - padX * 2.0) / 5.0;
        CGFloat iconSize = 250.0;

        for (NSUInteger i = 0; i < 5; i++) {
            CGFloat cx = padX + colW * i + colW * 0.5;
            NSRect ir = NSMakeRect(round(cx - iconSize * 0.5), 125.0, iconSize, iconSize);
            [imgs[i] drawInRect:ir fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];

            NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
            ps.alignment = NSTextAlignmentCenter;

            NSDictionary *tAttr = @{
                NSFontAttributeName: [NSFont systemFontOfSize:22 weight:NSFontWeightSemibold],
                NSForegroundColorAttributeName: [NSColor colorWithCalibratedWhite:0.96 alpha:1.0],
                NSParagraphStyleAttributeName: ps
            };
            [titles[i] drawInRect:NSMakeRect(padX + colW * i, 78.0, colW, 32.0) withAttributes:tAttr];

            NSDictionary *sAttr = @{
                NSFontAttributeName: [NSFont systemFontOfSize:15 weight:NSFontWeightRegular],
                NSForegroundColorAttributeName: [NSColor colorWithCalibratedWhite:0.65 alpha:1.0],
                NSParagraphStyleAttributeName: ps
            };
            [subs[i] drawInRect:NSMakeRect(padX + colW * i, 48.0, colW, 24.0) withAttributes:sAttr];
        }

        [NSGraphicsContext restoreGraphicsState];
        NSData *sheetPng = [sheetRep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        [sheetPng writeToFile:[outDir stringByAppendingPathComponent:@"preview_sheet.png"] atomically:YES];
    }
    return 0;
}
