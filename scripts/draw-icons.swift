import AppKit
import CoreGraphics
import UniformTypeIdentifiers

let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let icons = root.appendingPathComponent("src-tauri/icons")

func color(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat) -> CGColor {
    CGColor(red: red, green: green, blue: blue, alpha: 1)
}

func render(_ name: String, pixels: Int, drawing: (CGContext) -> Void) {
    let context = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
        bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    context.scaleBy(x: CGFloat(pixels) / 100, y: CGFloat(pixels) / 100)
    context.setLineJoin(.round)
    context.setLineCap(.round)
    drawing(context)
    let target = icons.appendingPathComponent(name)
    let destination = CGImageDestinationCreateWithURL(target as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(destination, context.makeImage()!, nil)
    precondition(CGImageDestinationFinalize(destination))
}

func arch(_ context: CGContext, stroke: CGColor, width: CGFloat) {
    context.setStrokeColor(stroke)
    context.setLineWidth(width)
    context.move(to: CGPoint(x: 27, y: 27))
    context.addLine(to: CGPoint(x: 27, y: 50))
    context.addQuadCurve(to: CGPoint(x: 50, y: 76), control: CGPoint(x: 27, y: 76))
    context.addQuadCurve(to: CGPoint(x: 73, y: 50), control: CGPoint(x: 73, y: 76))
    context.addLine(to: CGPoint(x: 73, y: 42))
    context.strokePath()
}

func route(_ context: CGContext, stroke: CGColor, width: CGFloat) {
    context.setStrokeColor(stroke)
    context.setLineWidth(width)
    context.move(to: CGPoint(x: 45, y: 27))
    context.addLine(to: CGPoint(x: 81, y: 27))
    context.move(to: CGPoint(x: 72, y: 35.5))
    context.addLine(to: CGPoint(x: 81, y: 27))
    context.addLine(to: CGPoint(x: 72, y: 18.5))
    context.strokePath()
}

let white = color(1, 1, 1)
let black = color(0, 0, 0)

for (name, size) in [("icon.png", 1024), ("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256)] {
    render(name, pixels: size) { context in
        context.setFillColor(color(0.038, 0.125, 0.29))
        context.addPath(CGPath(roundedRect: CGRect(x: 8, y: 8, width: 84, height: 84),
            cornerWidth: 20, cornerHeight: 20, transform: nil))
        context.fillPath()
        arch(context, stroke: white, width: 7)
        route(context, stroke: color(0.27, 0.69, 1), width: 6)
    }
}

for (file, state) in [("trayTemplate.png", 0), ("trayBusy.png", 1), ("trayConnected.png", 2)] {
    render(file, pixels: 38) { context in
        context.translateBy(x: -20, y: -9)
        context.scaleBy(x: 1.36, y: 1.28)
        arch(context, stroke: black, width: 6)
        if state == 2 {
            route(context, stroke: black, width: 7)
        } else {
            context.setStrokeColor(black)
            context.setLineWidth(4)
            context.setLineDash(phase: 0, lengths: state == 1 ? [4, 6] : [])
            context.move(to: CGPoint(x: 48, y: 28))
            context.addLine(to: CGPoint(x: 75, y: 28))
            context.strokePath()
        }
    }
}
