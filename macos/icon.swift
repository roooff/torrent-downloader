import Cocoa

// Draws the icon: a white download arrow on a blue rounded square.
let size = 1024
let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)

let square = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
NSGradient(starting: NSColor(red: 0.02, green: 0.28, blue: 0.68, alpha: 1),
           ending: NSColor(red: 0.24, green: 0.66, blue: 1.0, alpha: 1))!.draw(in: square, angle: 90)

NSColor.white.setStroke()
let arrow = NSBezierPath()
arrow.lineWidth = 86
arrow.lineCapStyle = .round
arrow.lineJoinStyle = .round
arrow.move(to: NSPoint(x: 512, y: 746))
arrow.line(to: NSPoint(x: 512, y: 428))
arrow.move(to: NSPoint(x: 362, y: 560))
arrow.line(to: NSPoint(x: 512, y: 410))
arrow.line(to: NSPoint(x: 662, y: 560))
arrow.move(to: NSPoint(x: 318, y: 278))
arrow.line(to: NSPoint(x: 706, y: 278))
arrow.stroke()

try! bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
