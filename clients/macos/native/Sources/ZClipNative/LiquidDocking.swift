import AppKit
import QuartzCore

/// 水滴连接只包含背景几何，不读取正文或图片。
public enum LiquidDocking {
    /// 在窗口局部左上角坐标中生成外壳，接触颈部保持贴边而两侧肩部内收。
    public static func shell(bounds: CGRect, edge: String, amount: CGFloat) -> CGPath {
        let vertical = edge == "left" || edge == "right"
        let width = vertical ? bounds.width : bounds.height
        let height = vertical ? bounds.height : bounds.width
        let radius = min(16, min(width, height) / 2)
        let inset = min(12, min(width, height) * 0.04) * min(1, max(0, amount))
        let middle = height / 2
        let span = min(70, height * 0.2)
        let curve = radius * 0.55228475
        let path = CGMutablePath()
        path.move(to: CGPoint(x: inset + radius, y: 0))
        path.addLine(to: CGPoint(x: width - radius, y: 0))
        path.addCurve(to: CGPoint(x: width, y: radius),
            control1: CGPoint(x: width - radius + curve, y: 0), control2: CGPoint(x: width, y: radius - curve))
        path.addLine(to: CGPoint(x: width, y: height - radius))
        path.addCurve(to: CGPoint(x: width - radius, y: height),
            control1: CGPoint(x: width, y: height - radius + curve), control2: CGPoint(x: width - radius + curve, y: height))
        path.addLine(to: CGPoint(x: inset + radius, y: height))
        path.addCurve(to: CGPoint(x: inset, y: height - radius),
            control1: CGPoint(x: inset + radius - curve, y: height), control2: CGPoint(x: inset, y: height - radius + curve))
        path.addLine(to: CGPoint(x: inset, y: middle + span))
        path.addCurve(to: CGPoint(x: 0, y: middle + span * 0.4),
            control1: CGPoint(x: inset, y: middle + span * 0.55), control2: CGPoint(x: 0, y: middle + span * 0.66))
        path.addLine(to: CGPoint(x: 0, y: middle - span * 0.4))
        path.addCurve(to: CGPoint(x: inset, y: middle - span),
            control1: CGPoint(x: 0, y: middle - span * 0.66), control2: CGPoint(x: inset, y: middle - span * 0.55))
        path.addLine(to: CGPoint(x: inset, y: radius))
        path.addCurve(to: CGPoint(x: inset + radius, y: 0),
            control1: CGPoint(x: inset, y: radius - curve), control2: CGPoint(x: inset + radius - curve, y: 0))
        path.closeSubpath()
        var mapping: CGAffineTransform
        switch edge {
        case "right": mapping = CGAffineTransform(a: -1, b: 0, c: 0, d: 1, tx: bounds.maxX, ty: bounds.minY)
        case "top": mapping = CGAffineTransform(a: 0, b: 1, c: 1, d: 0, tx: bounds.minX, ty: bounds.minY)
        case "bottom": mapping = CGAffineTransform(a: 0, b: -1, c: 1, d: 0, tx: bounds.minX, ty: bounds.maxY)
        default: mapping = CGAffineTransform(translationX: bounds.minX, y: bounds.minY)
        }
        return path.copy(using: &mapping)!
    }

    /// 生成四边对称的平滑连接路径，使用屏幕的左下角坐标。
    public static func bridge(frame: CGRect, edge: String, work: CGRect) -> CGPath {
        let gap: CGFloat
        let transform: CGAffineTransform
        switch edge {
        case "right":
            gap = max(0, work.maxX - frame.maxX)
            transform = CGAffineTransform(a: -1, b: 0, c: 0, d: 1, tx: work.maxX, ty: frame.midY)
        case "top":
            gap = max(0, work.maxY - frame.maxY)
            transform = CGAffineTransform(a: 0, b: -1, c: 1, d: 0, tx: frame.midX, ty: work.maxY)
        case "bottom":
            gap = max(0, frame.minY - work.minY)
            transform = CGAffineTransform(a: 0, b: 1, c: 1, d: 0, tx: frame.midX, ty: work.minY)
        default:
            gap = max(0, frame.minX - work.minX)
            transform = CGAffineTransform(translationX: work.minX, y: frame.midY)
        }
        let reach = min(64, max(12, gap + 12))
        let middle = reach * 0.5
        let path = CGMutablePath()
        path.move(to: CGPoint(x: 0, y: -64))
        path.addCurve(to: CGPoint(x: middle, y: -22), control1: CGPoint(x: 0, y: -30),
            control2: CGPoint(x: middle * 0.4, y: -22))
        path.addCurve(to: CGPoint(x: reach, y: -50), control1: CGPoint(x: middle + middle * 0.6, y: -22),
            control2: CGPoint(x: reach, y: -30))
        path.addLine(to: CGPoint(x: reach, y: 50))
        path.addCurve(to: CGPoint(x: middle, y: 22), control1: CGPoint(x: reach, y: 30),
            control2: CGPoint(x: middle + middle * 0.6, y: 22))
        path.addCurve(to: CGPoint(x: 0, y: 64), control1: CGPoint(x: middle * 0.4, y: 22),
            control2: CGPoint(x: 0, y: 30))
        path.closeSubpath()
        var mapping = transform
        return path.copy(using: &mapping)!
    }
}

/// 非交互的装饰层，不能挡住窗口按钮或其他应用。
public final class LiquidDockingView: NSView {
    private let shape = CAShapeLayer()

    /// 为水滴连接建立独立背景层。
    public override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        layer?.addSublayer(shape)
        setAccessibilityElement(false)
    }

    /// 动态装饰不从资源恢复。
    public required init?(coder: NSCoder) { fatalError("水滴效果需要显式初始化") }

    /// 装饰层永远不接收点击。
    public override func hitTest(_ point: NSPoint) -> NSView? { nil }

    /// 将屏幕路径转换为局部路径，四边共用同一绘制逻辑。
    public func update(frame: CGRect, edge: String, work: CGRect, origin: CGPoint) {
        var mapping = CGAffineTransform(translationX: -origin.x, y: -origin.y)
        shape.path = LiquidDocking.bridge(frame: frame, edge: edge, work: work).copy(using: &mapping)
        effectiveAppearance.performAsCurrentDrawingAppearance {
            shape.fillColor = NSColor.windowBackgroundColor.withAlphaComponent(0.82).cgColor
            shape.strokeColor = NSColor.labelColor.withAlphaComponent(0.22).cgColor
        }
        shape.lineWidth = 0.7
    }

    /// 接触后外壳微小回弹，减少动态效果时仅淡入。
    public func settle(reduceMotion: Bool) {
        if reduceMotion {
            let fade = CABasicAnimation(keyPath: "opacity")
            fade.fromValue = 0.4
            fade.toValue = 1
            fade.duration = 0.12
            shape.add(fade, forKey: "settle")
        } else {
            let pulse = CAKeyframeAnimation(keyPath: "opacity")
            pulse.values = [0.45, 1, 0.65, 0]
            pulse.keyTimes = [0, 0.35, 0.7, 1]
            pulse.duration = 0.26
            shape.add(pulse, forKey: "settle")
        }
    }
    /// 新交互开始时撤销装饰层旧动画，避免预览继承旧透明度。
    public func cancel() { shape.removeAllAnimations(); layer?.removeAllAnimations() }

}
