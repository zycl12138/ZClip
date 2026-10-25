import AppKit

/// 背景材质只参与绘制，不能抢占 Flutter 或原生按钮的命中。
private final class PassiveMaterialView: NSVisualEffectView {
    /// 背景不成为鼠标目标。
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

/// 调节通透度的主题色遮罩，同样不接收任何鼠标事件。
final class TranslucencyVeilView: NSView {
    /// 背景不成为鼠标目标。
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

/// 统一裁剪材质、正文和边框的透明窗口表面。
public final class WindowSurfaceView: NSView {
    /// 原生布局发生变化时通知容器。
    public var arrange: (() -> Void)?
    /// 系统主题变化时刷新已经解析的图层颜色。
    public var appearanceChanged: (() -> Void)?

    /// 与 Flutter 一致使用左上角坐标。
    public override var isFlipped: Bool { true }

    /// 圆角之外保持真正透明。
    public override var isOpaque: Bool { false }

    /// 初始化连续圆角，不改变系统窗口阴影。
    public override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        layer?.cornerRadius = 16
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true
    }

    /// 原生容器不从归档恢复。
    public required init?(coder: NSCoder) { fatalError("窗口表面需要显式初始化") }

    /// 跟随系统切换时同样更新不透明图层，避免保留旧主题颜色。
    public override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        appearanceChanged?()
    }

    /// 尺寸变化时只重排现有视图。
    public override func layout() { super.layout(); arrange?() }
}

/// 使用子控制器承载 Flutter，收起时隐藏内容而不拆卸引擎视图。
public final class WindowSurfaceController: NSViewController {
    private let content: NSViewController
    private let header: NSView?
    private let material = PassiveMaterialView()
    private let veil = TranslucencyVeilView()
    private let floating: Bool
    private var handle: NSView?
    private var frosted = true
    private var translucency = 100
    private var fullScreen = false
    private let liquidMask = CAShapeLayer()
    private let liquidRim = CAShapeLayer()

    /// 注入正文与可选原生顶部栏，测试可以使用普通内存视图。
    public init(content: NSViewController, header: NSView? = nil, floating: Bool = false) {
        self.content = content
        self.header = header
        self.floating = floating
        super.init(nibName: nil, bundle: nil)
    }

    /// 不从资源加载动态容器。
    public required init?(coder: NSCoder) { fatalError("窗口容器需要显式初始化") }

    /// 建立独立背景层及子控制器，保持 Flutter 的输入和无障碍关联。
    public override func loadView() {
        let root = WindowSurfaceView(frame: NSRect(x: 0, y: 0, width: 380, height: 510))
        view = root
        material.material = floating ? .hudWindow : .underWindowBackground
        material.blendingMode = .behindWindow
        material.state = .active
        material.setAccessibilityElement(false)
        root.addSubview(material)
        // 通透度遮罩位于材质之上、正文之下，跟随主题颜色但不接收点击。
        veil.wantsLayer = true
        veil.setAccessibilityElement(false)
        root.addSubview(veil)
        addChild(content)
        // Flutter 默认自动缩放会把隐藏正文压成把手尺寸，布局只能由容器负责。
        content.view.autoresizingMask = []
        root.addSubview(content.view)
        if let header { root.addSubview(header) }
        liquidRim.fillColor = NSColor.clear.cgColor
        liquidRim.opacity = 0
        liquidRim.lineWidth = 1
        root.layer?.addSublayer(liquidRim)
        root.arrange = { [weak self] in self?.arrange() }
        root.appearanceChanged = { [weak self] in self?.refreshBackground() }
    }

    /// 以系统可用内容区域避让原生标题栏，不写死系统控件偏移。
    public func arrange() {
        material.frame = view.bounds
        veil.frame = view.bounds
        view.layer?.cornerRadius = fullScreen ? 0 : (handle == nil ? 16 : min(view.bounds.width, view.bounds.height) / 2)
        if let handle { handle.frame = view.bounds; return }
        var area = view.bounds
        if let window = view.window, !floating {
            area = view.convert(window.contentLayoutRect, from: nil).intersection(view.bounds)
        }
        let top = header == nil ? CGFloat(0) : 44
        header?.frame = NSRect(x: area.minX, y: area.minY, width: area.width, height: top)
        let body = NSRect(x: area.minX, y: area.minY + top, width: area.width, height: max(0, area.height - top))
        if content.view.frame != body { content.view.frame = body }
        view.window?.invalidateShadow()
    }

    /// 材质、遮罩和正文共用一个外轮廓，背景自身永远不接收点击。
    /// 通透度 0-100：0 完全不透明并隐藏被遮挡的材质，100 保持系统材质最大通透效果。
    public func apply(frosted: Bool, appearance: NSAppearance?, translucency: Int = 100) {
        _ = view
        self.frosted = frosted
        self.translucency = min(100, max(0, translucency))
        view.appearance = appearance
        refreshBackground()
        arrange()
    }

    /// 显式主题和系统主题共用颜色解析，不修改用户保存的偏好。
    private func refreshBackground() {
        view.effectiveAppearance.performAsCurrentDrawingAppearance {
            let background = NSColor.windowBackgroundColor.cgColor
            // 材质关闭或 0% 通透时遮罩/背景完全遮挡，隐藏材质以减少无效渲染；100% 时遮罩不可见同样隐藏。
            let opaque = !self.frosted || self.translucency <= 0
            let transparent = self.translucency >= 100
            self.material.isHidden = opaque || self.handle != nil
            self.veil.isHidden = opaque || transparent || self.handle != nil
            self.veil.layer?.backgroundColor = background
            self.veil.layer?.opacity = Float(1.0 - Double(self.translucency) / 100.0)
            self.view.layer?.backgroundColor = self.frosted ? NSColor.clear.cgColor : background
        }
    }

    /// 收起只替换表面可见部分，正文保留原尺寸和所属窗口。
    public func setHandle(_ next: NSView?) {
        _ = view
        cancelPulse()
        handle?.removeFromSuperview()
        handle = next
        content.view.isHidden = next != nil
        header?.isHidden = next != nil
        refreshBackground()
        if let next { view.addSubview(next) }
        arrange()
    }

    /// 水滴接触只改变外轮廓，不缩放正文和按钮。
    public func pulse(edge: String, reduceMotion: Bool) {
        cancelPulse()
        if reduceMotion {
            let fade = CABasicAnimation(keyPath: "opacity")
            fade.fromValue = 0.7
            fade.toValue = 1
            fade.duration = 0.12
            material.layer?.add(fade, forKey: "dock")
        } else {
            let rest = LiquidDocking.shell(bounds: view.bounds, edge: edge, amount: 0)
            let joined = LiquidDocking.shell(bounds: view.bounds, edge: edge, amount: 1)
            let rebound = LiquidDocking.shell(bounds: view.bounds, edge: edge, amount: 0.18)
            liquidMask.frame = view.bounds
            liquidMask.path = rest
            liquidRim.frame = view.bounds
            liquidRim.path = rest
            view.effectiveAppearance.performAsCurrentDrawingAppearance {
                liquidRim.strokeColor = NSColor.labelColor.withAlphaComponent(0.32).cgColor
            }
            view.layer?.mask = liquidMask
            // 只改变裁剪外轮廓，子视图几何及文字栅格不参与缩放。
            for layer in [liquidMask, liquidRim] {
                let curve = CAKeyframeAnimation(keyPath: "path")
                curve.values = [rest, joined, rebound, rest]
                curve.keyTimes = [0, 0.54, 0.8, 1]
                curve.duration = 0.26
                layer.add(curve, forKey: "dock")
            }
            let highlight = CAKeyframeAnimation(keyPath: "opacity")
            highlight.values = [0, 0.8, 0.3, 0]
            highlight.keyTimes = [0, 0.54, 0.8, 1]
            highlight.duration = 0.26
            liquidRim.add(highlight, forKey: "highlight")
        }
    }

    /// 新拖动、关闭或屏幕变化立即撤销外壳动画。
    public func cancelPulse() {
        view.layer?.removeAnimation(forKey: "dock")
        material.layer?.removeAnimation(forKey: "dock")
        view.layer?.mask = nil
        liquidMask.removeAllAnimations()
        liquidRim.removeAllAnimations()
        liquidMask.path = nil
        liquidRim.path = nil
    }

    /// 全屏由系统管理方形边界，退出全屏恢复圆角。
    public func setFullScreen(_ value: Bool) { fullScreen = value; arrange() }
}
