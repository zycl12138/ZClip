import AppKit

/// 系统帮助标签材质：浅深外观使用同主题表面，细边框不影响正文尺寸。
private final class HelpTagSurface: NSVisualEffectView {
    /// 使用系统 tooltip 材质，透明度与辅助外观回退由 AppKit 管理。
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        material = .toolTip
        blendingMode = .behindWindow
        state = .active
        wantsLayer = true
        layer?.cornerRadius = 6
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true
        layer?.borderWidth = 0.5
        setAccessibilityElement(false)
        refreshBorder()
    }

    /// 提示表面始终由代码建立。
    required init?(coder: NSCoder) { fatalError("提示表面需要显式初始化") }

    /// 系统主题变化时重新解析动态边框颜色。
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        refreshBorder()
    }

    /// 将动态语义颜色解析在当前表面外观中，避免保留反向主题颜色。
    private func refreshBorder() {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.borderColor = NSColor.labelColor.withAlphaComponent(0.16).cgColor
        }
    }
}

/// 无状态定位计算：按锚点矩形和期望偏移求出工作区内的提示位置（屏幕左下原点坐标）。
public enum HintPlacement {
    /// 鼠标锚点：向右偏移 12、视觉向下 18，空间不足时翻转并保留 8 边距。
    public static func pointer(anchor: CGPoint, size: CGSize, work: CGRect) -> CGRect {
        let offset = CGSize(width: 12, height: 18)
        var origin = CGPoint(x: anchor.x + offset.width, y: anchor.y - offset.height - size.height)
        if origin.x + size.width > work.maxX - 8 { origin.x = anchor.x - offset.width - size.width }
        if origin.y < work.minY + 8 { origin.y = anchor.y + offset.height }
        origin.x = min(max(origin.x, work.minX + 8), max(work.minX + 8, work.maxX - 8 - size.width))
        origin.y = min(max(origin.y, work.minY + 8), max(work.minY + 8, work.maxY - 8 - size.height))
        return CGRect(origin: origin, size: size)
    }
}

/// 全应用复用的被动提示面板：不接收鼠标、不取得焦点，不改变浮窗失焦规则。
public final class PassiveHintPanel: NSPanel {
    private let label = NSTextField(wrappingLabelWithString: "")

    /// 建立圆角提示层，始终忽略所有鼠标事件。
    public init() {
        super.init(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                   backing: .buffered, defer: false)
        level = .statusBar
        ignoresMouseEvents = true
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        isReleasedWhenClosed = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        setAccessibilityElement(false)
        let container = HelpTagSurface(frame: .zero)
        label.font = .systemFont(ofSize: 12)
        label.textColor = .labelColor
        label.backgroundColor = .clear
        label.isBezeled = false
        label.drawsBackground = false
        label.setAccessibilityElement(false)
        container.addSubview(label)
        contentView = container
    }

    /// 不从界面资源恢复。
    public required init?(coder: NSCoder) { fatalError("提示面板需要显式初始化") }

    /// 提示面板不能成为键或主窗口。
    override public var canBecomeKey: Bool { false }
    override public var canBecomeMain: Bool { false }

    /// 按文字内容计算面板尺寸并显示在目标位置（屏幕坐标）。
    public func present(_ text: String, at screenRect: CGRect) {
        layout(text)
        let work = (NSScreen.screens.first(where: { $0.visibleFrame.intersects(screenRect) }) ?? NSScreen.main)?.visibleFrame ?? screenRect
        let base = HintPlacement.pointer(anchor: CGPoint(x: screenRect.maxX + 12, y: screenRect.midY), size: frame.size, work: work)
        applyTheme()
        setFrame(base, display: true)
        orderFrontRegardless()
    }

    /// 以当前指针位置为锚显示：跟随鼠标并按工作区翻转。
    public func presentAtPointer(_ text: String, pointer: CGPoint, in work: CGRect) {
        layout(text)
        let base = HintPlacement.pointer(anchor: pointer, size: frame.size, work: work)
        applyTheme()
        setFrame(base, display: true)
        orderFrontRegardless()
    }

    /// 已显示的提示跟随指针移动，不改变文字。
    public func updatePosition(pointer: CGPoint, in work: CGRect) {
        guard isVisible else { return }
        let base = HintPlacement.pointer(anchor: pointer, size: frame.size, work: work)
        setFrame(base, display: true)
    }

    /// 测量文字并布置容器与标签。
    private func layout(_ text: String) {
        guard let container = contentView else { return }
        label.stringValue = text
        label.preferredMaxLayoutWidth = 262
        let textSize = label.fittingSize
        let size = NSSize(width: min(280, ceil(textSize.width) + 18), height: ceil(textSize.height) + 10)
        setContentSize(size)
        container.frame = NSRect(origin: .zero, size: size)
        label.frame = NSRect(x: 9, y: 5, width: size.width - 18, height: size.height - 10)
    }

    /// 提示继承应用主题，系统材质与语义文字自动适配浅深外观。
    private func applyTheme() {
        appearance = NSApp.appearance
    }

    /// 隐藏提示；重复隐藏无副作用。
    public func dismiss() { orderOut(nil) }
}
