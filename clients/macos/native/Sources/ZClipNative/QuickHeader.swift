import AppKit

/// 固定请求只在可靠保存后改变显示状态，失败仍保留原值。
public struct PinRequestState {
    /// 最近已经提交的偏好。
    public private(set) var pinned: Bool
    /// 尚未完成的目标状态。
    public private(set) var requested: Bool?

    /// 从已保存偏好创建请求状态。
    public init(pinned: Bool = false) { self.pinned = pinned }

    /// 同步主核心发布的真实偏好。
    public mutating func update(_ value: Bool) { pinned = value }

    /// 同时只允许一个固定请求。
    public mutating func begin() -> Bool? {
        guard requested == nil else { return nil }
        requested = !pinned
        return requested
    }

    /// 提交失败不能伪装成已经固定。
    public mutating func complete(success: Bool) {
        if success, let requested { pinned = requested }
        requested = nil
    }
}

/// Esc 只在输入法及顶层弹窗不占用时关闭浮窗，与固定偏好无关。
public enum FloatingKeyboardPolicy {
    /// 返回是否应由原生浮窗消费本次 Esc。
    public static func closes(composing: Bool, modal: Bool) -> Bool { !composing && !modal }
}

/// 品牌文字不作为输入目标，文字区域同样可用于原生拖动。
private final class DragLabel: NSTextField {
    /// 将命中留给顶部栏背景。
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

/// 直接承载原生按钮和拖动空白，不以固定宽度截获整个窗口事件。
public final class QuickHeaderView: NSView, NSPopoverDelegate {
    /// 由主核心保存固定偏好，完成参数为空代表成功。
    public var requestPin: ((Bool, @escaping (String?) -> Void) -> Void)?
    /// 用户打开设置。
    public var openSettings: (() -> Void)?
    /// 用户明确关闭浮窗。
    public var close: (() -> Void)?
    /// 开始和结束原生背景拖动。
    public var dragBegan: (() -> Void)?
    /// 原生拖动结束。
    public var dragEnded: (() -> Void)?
    /// 按钮悬停说明交由共享被动提示面板显示（文字、屏幕锚点）。
    public var showHint: ((String, NSRect) -> Void)?
    /// 当前屏幕指针位置；测试可注入替身，默认读取真实鼠标。
    public var pointerLocation: () -> CGPoint = { NSEvent.mouseLocation }
    /// 隐藏共享提示面板。
    public var hideHint: (() -> Void)?
    /// 可验证的原生固定按钮。
    public let pinButton = NSButton()
    /// 可验证的原生设置按钮。
    public let settingsButton = NSButton()
    /// 可验证的原生关闭按钮。
    public let closeButton = NSButton()
    /// 最后一个可读错误，不包含业务内容。
    public private(set) var lastError: String?
    private let brand = DragLabel(labelWithString: "ZClip")
    private var pinState = PinRequestState()
    private var origin: (pointer: NSPoint, window: NSPoint)?
    private var errorPopover: NSPopover?
    private var hintWork: DispatchWorkItem?

    /// 与正文共享左上角坐标。
    public override var isFlipped: Bool { true }
    /// 当前错误弹层拥有 Esc 优先权。
    public var presentingError: Bool { errorPopover?.isShown == true }
    /// 原生按钮点击和错误弹窗期间暂停自动收起。
    public var busy: Bool { pinState.requested != nil || errorPopover?.isShown == true }

    /// 装配系统图标、无障碍名称和独立点击目标。
    public override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        brand.font = .systemFont(ofSize: 18, weight: .semibold)
        addSubview(brand)
        let controls: [(NSButton, String, String, Selector)] = [
            (pinButton, "pin", "固定浮窗", #selector(pin(_:))),
            (settingsButton, "gearshape", "打开设置", #selector(settings(_:))),
            (closeButton, "xmark", "关闭浮窗", #selector(dismiss(_:))),
        ]
        for (button, symbol, title, action) in controls {
            button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: title)
            button.imagePosition = .imageOnly
            button.isBordered = false
            button.contentTintColor = .labelColor
            button.target = self
            button.action = action
            // 系统提示由共享被动面板负责，仅保留无障碍名称。
            button.setAccessibilityLabel(title)
            addSubview(button)
        }
        // 悬停说明跟随指针，同一按钮内移动不重新计时。
        addTrackingArea(NSTrackingArea(rect: .zero,
            options: [.activeAlways, .inVisibleRect, .mouseEnteredAndExited, .mouseMoved],
            owner: self))
    }

    /// 顶部栏不从界面资源恢复。
    public required init?(coder: NSCoder) { fatalError("顶部栏需要显式初始化") }

    /// 按钮采用真实原生视图命中，缩放后自动更新布局。
    public override func layout() {
        super.layout()
        brand.frame = NSRect(x: 16, y: 10, width: max(0, bounds.width - 142), height: 25)
        closeButton.frame = NSRect(x: bounds.width - 42, y: 6, width: 32, height: 32)
        settingsButton.frame = closeButton.frame.offsetBy(dx: -36, dy: 0)
        pinButton.frame = closeButton.frame.offsetBy(dx: -72, dy: 0)
    }

    /// 非激活浮窗首次点击也能响应按钮。
    public override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    /// 只有实际命中背景才会开始拖动，子按钮不经过此入口。
    public override func mouseDown(with event: NSEvent) {
        cancelHint()
        guard let window else { return }
        origin = (NSEvent.mouseLocation, window.frame.origin)
        dragBegan?()
    }

    /// 使用原生屏幕坐标移动，不拉伸正文或按钮。
    public override func mouseDragged(with event: NSEvent) {
        guard let origin else { return }
        let pointer = NSEvent.mouseLocation
        window?.setFrameOrigin(NSPoint(x: origin.window.x + pointer.x - origin.pointer.x,
            y: origin.window.y + pointer.y - origin.pointer.y))
    }

    /// 鼠标释放后只提交一次吸附操作。
    public override func mouseUp(with event: NSEvent) {
        guard origin != nil else { return }
        origin = nil
        dragEnded?()
    }

    /// 主核心快照是固定状态的唯一真实来源。
    public func apply(pinned: Bool) {
        pinState.update(pinned)
        updatePin()
    }

    /// 同步固定图标与请求忙碌状态。
    private func updatePin() {
        let title = pinState.pinned ? "取消固定" : "固定浮窗"
        pinButton.image = NSImage(systemSymbolName: pinState.pinned ? "pin.fill" : "pin", accessibilityDescription: title)
        pinButton.setAccessibilityLabel(title)
        pinButton.state = pinState.pinned ? .on : .off
        pinButton.isEnabled = pinState.requested == nil
    }

    /// 悬停进入：命中按钮时约 500ms 后显示共享提示。
    public override func mouseEntered(with event: NSEvent) { handleHover(at: convert(event.locationInWindow, from: nil)) }

    /// 同一按钮内移动不重新计时，跨按钮立即切换目标。
    public override func mouseMoved(with event: NSEvent) { handleHover(at: convert(event.locationInWindow, from: nil)) }

    /// 处理一次悬停位置更新（视图局部坐标）；测试可直接驱动，不合成系统事件。
    func handleHover(at point: NSPoint) { updateHintTarget(at: point) }

    /// 离开顶部栏即取消等待并隐藏提示。
    public override func mouseExited(with event: NSEvent) { cancelHint() }

    /// 当前悬停等待中的说明按钮。
    private var hintTarget: NSButton?
    /// 提示已经显示时记录其文字，用于跟随指针更新位置。
    private var hintShownText: String?

    /// 计算当前指针所在的说明按钮；跨按钮切换时重新计时，同按钮内跟随指针。
    private func updateHintTarget(at point: NSPoint) {
        let hit: NSView? = hitTest(point)
        let buttons: [NSButton] = [pinButton, settingsButton, closeButton]
        guard let target = buttons.first(where: { button in button === hit }) else {
            cancelHint()
            return
        }
        guard let label: String = target.accessibilityLabel(), !label.isEmpty else {
            cancelHint()
            return
        }
        if target === hintTarget {
            // 已显示的提示只更新位置，不重启等待。
            if let shown = hintShownText { showHint?(shown, pointerAnchor()) }
            return
        }
        hintWork?.cancel()
        hintTarget = target
        hintShownText = nil
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.hintShownText = label
            self.showHint?(label, self.pointerAnchor())
        }
        hintWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: work)
    }

    /// 当前屏幕逻辑坐标的指针锚点：直接读取鼠标位置，不做视图-窗口二次转换。
    private func pointerAnchor() -> NSRect {
        NSRect(origin: pointerLocation(), size: NSSize(width: 1, height: 1))
    }

    /// 取消等待并隐藏共享提示。
    private func cancelHint() {
        hintWork?.cancel()
        hintWork = nil
        hintTarget = nil
        hintShownText = nil
        hideHint?()
    }

    /// 关闭窗口时取消背景拖动、错误弹层和悬停提示。
    public func cancelInteraction() {
        origin = nil
        errorPopover?.close()
        errorPopover = nil
        cancelHint()
    }

    /// 固定按钮直接调用主控制器，失败时不乐观切换状态。
    @objc private func pin(_ sender: Any?) {
        guard let value = pinState.begin() else { return }
        lastError = nil
        errorPopover?.close()
        updatePin()
        guard let requestPin else { pinState.complete(success: false); updatePin(); return }
        requestPin(value) { [weak self] error in
            guard let self else { return }
            self.pinState.complete(success: error == nil)
            self.updatePin()
            if let error { self.reportError(error) }
        }
    }

    /// 设置按钮不受固定保存任务阻塞。
    @objc private func settings(_ sender: Any?) { openSettings?() }

    /// 明确关闭按钮始终可用。
    @objc private func dismiss(_ sender: Any?) { close?() }

    /// 用可访问的小弹层显示固定保存失败，避免静默失效。
    public func reportError(_ message: String) {
        lastError = message
        guard window?.isVisible == true else { return }
        let controller = NSViewController()
        let label = NSTextField(wrappingLabelWithString: message)
        label.frame = NSRect(x: 12, y: 10, width: 286, height: 52)
        controller.view = NSView(frame: NSRect(x: 0, y: 0, width: 310, height: 72))
        controller.view.addSubview(label)
        let popup = NSPopover()
        popup.behavior = .transient
        popup.delegate = self
        popup.contentViewController = controller
        popup.show(relativeTo: pinButton.bounds, of: pinButton, preferredEdge: .minY)
        errorPopover = popup
    }

    /// 弹层关闭后允许正常收起。
    public func popoverDidClose(_ notification: Notification) { errorPopover = nil }
}
