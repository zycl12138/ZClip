import Cocoa
import Carbon
import FlutterMacOS
import ZClipNative

/// 浮窗接收键盘焦点，所有按钮和拖动由各自原生视图处理。
private final class QuickPanel: NSPanel {
    /// 搜索及 Esc 可以获得键盘事件。
    override var canBecomeKey: Bool { true }
    /// 主窗口仍然承担应用主窗口角色。
    override var canBecomeMain: Bool { false }
}

/// 四边收起时的原生细把手。
private final class EdgeHandle: NSView {
    var expand: (() -> Void)?
    private var pending: DispatchWorkItem?

    /// 初始化指针跟踪，适配横向及纵向把手。
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        addTrackingArea(NSTrackingArea(rect: .zero,
            options: [.activeAlways, .inVisibleRect, .mouseEnteredAndExited], owner: self))
    }

    /// 不从资源加载临时把手。
    required init?(coder: NSCoder) { super.init(coder: coder) }

    /// 绘制可见的圆角细把手。
    override func draw(_ dirtyRect: NSRect) {
        NSColor.labelColor.withAlphaComponent(0.65).setFill()
        NSBezierPath(roundedRect: bounds.insetBy(dx: 1, dy: 1), xRadius: 4, yRadius: 4).fill()
    }

    /// 悬停约 80 毫秒后展开。
    override func mouseEntered(with event: NSEvent) {
        let work = DispatchWorkItem { [weak self] in self?.expand?() }
        pending = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08, execute: work)
    }

    /// 指针提前移开时取消展开。
    override func mouseExited(with event: NSEvent) { pending?.cancel() }

    /// 关闭或屏幕切换时取消尚未执行的悬停任务。
    func cancelPending() { pending?.cancel(); pending = nil }

    /// 点击立即展开。
    override func mouseDown(with event: NSEvent) { pending?.cancel(); expand?() }
}


/// Carbon 只注册用户选择的组合，不监听全局文本输入，并忽略未提交的临时热键。
private func zclipHotKey(_ next: EventHandlerCallRef?, _ event: EventRef?,
                        _ context: UnsafeMutableRawPointer?) -> OSStatus {
    guard let context, let event else { return noErr }
    var hotKeyID = EventHotKeyID()
    let status = GetEventParameter(
        event,
        EventParamName(kEventParamDirectObject),
        EventParamType(typeEventHotKeyID),
        nil,
        MemoryLayout<EventHotKeyID>.size,
        nil,
        &hotKeyID
    )
    guard status == noErr else { return noErr }
    Unmanaged<DesktopService>.fromOpaque(context)
        .takeUnretainedValue()
        .handleHotKey(id: hotKeyID.id)
    return noErr
}

/// 工具栏按钮的悬停回调，把说明交给复用的被动提示面板。
private final class HintTrackingButton: NSButton {
    var onHover: ((Bool) -> Void)?
    /// 按钮内移动时更新提示位置，仍由外层决定是否重置等待。
    var onMove: (() -> Void)?

    /// 初始化指针跟踪区域。
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        addTrackingArea(NSTrackingArea(rect: .zero,
            options: [.activeAlways, .inVisibleRect, .mouseEnteredAndExited, .mouseMoved], owner: self))
    }

    /// 不从归档恢复。
    required init?(coder: NSCoder) { super.init(coder: coder) }

    /// 进入按钮安排提示。
    override func mouseEntered(with event: NSEvent) { onHover?(true) }

    /// 离开按钮取消提示。
    override func mouseExited(with event: NSEvent) { onHover?(false) }

    /// 同一按钮内移动只更新提示位置，不重启等待。
    override func mouseMoved(with event: NSEvent) { onMove?() }
}

/// 原生顶栏、统一窗口表面、局部键盘及有界吸附动画。
final class DesktopService: NSObject, NSWindowDelegate, NSToolbarDelegate {
    private unowned let mainWindow: NSWindow
    private let command: (String) -> Void
    private let request: (String, [String: Any], @escaping (String?) -> Void) -> Void
    private let register: (FlutterEngine) -> Void
    private let focus: () -> Void
    private let visibility: (Bool) -> Void
    private let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let pauseItem = NSMenuItem()
    private let toolbarContext = NSTextField(labelWithString: "ZClip")
    private var panel: QuickPanel?
    private var floatingController: FlutterViewController?
    private var floatingSurface: WindowSurfaceController?
    private var quickHeader: QuickHeaderView?
    private var floatingEngine: FlutterEngine?
    private lazy var shortcuts = ShortcutCoordinator<EventHotKeyRef>(
        register: { spec, id in
            var modifiers: UInt32 = 0
            if spec.meta { modifiers |= UInt32(cmdKey) }
            if spec.ctrl { modifiers |= UInt32(controlKey) }
            if spec.alt { modifiers |= UInt32(optionKey) }
            if spec.shift { modifiers |= UInt32(shiftKey) }
            var reference: EventHotKeyRef?
            let status = RegisterEventHotKey(
                spec.keyCode,
                modifiers,
                EventHotKeyID(signature: 0x5A434C50, id: id),
                GetApplicationEventTarget(),
                0,
                &reference
            )
            return status == noErr ? reference : nil
        },
        unregister: { reference in
            UnregisterEventHotKey(reference) == noErr
        }
    )
    private var eventHandler: EventHandlerRef?
    private var globalMonitor: Any?
    private var localMonitor: Any?
    private var trackingTimer: Timer?
    private var animationTimer: Timer?
    private var resizeWork: DispatchWorkItem?
    private var transition = DockingTransition()
    private var expandedFrame = NSRect(x: 100, y: 100, width: 380, height: 510)
    private var edge: String?
    private var collapsed = false
    private var pinned = false
    private var autoEdge = true
    private var modal = false
    private var composing = false
    private var state = FloatingState()
    private var frosted = true
    private var haptics = true
    private var reduceMotion = false
    private var pinRequested = false
    private var dragging = false
    private var feedbackEligible = false
    private var preview: NSPanel?
    private var liquid: LiquidDockingView?
    private var adjusting = false
    private var previousApp: NSRunningApplication?
    private var savedMainTranslucency = 100
    private var savedFloatingTranslucency = 100
    private var mainWindowPreviews: [(session: String, value: Int)] = []
    private var floatingWindowPreviews: [(session: String, value: Int)] = []
    private var copyFeedback = CopyFeedbackState()
    private var copyFeedbackClose: DispatchWorkItem?
    private var toolbarHintPanel = PassiveHintPanel()
    private var toolbarHintWork: DispatchWorkItem?
    private var headerHintPanel = PassiveHintPanel()
    private let defaults = UserDefaults.standard
    private static let contextID = NSToolbarItem.Identifier("zclip.context")
    private static let quickID = NSToolbarItem.Identifier("zclip.quick")

    /// 建立系统顶部栏、菜单和仅限当前浮窗的 Esc 入口。
    init(window: NSWindow, command: @escaping (String) -> Void,
         register: @escaping (FlutterEngine) -> Void, focus: @escaping () -> Void,
         visibility: @escaping (Bool) -> Void,
         request: @escaping (String, [String: Any], @escaping (String?) -> Void) -> Void) {
        mainWindow = window
        self.command = command
        self.register = register
        self.focus = focus
        self.visibility = visibility
        self.request = request
        super.init()
        mainWindow.delegate = self
        let toolbar = NSToolbar(identifier: "zclip.main.toolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = false
        toolbar.showsBaselineSeparator = false
        mainWindow.toolbarStyle = .unified
        mainWindow.toolbar = toolbar
        if let saved = defaults.string(forKey: "zclip.float.frame") { expandedFrame = NSRectFromString(saved) }
        status.button?.image = NSImage(systemSymbolName: "clipboard", accessibilityDescription: "ZClip")
        status.button?.image?.isTemplate = true
        let menu = NSMenu()
        menu.addItem(withTitle: "打开 ZClip", action: #selector(openMain(_:)), keyEquivalent: "")
        menu.addItem(withTitle: "快捷剪贴板", action: #selector(openQuick(_:)), keyEquivalent: "")
        menu.addItem(withTitle: "设置", action: #selector(openSettings(_:)), keyEquivalent: "")
        menu.addItem(.separator())
        pauseItem.title = "暂停同步"
        pauseItem.action = #selector(pause(_:))
        menu.addItem(pauseItem)
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 ZClip", action: #selector(quit(_:)), keyEquivalent: "q")
        for item in menu.items { item.target = self }
        status.menu = menu
        globalMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            self?.outsideClick()
        }
        localMonitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown, .keyDown]) { [weak self] event in
            guard let self else { return event }
            if event.type == .keyDown, event.window === self.panel {
                self.state.activity(at: ClipboardService.tick)
            }
            if event.type == .keyDown, event.window === self.panel, event.keyCode == 53 {
                if FloatingKeyboardPolicy.closes(composing: self.composing,
                    modal: self.modal || self.quickHeader?.presentingError == true) {
                    self.closePanel()
                    return nil
                }
            } else if event.type != .keyDown, event.window !== self.panel { self.outsideClick() }
            return event
        }
        var specification = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), zclipHotKey, 1, &specification,
            Unmanaged.passUnretained(self).toOpaque(), &eventHandler)
        NotificationCenter.default.addObserver(self, selector: #selector(screensChanged(_:)),
            name: NSApplication.didChangeScreenParametersNotification, object: nil)
        for name in [NSApplication.didHideNotification, NSApplication.didUnhideNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(visibilityChanged(_:)), name: name, object: nil)
        }
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(accessibilityChanged(_:)),
            name: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification, object: nil)
    }

    /// 顶部栏不可定制，系统控件和操作按钮保持同一行。
    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [Self.contextID, .flexibleSpace, Self.quickID]
    }

    /// 原生布局决定控件避让和垂直对齐。
    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        toolbarAllowedItemIdentifiers(toolbar)
    }

    /// 创建设备上下文和原生快捷列表按钮，不在 Flutter 中重复绘制。
    func toolbar(_ toolbar: NSToolbar, itemForItemIdentifier id: NSToolbarItem.Identifier,
                 willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        let item = NSToolbarItem(itemIdentifier: id)
        if id == Self.contextID {
            toolbarContext.font = .systemFont(ofSize: 13, weight: .medium)
            toolbarContext.lineBreakMode = .byTruncatingTail
            item.view = toolbarContext
            toolbarContext.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                toolbarContext.widthAnchor.constraint(greaterThanOrEqualToConstant: 100),
                toolbarContext.widthAnchor.constraint(lessThanOrEqualToConstant: 320),
                toolbarContext.heightAnchor.constraint(equalToConstant: 18),
            ])
        } else if id == Self.quickID {
            let button = HintTrackingButton(title: "快捷列表", target: self, action: #selector(openQuick(_:)))
            button.image = NSImage(systemSymbolName: "list.bullet.rectangle", accessibilityDescription: "快捷列表")
            button.imagePosition = .imageLeft
            button.bezelStyle = .rounded
            // 悬停说明交给复用的被动提示面板，不再使用系统 toolTip。
            button.setAccessibilityLabel("快捷列表")
            button.setAccessibilityHelp("快捷剪贴板 ⌘⇧V")
            button.onHover = { [weak self] entered in
                if entered { self?.scheduleToolbarHint() } else { self?.cancelToolbarHint() }
            }
            button.onMove = { [weak self] in self?.moveToolbarHint() }
            item.view = button
            item.label = "快捷列表"
        } else { return nil }
        return item
    }

    /// 安排工具栏按钮的悬停提示；任务执行后转换为已显示状态，允许跟随移动。
    private func scheduleToolbarHint() {
        cancelToolbarHint()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.toolbarHintWork = nil
            self.presentToolbarHint()
        }
        toolbarHintWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: work)
    }

    /// 以当前指针位置为锚显示工具栏提示。
    private func presentToolbarHint() {
        guard let button = toolbarQuickButton() else { return }
        let pointer = NSEvent.mouseLocation
        toolbarHintPanel.presentAtPointer("快捷剪贴板 ⌘⇧V", pointer: pointer,
            in: button.window?.screen?.visibleFrame ?? CGRect.null)
    }

    /// 已显示的提示跟随指针，不重启等待。
    private func moveToolbarHint() {
        guard toolbarHintWork == nil, let button = toolbarQuickButton() else { return }
        let pointer = NSEvent.mouseLocation
        toolbarHintPanel.updatePosition(pointer: pointer,
            in: button.window?.screen?.visibleFrame ?? CGRect.null)
    }

    /// 隐藏工具栏提示并取消等待。
    private func cancelToolbarHint() {
        toolbarHintWork?.cancel()
        toolbarHintWork = nil
        toolbarHintPanel.dismiss()
    }

    /// 定位当前工具栏中的快捷列表按钮。
    private func toolbarQuickButton() -> NSView? {
        mainWindow.toolbar?.items.first(where: { $0.itemIdentifier == Self.quickID })?.view
    }

    /// 用已提交快照更新原生控件，不乐观显示未保存的固定状态。
    func update(_ snapshot: [String: Any]) {
        let settings = snapshot["settings"] as? [String: Any] ?? [:]
        pauseItem.title = settings["sync"] as? Bool == false ? "恢复同步" : "暂停同步"
        let identity = snapshot["identity"] as? [String: Any] ?? [:]
        toolbarContext.stringValue = "ZClip  /  \(identity["name"] as? String ?? "我的 Mac")"
        quickHeader?.apply(pinned: settings["floatingPinned"] as? Bool ?? pinned)
        updateAccessibility()
    }

    /// 两窗口共享材质与系统辅助外观，修改时不重建引擎。
    func apply(_ settings: [String: Any]) {
        let nextPinned = settings["floatingPinned"] as? Bool ?? false
        let nextEdge = settings["autoEdge"] as? Bool ?? true
        let nextFrosted = FloatingMaterial.enabled(preference: settings["windowFrosted"] as? Bool,
            reduceTransparency: NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency)
        let nextMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        let wasAnimating = transition.active
        if nextFrosted != frosted || nextMotion != reduceMotion || !nextPinned || !nextEdge { cancelDocking() }
        pinned = nextPinned
        autoEdge = nextEdge
        frosted = nextFrosted
        reduceMotion = nextMotion
        haptics = settings["dockingHaptics"] as? Bool ?? true
        // 可靠保存的设置始终是最终来源；预览会话仍在时优先呈现预览值。
        savedMainTranslucency = Self.clampedTranslucency(settings["mainWindowTranslucency"])
        savedFloatingTranslucency = Self.clampedTranslucency(settings["floatingWindowTranslucency"])
        let theme = settings["theme"] as? String ?? "system"
        NSApp.appearance = theme == "dark" ? NSAppearance(named: .darkAqua) :
            (theme == "light" ? NSAppearance(named: .aqua) : nil)
        mainWindow.appearance = NSApp.appearance
        panel?.appearance = NSApp.appearance
        preview?.appearance = NSApp.appearance
        (mainWindow.contentViewController as? WindowSurfaceController)?.apply(frosted: frosted, appearance: NSApp.appearance,
            translucency: effectiveMainTranslucency)
        floatingSurface?.apply(frosted: frosted, appearance: NSApp.appearance,
            translucency: effectiveFloatingTranslucency)
        floatingController?.backgroundColor = .clear
        quickHeader?.apply(pinned: pinned)
        do {
            try shortcuts.applyIfNeeded(settings["shortcut"] as? [String: Any])
        } catch {
            command("shortcutFailed")
        }
        if !pinned || !autoEdge { edge = nil; expand() }
        else if wasAnimating && !transition.active { dock() }
        updateTracking()
    }

    /// 范围外的通透度按边界处理，非法类型按默认 100%。
    private static func clampedTranslucency(_ value: Any?) -> Int {
        guard let raw = value as? Int else { return 100 }
        return min(100, max(0, raw))
    }

    /// 预览会话优先，其次可靠保存的设置值。
    private var effectiveMainTranslucency: Int { mainWindowPreviews.last?.value ?? savedMainTranslucency }
    private var effectiveFloatingTranslucency: Int { floatingWindowPreviews.last?.value ?? savedFloatingTranslucency }

    /// 外观预览只覆盖对应窗口字段，不触碰网络或采集。
    func appearancePreview(_ args: [String: Any]) {
        guard let session = args["sessionId"] as? String else { return }
        if let value = args["mainWindowTranslucency"] as? Int {
            mainWindowPreviews.removeAll { $0.session == session }
            mainWindowPreviews.append((session, Self.clampedTranslucency(value)))
        }
        if let value = args["floatingWindowTranslucency"] as? Int {
            floatingWindowPreviews.removeAll { $0.session == session }
            floatingWindowPreviews.append((session, Self.clampedTranslucency(value)))
        }
        applySurfaces()
    }

    /// 结束时只清除匹配会话，其余会话保留。
    func appearancePreviewEnd(_ args: [String: Any]) {
        guard let session = args["sessionId"] as? String else { return }
        mainWindowPreviews.removeAll { $0.session == session }
        floatingWindowPreviews.removeAll { $0.session == session }
        applySurfaces()
    }

    /// 将当前生效的通透度应用到两个窗口表面。
    private func applySurfaces() {
        (mainWindow.contentViewController as? WindowSurfaceController)?.apply(frosted: frosted, appearance: NSApp.appearance,
            translucency: effectiveMainTranslucency)
        floatingSurface?.apply(frosted: frosted, appearance: NSApp.appearance,
            translucency: effectiveFloatingTranslucency)
    }

    /// 仅响应当前已提交生效的快捷键，忽略 prepare 阶段尚未提交的新组合。
    func handleHotKey(id: UInt32) {
        guard shortcuts.matchesActive(hotKeyID: id) else { return }
        toggle()
    }

    /// 临时注册新组合并保留旧组合，返回事务票据。
    func prepareShortcut(_ value: [String: Any]) throws -> String {
        try shortcuts.prepare(value)
    }

    /// 设置保存成功后提交新组合并释放旧组合。
    func commitShortcut(_ ticket: String) throws {
        try shortcuts.commit(ticket)
    }

    /// 保存或提交失败时撤销未提交的新组合，旧组合继续生效。
    func rollbackShortcut(_ ticket: String) {
        shortcuts.rollback(ticket)
    }

    /// 兼容直接应用快捷键的调用入口，先注册成功再释放旧组合。
    func shortcut(_ value: [String: Any]) throws {
        try shortcuts.applyIfNeeded(value)
    }


    /// 原生窗口动作与正文交互仍使用既有桥接命令。
    func action(_ args: [String: Any]) {
        switch args["action"] as? String {
        case "toggle": toggle()
        case "main": showMain()
        case "settings": showSettings()
        case "hideMain": mainWindow.orderOut(nil)
        case "close", "escape": closePanel()
        case "copyFeedback": copyFeedback(args)
        case "interaction":
            if let value = args["modal"] as? Bool { modal = value }
            if let value = args["composing"] as? Bool { composing = value }
            if modal || composing { state.reset(collapsed: collapsed) }
        case "activity": state.activity(at: ClipboardService.tick)
        default: break
        }
    }

    /// 复制反馈阶段：临时浮窗成功后约 600ms 关闭；反馈期间（含完整展示期）暂停自动收起。
    /// 请求绑定与代次判断由 CopyFeedbackState 纯状态机承担，旧请求不能修改新窗口状态。
    func copyFeedback(_ args: [String: Any]) {
        guard let requestId = args["requestId"] as? String else { return }
        let phase = args["phase"] as? String ?? ""
        let action = copyFeedback.handle(requestId: requestId, phase: phase,
            pinned: pinned, visible: panel?.isVisible == true)
        switch action {
        case .closePanel:
            // 临时浮窗延迟关闭；执行前由状态机按代次与固定状态复核。
            let generation = copyFeedback.generation
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                if self.copyFeedback.delayedCloseMatches(requestId: requestId, generation: generation, pinned: self.pinned) {
                    self.closePanel()
                }
            }
            copyFeedbackClose = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6, execute: work)
        case .holdThenRelease:
            // 固定浮窗保留，保护完整反馈展示期（与界面 1200ms 一致）后再恢复收起判断。
            scheduleFeedbackRelease(after: CopyFeedbackState.pinnedHoldInterval)
        case .none:
            break
        }
        updateTracking()
    }

    /// 固定浮窗反馈展示期结束后恢复自动收起判断。
    private func scheduleFeedbackRelease(after delay: TimeInterval) {
        let generation = copyFeedback.generation
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.copyFeedback.generation == generation else { return }
            self.copyFeedback.releaseProtection()
        }
        copyFeedbackClose = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    /// 关闭或重新唤出使旧反馈请求与调度全部失效。
    private func cancelCopyFeedbackClose() {
        copyFeedbackClose?.cancel()
        copyFeedbackClose = nil
        copyFeedback.invalidate()
    }

    /// 所有入口打开同一个浮窗和现有搜索状态；重新唤出使旧复制反馈全部失效。
    func toggle() {
        if panel?.isVisible == true && !pinned { closePanel(); return }
        cancelCopyFeedbackClose()
        previousApp = NSWorkspace.shared.frontmostApplication
        createPanel()
        expand()
        state.reveal(at: ClipboardService.tick)
        panel?.makeKeyAndOrderFront(nil)
        reportVisibility()
        focus()
        updateTracking()
    }

    /// 菜单栏和 Dock 显示主窗口。
    func showMain() { WindowPresentation.show(mainWindow); NSApp.activate(ignoringOtherApps: true) }

    /// 设置入口直接显示主窗口，固定浮窗保留但不抢占输入焦点。
    private func showSettings() {
        if !pinned { closePanel(restoreFocus: false) }
        showMain()
        command("openSettings")
    }

    /// 原生红色关闭仍只隐藏窗口。
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender === panel { closePanel() } else { sender.orderOut(nil) }
        return false
    }

    /// 失焦只关闭临时浮窗，固定状态交给收起状态机。
    func windowDidResignKey(_ notification: Notification) {
        guard notification.object as? NSWindow === panel else { return }
        composing = false
        if !pinned && !modal { closePanel(restoreFocus: false) }
    }

    /// 全屏边界由 macOS 决定。
    func windowDidEnterFullScreen(_ notification: Notification) {
        (mainWindow.contentViewController as? WindowSurfaceController)?.setFullScreen(true)
    }

    /// 返回窗口模式后恢复圆角和系统内容避让。
    func windowDidExitFullScreen(_ notification: Notification) {
        (mainWindow.contentViewController as? WindowSurfaceController)?.setFullScreen(false)
        (mainWindow.contentViewController as? WindowSurfaceController)?.arrange()
    }

    /// 拖动期间更新水滴连接；非用户布局不请求触觉。
    func windowDidMove(_ notification: Notification) {
        guard notification.object as? NSWindow === panel, !adjusting, !collapsed else { return }
        if dragging {
            if let panel, let edge {
                let work = workArea(panel.frame)
                if FloatingGeometry.isReleased(panel.frame, from: edge, in: work) {
                    self.edge = nil
                    feedbackEligible = true
                }
            }
            updatePreview()
        }
    }

    /// 用户开始缩放时取消旧吸附，避免动画覆盖新的尺寸。
    func windowWillStartLiveResize(_ notification: Notification) {
        if notification.object as? NSWindow === panel { cancelDocking() }
    }

    /// 缩放结束后保存有界尺寸，保持反馈只属于拖动吸附。
    func windowDidEndLiveResize(_ notification: Notification) {
        if notification.object as? NSWindow === panel { dock() }
    }

    /// 缩放完成后重排并保存位置，不伪造新的吸附反馈。
    func windowDidResize(_ notification: Notification) {
        (mainWindow.contentViewController as? WindowSurfaceController)?.arrange()
        guard notification.object as? NSWindow === panel, !adjusting, !collapsed else { return }
        floatingSurface?.arrange()
        resizeWork?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.dock() }
        resizeWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2, execute: work)
    }

    /// 结束监听和有限动画任务。
    func shutdown() {
        cancelDocking()
        cancelToolbarHint()
        headerHintPanel.dismiss()
        trackingTimer?.invalidate()
        resizeWork?.cancel()
        quickHeader?.cancelInteraction()
        if let globalMonitor { NSEvent.removeMonitor(globalMonitor) }
        if let localMonitor { NSEvent.removeMonitor(localMonitor) }
        shortcuts.shutdown()
        if let eventHandler { RemoveEventHandler(eventHandler) }
        NotificationCenter.default.removeObserver(self)
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        floatingEngine?.shutDownEngine()
    }

    /// 子控制器和原生顶部栏只建立一次，之后不更换 Flutter 根视图。
    private func createPanel() {
        guard panel == nil else { return }
        expandedFrame = clamped(expandedFrame)
        let panel = QuickPanel(contentRect: expandedFrame, styleMask: [.borderless, .nonactivatingPanel, .resizable],
            backing: .buffered, defer: false)
        panel.title = "ZClip 快捷剪贴板"
        panel.level = .floating
        panel.appearance = NSApp.appearance
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.minSize = NSSize(width: 300, height: 300)
        panel.maxSize = NSSize(width: 560, height: 760)
        let engine = FlutterEngine(name: "zclip.quick", project: nil, allowHeadlessExecution: true)
        let controller = FlutterViewController(engine: engine, nibName: nil, bundle: nil)
        controller.backgroundColor = .clear
        let header = QuickHeaderView(frame: .zero)
        header.apply(pinned: pinned)
        header.requestPin = { [weak self] value, complete in
            guard let self else { complete("浮窗已关闭"); return }
            self.request("settings", ["floatingPinned": value], complete)
        }
        header.openSettings = { [weak self] in self?.showSettings() }
        header.close = { [weak self] in self?.closePanel() }
        // 顶部原生按钮的悬停说明使用复用的被动提示面板；锚点即当前指针位置。
        header.showHint = { [weak self] text, pointerRect in
            self?.headerHintPanel.presentAtPointer(text,
                pointer: CGPoint(x: pointerRect.midX, y: pointerRect.midY),
                in: self?.panel?.screen?.visibleFrame ?? .zero)
        }
        header.hideHint = { [weak self] in self?.headerHintPanel.dismiss() }
        header.dragBegan = { [weak self] in
            guard let self else { return }
            self.cancelDocking()
            self.feedbackEligible = self.edge == nil
            self.dragging = true
            self.state.beginDrag()
            self.updateTracking()
        }
        header.dragEnded = { [weak self] in
            guard let self else { return }
            self.dragging = false
            self.state.reset()
            self.dock(userInitiated: true, feedback: self.feedbackEligible)
        }
        let surface = WindowSurfaceController(content: controller, header: header, floating: true)
        panel.contentViewController = surface
        panel.setFrame(expandedFrame, display: false)
        surface.apply(frosted: frosted, appearance: NSApp.appearance, translucency: effectiveFloatingTranslucency)
        panel.delegate = self
        floatingEngine = engine
        floatingController = controller
        floatingSurface = surface
        quickHeader = header
        self.panel = panel
        register(engine)
        engine.run(withEntrypoint: "floatingMain")
    }

    /// 关闭按钮和 Esc 共用原生入口，保留固定偏好但不弹出主窗口。
    private func closePanel(restoreFocus: Bool = true) {
        cancelDocking()
        // 关闭使旧反馈请求与调度全部失效。
        cancelCopyFeedbackClose()
        cancelToolbarHint()
        resizeWork?.cancel()
        trackingTimer?.invalidate()
        trackingTimer = nil
        quickHeader?.cancelInteraction()
        composing = false
        dragging = false
        (floatingSurface?.view.subviews.last as? EdgeHandle)?.cancelPending()
        state.reset(collapsed: collapsed)
        panel?.orderOut(nil)
        reportVisibility()
        if restoreFocus {
            if previousApp?.processIdentifier == ProcessInfo.processInfo.processIdentifier {
                if mainWindow.isVisible { mainWindow.makeKeyAndOrderFront(nil) }
            } else { previousApp?.activate(options: []) }
        }
    }

    /// 外部点击不关闭固定窗口，也不抢走操作弹窗的焦点。
    private func outsideClick() {
        if !pinned && !modal && quickHeader?.busy != true && panel?.isVisible == true { closePanel(restoreFocus: false) }
    }

    /// 几何只使用显示器的可用工作区。
    private func workArea(_ frame: NSRect) -> NSRect {
        (NSScreen.screens.first(where: { $0.visibleFrame.intersects(frame) }) ?? NSScreen.main)?.visibleFrame ?? frame
    }

    /// 限制浮窗坐标和尺寸，避免屏幕变化后不可见。
    private func clamped(_ frame: NSRect) -> NSRect { FloatingGeometry.clamped(frame, to: workArea(frame)) }

    /// 用户松手后先可靠保存自动固定，再开始吸附和接触反馈。
    private func dock(userInitiated: Bool = false, feedback: Bool = false) {
        guard let panel, !collapsed, !adjusting, !dragging else { return }
        let frame = clamped(panel.frame)
        let work = workArea(frame)
        let candidate = autoEdge && (pinned || userInitiated) ? FloatingGeometry.dockingEdge(frame, in: work, previous: edge) : nil
        guard let candidate else {
            edge = nil
            preview?.orderOut(nil)
            panel.setFrame(frame, display: true)
            expandedFrame = frame
            defaults.set(NSStringFromRect(frame), forKey: "zclip.float.frame")
            updateTracking()
            return
        }
        if !pinned {
            guard !pinRequested else { return }
            pinRequested = true
            let ticket = transition.begin()
            state.beginSnap()
            request("settings", ["floatingPinned": true]) { [weak self] error in
                guard let self else { return }
                self.pinRequested = false
                guard self.transition.generation == ticket, self.transition.active else { return }
                if let error {
                    self.cancelDocking()
                    self.edge = nil
                    self.quickHeader?.reportError(error)
                    return
                }
                self.attach(frame: frame, edge: candidate, work: work, animate: true, feedback: feedback)
            }
        } else { attach(frame: frame, edge: candidate, work: work, animate: userInitiated, feedback: feedback) }
    }

    /// 动画以本机单调时间推进，取消时不会留下窗口位置回调。
    private func attach(frame: NSRect, edge: String, work: NSRect, animate: Bool, feedback: Bool) {
        guard let panel else { return }
        animationTimer?.invalidate()
        let target = FloatingGeometry.aligned(frame, edge: edge, in: work)
        self.edge = edge
        expandedFrame = target
        defaults.set(NSStringFromRect(target), forKey: "zclip.float.frame")
        guard animate else {
            adjusting = true
            panel.setFrame(target, display: true)
            adjusting = false
            transition.cancel()
            state.reset()
            preview?.orderOut(nil)
            updateAccessibility()
            updateTracking()
            return
        }
        let ticket = transition.begin()
        state.beginSnap()
        updateTracking()
        adjusting = true
        let start = ClipboardService.tick
        let from = panel.frame
        updatePreview(frame: frame, candidate: edge)
        let motionReduced = reduceMotion
        floatingSurface?.pulse(edge: edge, reduceMotion: motionReduced)
        var contacted = false
        let timer = Timer(timeInterval: 1.0 / 60, repeats: true) { [weak self] _ in
            guard let self, self.transition.generation == ticket, let panel = self.panel else { return }
            let elapsed = ClipboardService.tick - start
            let sample = DockingTransition.sample(from: from, to: target, elapsed: elapsed, reduceMotion: motionReduced)
            let current = sample.frame
            panel.setFrame(current, display: true)
            if let region = self.preview?.frame {
                self.liquid?.update(frame: current, edge: edge, work: work, origin: region.origin)
            }
            if sample.contact && !contacted {
                contacted = true
                if self.transition.contact(ticket, aligned: FloatingGeometry.isAligned(panel.frame, edge: edge, in: work), haptics: self.haptics && feedback) {
                    NSHapticFeedbackManager.defaultPerformer.perform(.alignment, performanceTime: .now)
                }
                self.liquid?.settle(reduceMotion: motionReduced)
            }
            if sample.finished, self.transition.finish(ticket) {
                self.animationTimer?.invalidate()
                self.animationTimer = nil
                self.adjusting = false
                self.preview?.orderOut(nil)
                self.floatingSurface?.cancelPulse()
                self.state.reset()
                self.updateAccessibility()
                self.updateTracking()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        animationTimer = timer
    }

    /// 取消动画、反馈票据和背景效果，不影响正文或搜索。
    private func cancelDocking() {
        if transition.active, let panel, let edge,
           !FloatingGeometry.isAligned(panel.frame, edge: edge, in: workArea(panel.frame)) {
            self.edge = nil
        }
        animationTimer?.invalidate()
        animationTimer = nil
        transition.cancel()
        floatingSurface?.cancelPulse()
        liquid?.cancel()
        pinRequested = false
        adjusting = false
        preview?.orderOut(nil)
        state.reset(collapsed: collapsed)
        updateTracking()
    }

    /// 复用唯一指针计时器；未贴边、关闭、隐藏或处于事件驱动动画时停止唤醒。
    private func updateTracking() {
        let needed = state.needsPointerPolling(visible: panel?.isVisible == true,
            pinned: pinned, autoEdge: autoEdge, attached: edge != nil)
        if !needed {
            trackingTimer?.invalidate()
            trackingTimer = nil
        } else if trackingTimer == nil {
            let timer = Timer(timeInterval: 0.04, repeats: true) { [weak self] _ in self?.trackPointer() }
            timer.tolerance = 0.008
            RunLoop.main.add(timer, forMode: .common)
            trackingTimer = timer
        }
    }

    /// 隐藏或收起时停用副引擎动画及输入，不销毁查询状态。
    private func reportVisibility() {
        visibility(panel?.isVisible == true && !collapsed && !NSApp.isHidden)
    }

    /// 水滴辅助窗口只绘制背景连接，忽略所有鼠标事件。
    private func updatePreview(frame: NSRect? = nil, candidate: String? = nil) {
        guard let panel, autoEdge, !reduceMotion else { preview?.orderOut(nil); return }
        let frame = frame ?? panel.frame
        let work = workArea(frame)
        guard let candidate = candidate ?? FloatingGeometry.dockingEdge(frame, in: work, previous: edge) else {
            preview?.orderOut(nil); return
        }
        if preview == nil {
            let outline = NSPanel(contentRect: .zero, styleMask: .borderless, backing: .buffered, defer: false)
            outline.level = .floating
            outline.ignoresMouseEvents = true
            outline.isOpaque = false
            outline.backgroundColor = .clear
            outline.hasShadow = false
            outline.setAccessibilityElement(false)
            let effect = LiquidDockingView(frame: .zero)
            outline.contentView = effect
            liquid = effect
            preview = outline
        }
        let region = frame.union(FloatingGeometry.aligned(frame, edge: candidate, in: work)).insetBy(dx: -12, dy: -12).intersection(work)
        preview?.setFrame(region, display: true)
        preview?.appearance = NSApp.appearance
        liquid?.frame = NSRect(origin: .zero, size: region.size)
        liquid?.update(frame: frame, edge: candidate, work: work, origin: region.origin)
        preview?.order(.below, relativeTo: panel.windowNumber)
    }

    /// 单一状态机处理悬停，动画、组词和弹窗期间不会误收起；复制反馈同样暂停收起。
    private func trackPointer() {
        guard let panel, panel.isVisible else { return }
        let rect = collapsed ? FloatingGeometry.hoverRegion(panel.frame, edge: edge) : panel.frame
        state.advance(at: ClipboardService.tick, inside: rect.contains(NSEvent.mouseLocation),
            enabled: pinned && autoEdge && edge != nil,
            blocked: modal || composing || quickHeader?.busy == true || pinRequested || copyFeedback.protecting)
        if state.phase == .collapsed && !collapsed { collapse() }
        else if state.phase == .expanded && collapsed { expand() }
    }

    /// 原生把手出现时隐藏正文，但保留子控制器和原有正文尺寸。
    private func collapse() {
        guard let panel, let edge else { return }
        expandedFrame = panel.frame
        let work = workArea(expandedFrame)
        let horizontal = edge == "top" || edge == "bottom"
        var frame = NSRect(x: expandedFrame.midX - 35, y: expandedFrame.midY - 35,
            width: horizontal ? 70 : 8, height: horizontal ? 8 : 70)
        switch edge {
        case "left": frame.origin.x = work.minX
        case "right": frame.origin.x = work.maxX - 8
        case "top": frame.origin.y = work.maxY - 8
        default: frame.origin.y = work.minY
        }
        let handle = EdgeHandle(frame: NSRect(origin: .zero, size: frame.size))
        handle.expand = { [weak self] in self?.expand() }
        adjusting = true
        collapsed = true
        floatingSurface?.setHandle(handle)
        panel.minSize = .zero
        panel.hasShadow = false
        panel.setFrame(frame, display: true)
        floatingSurface?.arrange()
        adjusting = false
        updateAccessibility()
        reportVisibility()
    }

    /// 展开同一个容器，输入和按钮不会继承 8px 把手的视图尺寸。
    private func expand() {
        guard let panel else { return }
        if collapsed {
            (floatingSurface?.view.subviews.last as? EdgeHandle)?.cancelPending()
            adjusting = true
            panel.setFrame(clamped(expandedFrame), display: true)
            floatingSurface?.setHandle(nil)
            panel.minSize = NSSize(width: 300, height: 300)
            panel.hasShadow = true
            collapsed = false
            adjusting = false
        }
        state.reset()
        updateAccessibility()
        reportVisibility()
    }

    /// 辅助工具可读到实际固定、贴边和收起状态。
    private func updateAccessibility() {
        let side = ["left": "左侧", "right": "右侧", "top": "顶部", "bottom": "底部"][edge ?? ""] ?? "悬浮"
        panel?.setAccessibilityLabel("ZClip 快捷剪贴板，\(pinned ? "已固定" : "临时")，\(side)，\(collapsed ? "已收起" : "已展开")")
    }

    /// 系统辅助设置变化立即应用到现有两窗口。
    @objc private func accessibilityChanged(_ notification: Notification) { command("refreshDesktop") }

    /// 显示器变化会取消旧动画并将窗口移回工作区。
    @objc private func screensChanged(_ notification: Notification) {
        cancelDocking()
        edge = nil
        expand()
        if let panel { panel.setFrame(clamped(panel.frame), display: true) }
        updateTracking()
    }

    /// 应用隐藏时不为不可见窗口轮询，重新显示后按当前吸附状态恢复。
    @objc private func visibilityChanged(_ notification: Notification) { updateTracking(); reportVisibility() }

    /// 菜单栏和原生标题栏打开主窗口。
    @objc private func openMain(_ sender: Any?) { showMain() }
    /// 菜单栏和标题栏打开快捷列表。
    @objc private func openQuick(_ sender: Any?) { toggle() }
    /// 菜单栏打开设置。
    @objc private func openSettings(_ sender: Any?) { showSettings() }
    /// 菜单栏切换同步。
    @objc private func pause(_ sender: Any?) { command("toggleSync") }
    /// 明确退出经由业务核心完成。
    @objc private func quit(_ sender: Any?) { command("quit") }
}
