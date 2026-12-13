import Cocoa
import FlutterMacOS
import ZClipNative

/// 主引擎唯一原生能力入口，副引擎只允许代理界面命令。
final class NativeBridge: NSObject, FlutterStreamHandler {
    private let channel: FlutterMethodChannel
    private let ui: FlutterMethodChannel
    private let eventChannel: FlutterEventChannel
    private let worker = DispatchQueue(label: "com.zclip.persistence", qos: .userInitiated)
    private let dataRoot = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("ZClip", isDirectory: true)
        .appendingPathComponent("Local-v1", isDirectory: true)
    private lazy var crypto = CryptoService(vault: FileSecretVault(
        directory: dataRoot.appendingPathComponent("Secrets", isDirectory: true)))
    private var store: EncryptedStore?
    private let searchTracker = SearchCancellationTracker()
    private var sink: FlutterEventSink?
    private var buffered: [[String: Any]] = []
    private var snapshot: [String: Any] = [:]
    private var floatingUI: FlutterMethodChannel?
    private var floatingVisible = false
    private var floatingAppliedVersions: [String: Int] = [:]
    private var floatingVisibilitySeq: UInt64 = 0
    private var quitting = false
    private(set) var terminationPending = false
    private lazy var clipboard = ClipboardService { [weak self] event in self?.emit(event) }
    private lazy var network = NetworkService(crypto: crypto) { [weak self] event in self?.emit(event) }
    private(set) lazy var desktop = DesktopService(window: mainWindow, command: { [weak self] name in
        self?.emit(["type": "desktopCommand", "name": name])
    }, register: { [weak self] engine in self?.registerFloating(engine) },
    focus: { [weak self] in self?.floatingUI?.invokeMethod("focus", arguments: nil) },
    visibility: { [weak self] visible in
        guard let self, self.floatingVisible != visible else { return }
        self.floatingVisible = visible
        self.floatingVisibilitySeq &+= 1
        let seq = self.floatingVisibilitySeq
        if !visible {
            self.floatingUI?.invokeMethod("visibility", arguments: false)
            self.ui.invokeMethod(
                "floatingVisibility",
                arguments: ["visible": false, "versions": self.floatingAppliedVersions]
            )
            return
        }
        // 显式展开时携带副窗已实际落地的轻量版本向量向主引擎对齐，隐藏期间不推送历史数据。
        self.ui.invokeMethod(
            "floatingVisibility",
            arguments: ["visible": true, "versions": self.floatingAppliedVersions]
        ) { [weak self] reply in
            guard let self, self.floatingVisible, self.floatingVisibilitySeq == seq else { return }
            if let state = reply as? [String: Any], state["unchanged"] as? Bool != true {
                self.deliverFloatingState(state)
            } else {
                self.floatingUI?.invokeMethod("visibility", arguments: true)
            }
        }
    },
    request: { [weak self] name, arguments, completion in
        guard let self, self.snapshot["ready"] as? Bool == true else {
            completion("应用正在恢复，请稍后重试")
            return
        }
        self.ui.invokeMethod("command", arguments: ["name": name, "arguments": arguments]) { result in
            if let error = result as? FlutterError { completion(error.message ?? "设置保存失败") }
            else { completion(nil) }
        }
    })
    private unowned let mainWindow: NSWindow

    /// 在 Dart 入口运行前注册能力通道，防止首次初始化丢失。
    init(engine: FlutterEngine, window: NSWindow) {
        mainWindow = window
        channel = FlutterMethodChannel(name: "zclip/native", binaryMessenger: engine.binaryMessenger)
        ui = FlutterMethodChannel(name: "zclip/ui", binaryMessenger: engine.binaryMessenger)
        eventChannel = FlutterEventChannel(name: "zclip/events", binaryMessenger: engine.binaryMessenger)
        super.init()
        eventChannel.setStreamHandler(self)
        channel.setMethodCallHandler { [weak self] call, result in self?.handle(call, result: result) }
        ui.setMethodCallHandler { [weak self] call, result in
            guard let self else { return }
            if call.method == "publishMeta", let meta = call.arguments as? [String: Any] {
                self.snapshot.merge(meta) { _, incoming in incoming }
                self.desktop.update(self.snapshot)
                result(nil)
            } else if call.method == "publishFloating", let state = call.arguments as? [String: Any] {
                guard self.floatingVisible, self.floatingUI != nil else {
                    result(["delivered": false, "versions": self.floatingAppliedVersions])
                    return
                }
                self.deliverFloatingState(state) { [weak self] delivered in
                    guard let self else {
                        result(["delivered": false])
                        return
                    }
                    result(["delivered": delivered, "versions": self.floatingAppliedVersions])
                }
            } else if call.method == "publish", let state = call.arguments as? [String: Any] {
                for key in ["ready", "identity", "settings"] where state[key] != nil {
                    self.snapshot[key] = state[key]
                }
                self.desktop.update(self.snapshot)
                if self.floatingVisible {
                    self.deliverFloatingState(state)
                }
                result(nil)
            } else { result(FlutterMethodNotImplemented) }
        }
        _ = desktop
    }

    /// Dart 开始订阅后排空启动阶段的有界元数据事件。
    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        sink = events
        let pending = buffered
        buffered.removeAll()
        for event in pending { events(event) }
        return nil
    }

    /// 取消订阅后不缓存任何业务内容。
    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        sink = nil
        return nil
    }

    /// 将事件按主队列顺序发送，避免跨线程调用 Flutter。
    private func emit(_ event: [String: Any]) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if let sink = self.sink { sink(event) }
            else if event["type"] as? String != "clipboard", event["type"] as? String != "message",
                    self.buffered.count < 64 { self.buffered.append(event) }
        }
    }

    /// 合并副引擎实际落地的轻量版本号，逐项取较大值防止乱序回执倒退进度。
    private func mergeFloatingVersions(_ raw: Any?) {
        guard let map = raw as? [String: Any] else { return }
        for key in ["historyVersion", "tasksVersion", "membersVersion", "appearanceVersion"] {
            guard let value = (map[key] as? NSNumber)?.intValue else { continue }
            if let existing = floatingAppliedVersions[key], existing >= value { continue }
            floatingAppliedVersions[key] = value
        }
    }

    /// 将快照投递给副引擎并等待落地回执；仅在副引擎实际处理后推进已确认版本。
    private func deliverFloatingState(_ state: [String: Any], completion: ((Bool) -> Void)? = nil) {
        guard let floatingUI else {
            completion?(false)
            return
        }
        floatingUI.invokeMethod(
            "state",
            arguments: state.merging(["floatingVisible": true]) { _, current in current }
        ) { [weak self] reply in
            guard let self else {
                completion?(false)
                return
            }
            if let versions = reply as? [String: Any] {
                self.mergeFloatingVersions(versions)
                completion?(true)
            } else {
                completion?(false)
            }
        }
    }

    /// 为副引擎仅注册状态读取和主引擎命令转发；隐藏时只返回轻量元数据。
    private func registerFloating(_ engine: FlutterEngine) {
        let proxy = FlutterMethodChannel(name: "zclip/ui", binaryMessenger: engine.binaryMessenger)
        floatingUI = proxy
        floatingAppliedVersions = [:]
        proxy.setMethodCallHandler { [weak self] call, result in
            guard let self else { return }
            if call.method == "snapshot" {
                if !self.floatingVisible {
                    result(self.snapshot.merging(["floatingVisible": false]) { _, current in current })
                    return
                }
                let seq = self.floatingVisibilitySeq
                self.ui.invokeMethod("floatingSnapshot", arguments: nil) { [weak self] reply in
                    guard let self else { return }
                    if self.floatingVisible, self.floatingVisibilitySeq == seq,
                       let state = reply as? [String: Any] {
                        self.mergeFloatingVersions(state)
                        result(state.merging(["floatingVisible": true]) { _, current in current })
                    } else {
                        result(self.snapshot.merging(["floatingVisible": self.floatingVisible]) { _, current in current })
                    }
                }
            } else if call.method == "command" {
                self.ui.invokeMethod("command", arguments: call.arguments, result: result)
            } else { result(FlutterMethodNotImplemented) }
        }
    }

    /// 系统退出先等待业务核心停止和完成持久化。
    func requestTermination() -> NSApplication.TerminateReply {
        if quitting { return .terminateNow }
        terminationPending = true
        emit(["type": "desktopCommand", "name": "quit"])
        return .terminateLater
    }

    /// 释放原生监听，明确退出时由应用生命周期调用。
    func shutdown() {
        _ = try? clipboard.capture(false)
        desktop.shutdown()
    }

    /// 校验基本参数，把 UI 操作留在主队列，密码和数据库操作交给串行后台。
    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let args = call.arguments as? [String: Any] ?? [:]
        if call.method == "store.cancelSearch" {
            if let scope = args["scope"] as? String, !scope.isEmpty {
                searchTracker.cancel(scope: scope)
            }
            result(nil)
            return
        }
        if call.method.hasPrefix("clipboard.") || call.method.hasPrefix("desktop.") {
            handleMain(call.method, args: args, result: result)
            return
        }
        var shouldCancel: () -> Bool = { false }
        if call.method == "store.list",
           let scope = args["scope"] as? String, !scope.isEmpty {
            let token = searchTracker.begin(scope: scope)
            shouldCancel = { [weak self] in
                guard let self else { return true }
                return self.searchTracker.isCancelled(scope: scope, token: token)
            }
        }
        worker.async { [weak self] in
            guard let self else { return }
            do {
                let value = try self.background(call.method, args: args, shouldCancel: shouldCancel)
                DispatchQueue.main.async { result(value) }
            } catch {
                DispatchQueue.main.async { result(self.failure(error)) }
            }
        }
    }

    /// 执行不阻塞窗口的持久化、密码和网络命令。
    private func background(
        _ method: String,
        args: [String: Any],
        shouldCancel: () -> Bool
    ) throws -> Any? {
        switch method {
        case "initialize":
            let root = dataRoot
            let url = root.appendingPathComponent("zclip.sqlite3")
            if FileManager.default.fileExists(atPath: url.path) {
                _ = try crypto.material("device.sign", create: false)
                _ = try crypto.material("device.exchange", create: false)
                _ = try crypto.material("tls.key", create: false)
            }
            _ = try crypto.identity()
            store = try EncryptedStore(url: url, crypto: crypto)
            return nil
        case "store.get":
            return try requiredStore().get(collection: string(args, "collection"), id: string(args, "id"))
        case "store.list":
            let beforeCreated = (args["beforeCreated"] as? NSNumber)?.int64Value
            let beforeId = args["beforeId"] as? String
            return try requiredStore().list(
                collection: string(args, "collection"),
                offset: args["offset"] as? Int ?? 0,
                limit: args["limit"] as? Int ?? 10000,
                query: args["query"] as? String ?? "",
                kind: args["kind"] as? String,
                beforeCreated: beforeCreated,
                beforeId: beforeId,
                shouldCancel: shouldCancel
            )
        case "store.commit":
            guard let mutations = args["mutations"] as? [[String: Any]] else { throw NativeFailure.invalid }
            try requiredStore().commit(mutations)
            return nil
        case "crypto.identity": return try crypto.identity()
        case "crypto.admin": return try crypto.adminKey(string(args, "groupId"))
        case "crypto.sign": return try crypto.sign(data(args, "bytes"), group: args["groupId"] as? String)
        case "crypto.verify":
            return crypto.verify(try data(args, "bytes"), signature: try string(args, "signature"),
                publicKey: try string(args, "publicKey"))
        case "crypto.seal":
            guard let header = args["header"] as? [String: Any],
                  let recipients = args["recipients"] as? [[String: Any]] else { throw NativeFailure.invalid }
            return try crypto.seal(header: header, headerBytes: data(args, "headerBytes"),
                plaintext: data(args, "plaintext"), recipients: recipients)
        case "crypto.open":
            guard let envelope = args["envelope"] as? [String: Any] else { throw NativeFailure.invalid }
            let plaintext = try crypto.open(envelope, sourceKey: string(args, "sourceKey"), ownId: string(args, "ownId"))
            let payload = try CryptoService.object(plaintext)
            if payload["kind"] as? String == "image" {
                let raw = try data(payload, "png")
                _ = try ClipboardService.png(raw, limit: 24 * 1024 * 1024)
            }
            return plaintext.base64EncodedString()
        case "network.configure": try network.configure(args); return nil
        case "network.connect": try network.connect(string(args, "id"), pairing: args["pairing"] as? Bool ?? false); return nil
        case "network.send":
            guard let message = args["message"] as? [String: Any] else { throw NativeFailure.invalid }
            try network.send(string(args, "id"), message: message)
            return nil
        case "network.code": return try network.pairingCode(string(args, "id"), transcript: data(args, "transcript"))
        case "network.disconnect": network.disconnect(try string(args, "id")); return nil
        case "network.stop": network.stop(); return nil
        default: throw NativeFailure.invalid
        }
    }

    /// 系统窗口、剪贴板和图片选择器必须在主线程调用。
    private func handleMain(_ method: String, args: [String: Any], result: @escaping FlutterResult) {
        do {
            switch method {
            case "clipboard.capture":
                clipboard.limits(args["capacity"] as? [String: Any] ?? [:])
                result(try clipboard.capture(args["enabled"] as? Bool ?? false,
                    captureCurrent: args["captureCurrent"] as? Bool ?? false))
            case "clipboard.clock": result(clipboard.clock())
            case "clipboard.write":
                guard let content = args["content"] as? [String: Any] else { throw NativeFailure.invalid }
                result(try clipboard.write(content, expected: args["expectedChangeCount"] as? Int))
            case "clipboard.selectImage":
                clipboard.selectImage { [weak self] outcome in
                    switch outcome {
                    case .success(let content): result(content)
                    case .failure(let error): result(self?.failure(error))
                    }
                }
            case "desktop.apply":
                clipboard.limits(args["capacity"] as? [String: Any] ?? [:])
                desktop.apply(args)
                result(["reduceTransparency": NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency,
                    "reduceMotion": NSWorkspace.shared.accessibilityDisplayShouldReduceMotion])
            case "desktop.shortcut":
                let shortcut = args["shortcut"] as? [String: Any] ?? args
                try desktop.shortcut(shortcut)
                result(nil)
            case "desktop.shortcut.prepare":
                let shortcut = args["shortcut"] as? [String: Any] ?? args
                result(["ticket": try desktop.prepareShortcut(shortcut)])
            case "desktop.shortcut.commit":
                try desktop.commitShortcut(string(args, "ticket"))
                result(nil)
            case "desktop.shortcut.rollback":
                desktop.rollbackShortcut(args["ticket"] as? String ?? "")
                result(nil)
            case "desktop.appearancePreview":
                desktop.appearancePreview(args)
                result(nil)
            case "desktop.appearancePreviewEnd":
                desktop.appearancePreviewEnd(args)
                result(nil)
            case "desktop.action":
                desktop.action(args)
                result(nil)
            case "desktop.quit":
                quitting = true
                result(nil)
                if terminationPending { NSApp.reply(toApplicationShouldTerminate: true) }
                else { NSApp.terminate(nil) }
            default: result(FlutterMethodNotImplemented)
            }
        } catch { result(failure(error)) }
    }

    /// 存储初始化失败时不创建无保护替代存储。
    private func requiredStore() throws -> EncryptedStore {
        guard let store else { throw NativeFailure.storage }
        return store
    }

    /// 获取必要字符串参数。
    private func string(_ args: [String: Any], _ key: String) throws -> String {
        guard let value = args[key] as? String else { throw NativeFailure.invalid }
        return value
    }

    /// 解码必要二进制参数。
    private func data(_ args: [String: Any], _ key: String) throws -> Data {
        guard let text = args[key] as? String, let data = Data(base64Encoded: text) else { throw NativeFailure.invalid }
        return data
    }

    /// 用固定中文信息报告错误，不暴露底层异常或正文。
    private func failure(_ error: Error) -> FlutterError {
        switch error {
        case NativeFailure.storage:
            return FlutterError(code: "storage", message: "本机存储无法可靠保存，请检查磁盘空间和目录权限", details: nil)
        case NativeFailure.network:
            return FlutterError(code: "network", message: "局域网连接暂不可用，内容保留在待发队列", details: nil)
        case NativeFailure.captureIdentity:
            return FlutterError(code: "captureIdentity", message: "无法读取系统启动代次，未创建剪贴板历史；请重新启动应用", details: nil)
        case NativeFailure.invalid:
            return FlutterError(code: "invalid", message: "数据格式、图片尺寸或大小不符合当前限制", details: nil)
        case ShortcutFailure.invalid:
            return FlutterError(code: "shortcut", message: "快捷键需要带 ⌘、Ctrl 或 Option 的字母或数字组合", details: nil)
        case ShortcutFailure.conflict:
            return FlutterError(code: "shortcut", message: "快捷键已被其他应用占用，请选择其他组合", details: nil)
        case ShortcutFailure.expired:
            return FlutterError(code: "shortcut", message: "快捷键注册已失效，请重新保存", details: nil)
        case ShortcutFailure.unregisterFailed:
            return FlutterError(code: "shortcut", message: "无法释放旧快捷键，已保留原设置", details: nil)
        default:
            return FlutterError(code: "security", message: "安全校验或密钥访问失败，已停止对应操作", details: nil)
        }
    }
}
