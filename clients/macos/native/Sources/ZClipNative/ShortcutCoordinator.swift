import Foundation

/// 全局快捷键事务和解析的受控错误类型。
public enum ShortcutFailure: Error, Equatable {
    /// 快捷键格式非法或缺少主修饰键。
    case invalid
    /// 快捷键已被其他应用或系统占用。
    case conflict
    /// 提交或回滚票据已失效。
    case expired
    /// 无法可靠释放原有全局快捷键。
    case unregisterFailed
}

/// 规范化的 macOS 快捷键规格，消除缺失 false 修饰键导致的误判冲突。
public struct ShortcutSpec: Equatable, Hashable {
    /// macOS 默认唤出快捷键 `⌘⇧V`。
    public static let macOSDefault = ShortcutSpec(
        key: "v",
        keyCode: 9,
        meta: true,
        ctrl: false,
        alt: false,
        shift: true
    )

    /// 按键小写字符（a-z 或 0-9）。
    public let key: String
    /// macOS Carbon 虚拟键码。
    public let keyCode: UInt32
    /// 是否包含 Command 键。
    public let meta: Bool
    /// 是否包含 Control 键。
    public let ctrl: Bool
    /// 是否包含 Option 键。
    public let alt: Bool
    /// 是否包含 Shift 键。
    public let shift: Bool

    /// 使用规范化字段创建快捷键规格。
    public init(
        key: String,
        keyCode: UInt32,
        meta: Bool,
        ctrl: Bool,
        alt: Bool,
        shift: Bool
    ) {
        self.key = key
        self.keyCode = keyCode
        self.meta = meta
        self.ctrl = ctrl
        self.alt = alt
        self.shift = shift
    }

    /// 字母和数字对应的 macOS 虚拟键码表。
    private static let keyCodes: [String: UInt32] = [
        "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
        "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
        "3": 20, "4": 21, "6": 22, "5": 23, "9": 25, "7": 26, "8": 28, "0": 29,
        "o": 31, "u": 32, "i": 34, "p": 35, "l": 37, "j": 38, "k": 40, "n": 45, "m": 46,
    ]

    /// 解析设置映射为规范化规格；必须包含单个字母/数字及至少一个主修饰键。
    public static func parse(_ value: [String: Any]) throws -> ShortcutSpec {
        guard let rawKey = value["key"] as? String else {
            throw ShortcutFailure.invalid
        }
        let normalized = rawKey.lowercased()
        guard let code = keyCodes[normalized] else {
            throw ShortcutFailure.invalid
        }
        let meta = value["meta"] as? Bool == true
        let ctrl = value["ctrl"] as? Bool == true
        let alt = value["alt"] as? Bool == true
        let shift = value["shift"] as? Bool == true
        guard meta || ctrl || alt else {
            throw ShortcutFailure.invalid
        }
        return ShortcutSpec(
            key: normalized,
            keyCode: code,
            meta: meta,
            ctrl: ctrl,
            alt: alt,
            shift: shift
        )
    }
}

/// 快捷键两阶段事务协调器：prepare 保留旧组合，commit 释放旧组合，rollback 仅撤销新组合。
public final class ShortcutCoordinator<Handle> {
    private struct Pending {
        let id: UInt32?
        let handle: Handle?
        let spec: ShortcutSpec
        let unchanged: Bool
    }

    private let registerHotKey: (ShortcutSpec, UInt32) -> Handle?
    private let unregisterHotKey: (Handle) -> Bool
    private var activeHandle: Handle?
    private var activeHotKeyID: UInt32?
    private var activeShortcut: ShortcutSpec?
    private var serial: UInt32 = 0
    private var pending: [String: Pending] = [:]

    /// 注入底层注册和注销回调，供真实 Carbon 热键与纯内存单元测试共用。
    public init(
        register: @escaping (ShortcutSpec, UInt32) -> Handle?,
        unregister: @escaping (Handle) -> Bool
    ) {
        self.registerHotKey = register
        self.unregisterHotKey = unregister
    }

    /// 当前已提交生效的快捷键规格。
    public var activeSpec: ShortcutSpec? { activeShortcut }

    /// 当前已提交生效的快捷键序号。
    public var activeID: UInt32? { activeHotKeyID }

    /// 是否存在尚未提交或回滚的快捷键事务。
    public var hasPending: Bool { !pending.isEmpty }

    /// 分配非零单调快捷键序号。
    private func nextSerial() -> UInt32 {
        serial &+= 1
        if serial == 0 { serial = 1 }
        return serial
    }

    /// 第一阶段：校验并临时注册新组合，旧组合保持可用直到 commit。
    public func prepare(_ value: [String: Any]) throws -> String {
        let spec = try ShortcutSpec.parse(value)
        let ticket = UUID().uuidString
        if activeHandle != nil && activeShortcut == spec {
            pending[ticket] = Pending(id: nil, handle: nil, spec: spec, unchanged: true)
            return ticket
        }
        let id = nextSerial()
        guard let handle = registerHotKey(spec, id) else {
            throw ShortcutFailure.conflict
        }
        pending[ticket] = Pending(id: id, handle: handle, spec: spec, unchanged: false)
        return ticket
    }

    /// 第二阶段：设置落盘成功后释放旧组合并正式切换至新组合。
    public func commit(_ ticket: String) throws {
        guard let entry = pending.removeValue(forKey: ticket) else {
            throw ShortcutFailure.expired
        }
        if entry.unchanged {
            activeShortcut = entry.spec
            return
        }
        if let oldHandle = activeHandle, !unregisterHotKey(oldHandle) {
            // 旧组合无法可靠注销时撤销刚准备的新组合，避免双热键残留。
            if let newHandle = entry.handle {
                _ = unregisterHotKey(newHandle)
            }
            throw ShortcutFailure.unregisterFailed
        }
        activeHandle = entry.handle
        activeHotKeyID = entry.id
        activeShortcut = entry.spec
    }

    /// 撤销尚未提交的新组合，旧组合维持原状。
    public func rollback(_ ticket: String) {
        guard let entry = pending.removeValue(forKey: ticket) else { return }
        if let handle = entry.handle {
            _ = unregisterHotKey(handle)
        }
    }

    /// 启动或桌面刷新时按需应用快捷键；缺省配置回退 macOS 默认组合，事务进行中跳过。
    public func applyIfNeeded(_ value: [String: Any]?) throws {
        guard pending.isEmpty else { return }
        let spec = try value.map(ShortcutSpec.parse) ?? ShortcutSpec.macOSDefault
        if activeHandle != nil && activeShortcut == spec { return }
        let id = nextSerial()
        guard let newHandle = registerHotKey(spec, id) else {
            throw ShortcutFailure.conflict
        }
        if let oldHandle = activeHandle, !unregisterHotKey(oldHandle) {
            _ = unregisterHotKey(newHandle)
            throw ShortcutFailure.unregisterFailed
        }
        activeHandle = newHandle
        activeHotKeyID = id
        activeShortcut = spec
    }

    /// 判断收到的系统热键事件是否属于当前已提交快捷键。
    public func matchesActive(hotKeyID: UInt32) -> Bool {
        activeHandle != nil && activeHotKeyID == hotKeyID
    }

    /// 退出时注销当前与所有未提交的快捷键。
    public func shutdown() {
        for entry in pending.values {
            if let handle = entry.handle {
                _ = unregisterHotKey(handle)
            }
        }
        pending.removeAll()
        if let oldHandle = activeHandle {
            _ = unregisterHotKey(oldHandle)
        }
        activeHandle = nil
        activeHotKeyID = nil
        activeShortcut = nil
    }
}
