import Foundation

/// 复制反馈请求绑定状态机：不依赖真实窗口，供单元测试与 DesktopService 复用。
/// 时间语义由调用方驱动（展示代次 + 手动触发延迟任务），这里只做纯状态判断。
public struct CopyFeedbackState {
    /// 固定浮窗成功反馈的保护时长：必须覆盖界面完整的"已复制"展示期。
    public static let pinnedHoldInterval: TimeInterval = 1.2

    /// 当前反馈保护中的请求标识。
    public private(set) var activeRequest: String?
    /// 反馈保护是否生效（自动收起暂停）。
    public private(set) var protecting: Bool
    /// 当前展示代次；关闭、重新唤出等使旧回调失效。
    public private(set) var generation: Int

    /// 建立空闲状态。
    public init() {
        activeRequest = nil
        protecting = false
        generation = 0
    }

    /// 当前请求是否应处理该阶段：begin 总是接受（新请求替换旧请求），
    /// succeeded/failed 必须匹配当前请求，cancelled 只清理匹配请求。
    public func accepts(requestId: String, phase: String) -> Bool {
        if phase == "begin" || phase == "cancelled" { return true }
        guard let active = activeRequest else { return false }
        return requestId == active
    }

    /// 处理一次反馈命令，返回应当执行的关闭动作。
    /// - Returns: `.closePanel` 临时浮窗延迟到期应关闭；`.none` 无窗口动作。
    @discardableResult
    public mutating func handle(requestId: String, phase: String, pinned: Bool, visible: Bool) -> Action {
        guard accepts(requestId: requestId, phase: phase) else { return .none }
        switch phase {
        case "begin":
            generation += 1
            activeRequest = requestId
            protecting = true
            return .none
        case "succeeded":
            guard protecting else { return .none }
            if pinned || !visible {
                // 固定浮窗保留，保护完整反馈展示期后由调用方释放。
                return .holdThenRelease
            }
            // 临时浮窗延迟关闭；执行前由调用方按代次与固定状态复核。
            return .closePanel
        case "failed", "cancelled":
            // cancelled 只清理匹配请求，不能影响其他请求。
            guard requestId == activeRequest else { return .none }
            generation += 1
            activeRequest = nil
            protecting = false
            return .none
        default:
            return .none
        }
    }

    /// 延迟任务到期：仅当代次与请求都匹配且仍未固定、仍可见时关闭。
    public mutating func delayedCloseMatches(requestId: String, generation: Int, pinned: Bool) -> Bool {
        guard self.generation == generation, activeRequest == requestId, protecting else { return false }
        if pinned {
            // 等待期间切换为固定：浮窗保留，反馈请求与保护一并结束。
            activeRequest = nil
            protecting = false
            return false
        }
        activeRequest = nil
        protecting = false
        return true
    }

    /// 固定浮窗反馈展示期结束后恢复自动收起判断。
    public mutating func releaseProtection() {
        protecting = false
    }

    /// 关闭、隐藏或重新唤出：旧请求与调度全部失效。
    public mutating func invalidate() {
        generation += 1
        activeRequest = nil
        protecting = false
    }

    /// 反馈命令对应的窗口动作。
    public enum Action {
        case none
        case closePanel
        case holdThenRelease
    }
}
