import Foundation

/// 不依赖真实窗口与计时器的浮窗状态机，时间统一使用单调毫秒。
public struct FloatingState {
    /// 展开、等待收起、已收起、等待展开及拖动状态。
    public enum Phase { case expanded, waitingCollapse, collapsed, waitingExpand, dragging, snapping }
    /// 当前呈现阶段，外部只能通过事件推进。
    public private(set) var phase: Phase = .expanded
    private var deadline = 0
    private var protectedUntil = 0

    /// 建立展开状态。
    public init() {}

    /// 取消旧等待，并按窗口实际可见状态恢复。
    public mutating func reset(collapsed: Bool = false) {
        phase = collapsed ? .collapsed : .expanded
        deadline = 0
    }

    /// 显式唤出取消旧的收起等待，为用户后续输入保留操作时间。
    public mutating func reveal(at now: Int) {
        reset()
        activity(at: now)
    }

    /// 只有可见且已固定贴边的稳定窗口需要采样指针，拖动及吸附由事件推进。
    public func needsPointerPolling(visible: Bool, pinned: Bool, autoEdge: Bool, attached: Bool) -> Bool {
        visible && pinned && autoEdge && attached && phase != .dragging && phase != .snapping
    }

    /// 最近真实键盘操作获得一秒保护，搜索焦点本身不参与判断。
    public mutating func activity(at now: Int) { protectedUntil = now + 1000 }

    /// 开始拖动时取消所有悬停等待。
    public mutating func beginDrag() { phase = .dragging; deadline = 0 }

    /// 吸附形变完成之前禁止收起。
    public mutating func beginSnap() { phase = .snapping; deadline = 0 }

    /// 根据指针、弹窗及输入法状态推进，旧计时不会跨状态生效。
    public mutating func advance(at now: Int, inside: Bool, enabled: Bool, blocked: Bool) {
        if phase == .dragging || phase == .snapping { return }
        if phase == .collapsed || phase == .waitingExpand {
            if !enabled { reset(); return }
            if !inside { reset(collapsed: true); return }
            if phase == .collapsed { phase = .waitingExpand; deadline = now + 80 }
            if now >= deadline { reset() }
        } else {
            if inside || !enabled || blocked || now < protectedUntil { reset(); return }
            if phase == .expanded { phase = .waitingCollapse; deadline = now + 220 }
            if now >= deadline { reset(collapsed: true) }
        }
    }
}

/// 原生材质策略保留用户偏好，系统减少透明度时只改变实际效果。
public enum FloatingMaterial {
    /// 决定是否真正启用透明背景。
    public static func enabled(preference: Bool?, reduceTransparency: Bool) -> Bool {
        (preference ?? true) && !reduceTransparency
    }
}
