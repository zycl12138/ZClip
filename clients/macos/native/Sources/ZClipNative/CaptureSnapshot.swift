import Foundation

/// 不读取系统资源的快照提交判定，迟到图片不能变成新操作。
public enum CaptureSnapshot {
    /// 比较采集代次、操作编号和监听状态，任何变化都丢弃旧快照。
    public static func valid(generation: Int, currentGeneration: Int, count: Int, currentCount: Int, enabled: Bool) -> Bool {
        enabled && generation == currentGeneration && count == currentCount
    }
}
