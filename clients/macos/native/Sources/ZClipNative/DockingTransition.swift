import Foundation

/// 吸附动画的短生命周期票据，关闭和新拖动会使旧回调失效。
public struct DockingTransition {
    /// 当前交互代次，不保存到磁盘。
    public private(set) var generation = 0
    /// 是否仍处于有效动画中。
    public private(set) var active = false
    private var contacted = false

    /// 创建空闲动画状态。
    public init() {}

    /// 开始新过渡并返回仅本次有效的票据。
    public mutating func begin() -> Int {
        generation += 1
        active = true
        contacted = false
        return generation
    }

    /// 取消后所有旧动画及触觉回调都失效。
    public mutating func cancel() { generation += 1; active = false }

    /// 只在实际贴齐时消费一次触觉资格，关闭开关不产生延后补振。
    public mutating func contact(_ ticket: Int, aligned: Bool, haptics: Bool) -> Bool {
        guard active, generation == ticket, aligned, !contacted else { return false }
        contacted = true
        return haptics
    }

    /// 仅当前动画完成后才允许开启自动收起计时。
    public mutating func finish(_ ticket: Int) -> Bool {
        guard active, generation == ticket else { return false }
        active = false
        return true
    }
    /// 以虚拟或真实单调时间采样位置；正文尺寸恒定，减少动态效果时直接贴齐。
    public static func sample(from: CGRect, to: CGRect, elapsed: Int, reduceMotion: Bool)
        -> (frame: CGRect, contact: Bool, finished: Bool) {
        let progress = reduceMotion ? 1.0 : min(1, max(0, Double(elapsed) / 140))
        let eased = 1 - pow(1 - progress, 3)
        let frame = CGRect(x: from.minX + (to.minX - from.minX) * eased,
            y: from.minY + (to.minY - from.minY) * eased, width: to.width, height: to.height)
        return (frame, progress >= 1, elapsed >= (reduceMotion ? 120 : 260))
    }

}
