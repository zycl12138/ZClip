import Foundation

/// 与真实显示器和窗口无关的浮窗几何规则，供原生窗口和单元测试共用。
public enum FloatingGeometry {
    /// 根据逻辑工作区限制尺寸及位置，兼容负坐标和小型显示器。
    public static func clamped(_ frame: CGRect, to work: CGRect) -> CGRect {
        let width = min(max(frame.width, 300), min(560, work.width))
        let height = min(max(frame.height, 300), min(760, work.height))
        return CGRect(x: min(max(frame.minX, work.minX), work.maxX - width),
            y: min(max(frame.minY, work.minY), work.maxY - height), width: width, height: height)
    }

    /// 在 24 个逻辑像素内选择唯一最近边缘，固定和贴边开关由调用方判断。
    public static func nearestEdge(_ frame: CGRect, in work: CGRect) -> String? {
        let distances: [(String, CGFloat)] = [("left", abs(frame.minX - work.minX)),
            ("right", abs(frame.maxX - work.maxX)), ("top", abs(frame.maxY - work.maxY)),
            ("bottom", abs(frame.minY - work.minY))]
        return distances.min(by: { $0.1 < $1.1 }).flatMap { $0.1 <= 24 ? $0.0 : nil }
    }
    /// 已吸附边缘使用更宽释放阈值，避免拖动边界抖动。
    public static func dockingEdge(_ frame: CGRect, in work: CGRect, previous: String?) -> String? {
        if let previous, !isReleased(frame, from: previous, in: work) { return previous }
        return nearestEdge(frame, in: work)
    }

    /// 只核对是否离开原吸附边，靠近另一条边不应保留旧接触资格。
    public static func isReleased(_ frame: CGRect, from edge: String, in work: CGRect) -> Bool {
        let target = aligned(frame, edge: edge, in: work)
        switch edge {
        case "left", "right": return abs(frame.minX - target.minX) > 36
        case "top", "bottom": return abs(frame.minY - target.minY) > 36
        default: return true
        }
    }

    /// 将预览或窗口精确贴齐指定工作区边缘。
    public static func aligned(_ frame: CGRect, edge: String, in work: CGRect) -> CGRect {
        var result = frame
        switch edge {
        case "left": result.origin.x = work.minX
        case "right": result.origin.x = work.maxX - frame.width
        case "top": result.origin.y = work.maxY - frame.height
        case "bottom": result.origin.y = work.minY
        default: break
        }
        return result
    }

    /// 按实际窗口位置判断是否已贴齐，动画进度本身不代表接触成功。
    public static func isAligned(_ frame: CGRect, edge: String, in work: CGRect) -> Bool {
        let target = aligned(frame, edge: edge, in: work)
        return abs(target.minX - frame.minX) <= 0.5 && abs(target.minY - frame.minY) <= 0.5
    }

    /// 把手向屏幕内延伸十六像素的纯计算区域，不创建输入窗口。
    public static func hoverRegion(_ frame: CGRect, edge: String?) -> CGRect {
        var result = frame
        switch edge {
        case "left": result.size.width += 16
        case "right": result.origin.x -= 16; result.size.width += 16
        case "bottom": result.size.height += 16
        case "top": result.origin.y -= 16; result.size.height += 16
        default: break
        }
        return result
    }
}
