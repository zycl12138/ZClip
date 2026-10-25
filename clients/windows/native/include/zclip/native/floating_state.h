#ifndef ZCLIP_NATIVE_FLOATING_STATE_H_
#define ZCLIP_NATIVE_FLOATING_STATE_H_

#include <cstdint>
#include <optional>
#include <string>

namespace zclip::native {

/// 矩形使用 DIP 逻辑坐标，支持负屏幕坐标。
struct Rect {
  /// 左上角横坐标。
  double x = 0;
  /// 左上角纵坐标。
  double y = 0;
  /// 宽度。
  double width = 0;
  /// 高度。
  double height = 0;

  /// 返回左边界。
  double left() const { return x; }
  /// 返回上边界。
  double top() const { return y; }
  /// 返回右边界。
  double right() const { return x + width; }
  /// 返回下边界。
  double bottom() const { return y + height; }
  /// 返回中心横坐标。
  double center_x() const { return x + width / 2; }
  /// 返回中心纵坐标。
  double center_y() const { return y + height / 2; }
};

/// 浮窗吸附边缘。
enum class Edge { kNone, kLeft, kRight, kTop, kBottom };

/// 返回边缘的协议字符串。
const char* EdgeName(Edge edge);

/// 将协议字符串转换为边缘。
Edge EdgeFromName(const std::string& name);

/// 不依赖窗口和计时器的浮窗状态机，时间统一使用单调毫秒。
class FloatingState {
 public:
  /// 展开、等待收起、已收起、等待展开、拖动及吸附状态。
  enum class Phase {
    kExpanded,
    kWaitingCollapse,
    kCollapsed,
    kWaitingExpand,
    kDragging,
    kSnapping,
  };

  /// 建立展开状态。
  FloatingState() = default;

  /// 当前呈现阶段，外部只能通过事件推进。
  Phase phase() const { return phase_; }

  /// 取消旧等待，并按窗口实际可见状态恢复。
  void Reset(bool collapsed = false);

  /// 显式唤出取消旧的收起等待，并保留一秒输入保护。
  void Reveal(std::int64_t now);

  /// 只有可见且已固定贴边的稳定窗口需要采样指针。
  bool NeedsPointerPolling(bool visible, bool pinned, bool auto_edge,
                           bool attached) const;

  /// 最近真实键盘操作获得一秒保护。
  void Activity(std::int64_t now);

  /// 开始拖动时取消所有悬停等待。
  void BeginDrag();

  /// 吸附形变完成之前禁止收起。
  void BeginSnap();

  /// 根据指针、弹窗及输入法状态推进，旧计时不会跨状态生效。
  void Advance(std::int64_t now, bool inside, bool enabled, bool blocked);

 private:
  Phase phase_ = Phase::kExpanded;
  std::int64_t deadline_ = 0;
  std::int64_t protected_until_ = 0;
};

/// 浮窗几何规则，供窗口层和纯单元测试共用。
namespace geometry {

/// 将浮窗限制在 300–560 × 300–760 DIP 和工作区内。
Rect Clamped(Rect frame, Rect work);

/// 在 24 DIP 内选择唯一最近边缘。
Edge NearestEdge(Rect frame, Rect work);

/// 已吸附边缘使用 36 DIP 释放阈值，靠近其他边不丢弃原接触。
Edge DockingEdge(Rect frame, Rect work, Edge previous);

/// 判断是否已离开指定边缘超过释放阈值。
bool IsReleased(Rect frame, const Rect& work, Edge edge);

/// 将窗口精确贴齐指定工作区边缘。
Rect Aligned(Rect frame, Rect work, Edge edge);

/// 按实际窗口位置判断是否已贴齐。
bool IsAligned(Rect frame, Rect work, Edge edge, double tolerance = 0.5);

/// 返回把手向内延伸 16 DIP 的纯计算感应区。
Rect HoverRegion(Rect frame, Edge edge, double extension = 16);

/// 计算收起后的 8 DIP 边缘把手矩形。
Rect CollapsedFrame(Rect expanded, Rect work, Edge edge,
                    double handle = 8, double length = 70);

}  // namespace geometry

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_FLOATING_STATE_H_
