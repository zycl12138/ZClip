#include "zclip/native/liquid_shell.h"

#include <algorithm>
#include <cmath>

namespace zclip::native {
namespace {

constexpr double kCornerRadius = 16.0;
constexpr double kMaximumInset = 12.0;
constexpr double kBezierCircle = 0.55228475;
constexpr int kCurveSegments = 12;
constexpr double kShellDuration = 260.0;
constexpr double kMaximumAmountAt = 0.54;
constexpr double kReboundAt = 0.8;
constexpr double kReboundAmount = 0.18;
constexpr double kFadeDuration = 120.0;

/// 追加三次贝塞尔曲线上的采样点，起点已存在于轮廓中。
void AppendCubic(std::vector<ShellPoint>& points, ShellPoint control1,
                 ShellPoint control2, ShellPoint end) {
  const ShellPoint start = points.back();
  for (int index = 1; index <= kCurveSegments; ++index) {
    const double t = static_cast<double>(index) / kCurveSegments;
    const double inverse = 1.0 - t;
    const double a = inverse * inverse * inverse;
    const double b = 3.0 * inverse * inverse * t;
    const double c = 3.0 * inverse * t * t;
    const double d = t * t * t;
    points.push_back(ShellPoint{a * start.x + b * control1.x + c * control2.x +
                                    d * end.x,
                                a * start.y + b * control1.y + c * control2.y +
                                    d * end.y});
  }
}

/// 将贴左边局部轮廓映射到目标窗口边。
ShellPoint MapPoint(double inward, double along, double width, double height,
                    Edge edge) {
  switch (edge) {
    case Edge::kLeft:
      return ShellPoint{inward, along};
    case Edge::kRight:
      return ShellPoint{width - inward, along};
    case Edge::kTop:
      return ShellPoint{along, inward};
    case Edge::kBottom:
      return ShellPoint{along, height - inward};
    case Edge::kNone:
      break;
  }
  return ShellPoint{};
}

}  // namespace

std::vector<ShellPoint> ShellOutline(double width, double height, Edge edge,
                                     double amount) {
  if (edge == Edge::kNone || width <= 0 || height <= 0) return {};
  const bool vertical = edge == Edge::kLeft || edge == Edge::kRight;
  const double inward_extent = vertical ? width : height;
  const double along_extent = vertical ? height : width;
  const double radius =
      std::min(kCornerRadius, std::min(inward_extent, along_extent) / 2.0);
  if (radius <= 0) return {};
  const double clamped = std::min(1.0, std::max(0.0, amount));
  const double inset = std::min(kMaximumInset,
                                std::min(inward_extent, along_extent) * 0.04) *
                       clamped;
  const double middle = along_extent / 2.0;
  const double span = std::min(70.0, along_extent * 0.2);
  const double curve = radius * kBezierCircle;
  const double shoulder_inner = middle - span;
  const double shoulder_outer = middle - span * 0.4;
  const double neck_inner = middle + span;
  const double neck_outer = middle + span * 0.4;

  std::vector<ShellPoint> points;
  points.reserve(8 * kCurveSegments + 10);
  points.push_back(ShellPoint{inset + radius, 0});
  points.push_back(ShellPoint{inward_extent - radius, 0});
  AppendCubic(points, ShellPoint{inward_extent - radius + curve, 0},
              ShellPoint{inward_extent, radius - curve},
              ShellPoint{inward_extent, radius});
  points.push_back(ShellPoint{inward_extent, along_extent - radius});
  AppendCubic(points, ShellPoint{inward_extent, along_extent - radius + curve},
              ShellPoint{inward_extent - radius + curve, along_extent},
              ShellPoint{inward_extent - radius, along_extent});
  points.push_back(ShellPoint{inset + radius, along_extent});
  AppendCubic(points, ShellPoint{inset + radius - curve, along_extent},
              ShellPoint{inset, along_extent - radius + curve},
              ShellPoint{inset, along_extent - radius});
  points.push_back(ShellPoint{inset, neck_inner});
  AppendCubic(points, ShellPoint{inset, middle + span * 0.55},
              ShellPoint{0, middle + span * 0.66},
              ShellPoint{0, neck_outer});
  points.push_back(ShellPoint{0, shoulder_outer});
  AppendCubic(points, ShellPoint{0, middle - span * 0.66},
              ShellPoint{inset, middle - span * 0.55},
              ShellPoint{inset, shoulder_inner});
  points.push_back(ShellPoint{inset, radius});
  AppendCubic(points, ShellPoint{inset, radius - curve},
              ShellPoint{inset + radius - curve, 0},
              ShellPoint{inset + radius, 0});

  std::vector<ShellPoint> mapped;
  mapped.reserve(points.size());
  for (const ShellPoint& point : points) {
    mapped.push_back(
        MapPoint(point.x, point.y, width, height, edge));
  }
  return mapped;
}

double ShellAmount(std::int64_t elapsed_ms) {
  if (elapsed_ms <= 0) return 0;
  if (elapsed_ms >= static_cast<std::int64_t>(kShellDuration)) return 0;
  const double progress = static_cast<double>(elapsed_ms) / kShellDuration;
  if (progress < kMaximumAmountAt) {
    return progress / kMaximumAmountAt;
  }
  if (progress < kReboundAt) {
    const double local = (progress - kMaximumAmountAt) /
                         (kReboundAt - kMaximumAmountAt);
    return 1.0 + (kReboundAmount - 1.0) * local;
  }
  const double local = (progress - kReboundAt) / (1.0 - kReboundAt);
  return kReboundAmount * (1.0 - local);
}

double ShellFade(std::int64_t elapsed_ms) {
  if (elapsed_ms <= 0) return 0.7;
  if (elapsed_ms >= static_cast<std::int64_t>(kFadeDuration)) return 1.0;
  return 0.7 + 0.3 * (static_cast<double>(elapsed_ms) / kFadeDuration);
}

}  // namespace zclip::native
