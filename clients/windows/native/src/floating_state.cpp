#include "zclip/native/floating_state.h"

#include <algorithm>
#include <cmath>

namespace zclip::native {

const char* EdgeName(Edge edge) {
  switch (edge) {
    case Edge::kLeft:
      return "left";
    case Edge::kRight:
      return "right";
    case Edge::kTop:
      return "top";
    case Edge::kBottom:
      return "bottom";
    case Edge::kNone:
      return "";
  }
  return "";
}

Edge EdgeFromName(const std::string& name) {
  if (name == "left") return Edge::kLeft;
  if (name == "right") return Edge::kRight;
  if (name == "top") return Edge::kTop;
  if (name == "bottom") return Edge::kBottom;
  return Edge::kNone;
}

void FloatingState::Reset(bool collapsed) {
  phase_ = collapsed ? Phase::kCollapsed : Phase::kExpanded;
  deadline_ = 0;
}

void FloatingState::Reveal(std::int64_t now) {
  Reset();
  Activity(now);
}

bool FloatingState::NeedsPointerPolling(bool visible, bool pinned, bool auto_edge,
                                        bool attached) const {
  return visible && pinned && auto_edge && attached &&
         phase_ != Phase::kDragging && phase_ != Phase::kSnapping;
}

void FloatingState::Activity(std::int64_t now) { protected_until_ = now + 1000; }

void FloatingState::BeginDrag() {
  phase_ = Phase::kDragging;
  deadline_ = 0;
}

void FloatingState::BeginSnap() {
  phase_ = Phase::kSnapping;
  deadline_ = 0;
}

void FloatingState::Advance(std::int64_t now, bool inside, bool enabled,
                            bool blocked) {
  if (phase_ == Phase::kDragging || phase_ == Phase::kSnapping) return;
  if (phase_ == Phase::kCollapsed || phase_ == Phase::kWaitingExpand) {
    if (!enabled) {
      Reset();
      return;
    }
    if (!inside) {
      Reset(true);
      return;
    }
    if (phase_ == Phase::kCollapsed) {
      phase_ = Phase::kWaitingExpand;
      deadline_ = now + 80;
    }
    if (now >= deadline_) Reset();
    return;
  }
  if (inside || !enabled || blocked || now < protected_until_) {
    Reset();
    return;
  }
  if (phase_ == Phase::kExpanded) {
    phase_ = Phase::kWaitingCollapse;
    deadline_ = now + 220;
  }
  if (now >= deadline_) Reset(true);
}

namespace geometry {
namespace {

/// 计算矩形到指定边的距离。
double Distance(Rect frame, Rect work, Edge edge) {
  switch (edge) {
    case Edge::kLeft:
      return std::abs(frame.left() - work.left());
    case Edge::kRight:
      return std::abs(frame.right() - work.right());
    case Edge::kTop:
      return std::abs(frame.top() - work.top());
    case Edge::kBottom:
      return std::abs(frame.bottom() - work.bottom());
    case Edge::kNone:
      return 1e9;
  }
  return 1e9;
}

}  // namespace

Rect Clamped(Rect frame, Rect work) {
  const double width = std::min(std::max(frame.width, 300.0),
                                std::min(560.0, work.width));
  const double height = std::min(std::max(frame.height, 300.0),
                                 std::min(760.0, work.height));
  return Rect{std::min(std::max(frame.x, work.left()),
                       work.right() - width),
              std::min(std::max(frame.y, work.top()), work.bottom() - height),
              width, height};
}

Edge NearestEdge(Rect frame, Rect work) {
  Edge best = Edge::kNone;
  double distance = 25.0;
  for (const Edge edge :
       {Edge::kLeft, Edge::kRight, Edge::kTop, Edge::kBottom}) {
    const double current = Distance(frame, work, edge);
    if (current < distance) {
      distance = current;
      best = edge;
    }
  }
  return best;
}

bool IsReleased(Rect frame, const Rect& work, Edge edge) {
  const Rect target = Aligned(frame, work, edge);
  if (edge == Edge::kLeft || edge == Edge::kRight) {
    return std::abs(frame.left() - target.left()) > 36;
  }
  if (edge == Edge::kTop || edge == Edge::kBottom) {
    return std::abs(frame.top() - target.top()) > 36;
  }
  return true;
}

Edge DockingEdge(Rect frame, Rect work, Edge previous) {
  if (previous != Edge::kNone && !IsReleased(frame, work, previous)) {
    return previous;
  }
  return NearestEdge(frame, work);
}

Rect Aligned(Rect frame, Rect work, Edge edge) {
  Rect result = frame;
  switch (edge) {
    case Edge::kLeft:
      result.x = work.left();
      break;
    case Edge::kRight:
      result.x = work.right() - frame.width;
      break;
    case Edge::kTop:
      result.y = work.top();
      break;
    case Edge::kBottom:
      result.y = work.bottom() - frame.height;
      break;
    case Edge::kNone:
      break;
  }
  return result;
}

bool IsAligned(Rect frame, Rect work, Edge edge, double tolerance) {
  const Rect target = Aligned(frame, work, edge);
  return std::abs(target.left() - frame.left()) <= tolerance &&
         std::abs(target.top() - frame.top()) <= tolerance;
}

Rect HoverRegion(Rect frame, Edge edge, double extension) {
  Rect result = frame;
  switch (edge) {
    case Edge::kLeft:
      result.width += extension;
      break;
    case Edge::kRight:
      result.x -= extension;
      result.width += extension;
      break;
    case Edge::kBottom:
      result.height += extension;
      break;
    case Edge::kTop:
      result.y -= extension;
      result.height += extension;
      break;
    case Edge::kNone:
      break;
  }
  return result;
}

Rect CollapsedFrame(Rect expanded, Rect work, Edge edge, double handle,
                    double length) {
  const bool horizontal = edge == Edge::kTop || edge == Edge::kBottom;
  Rect frame{expanded.center_x() - (horizontal ? length / 2 : handle / 2),
             expanded.center_y() - (horizontal ? handle / 2 : length / 2),
             horizontal ? length : handle, horizontal ? handle : length};
  switch (edge) {
    case Edge::kLeft:
      frame.x = work.left();
      break;
    case Edge::kRight:
      frame.x = work.right() - handle;
      break;
    case Edge::kTop:
      frame.y = work.top();
      break;
    case Edge::kBottom:
      frame.y = work.bottom() - handle;
      break;
    case Edge::kNone:
      break;
  }
  return frame;
}

}  // namespace geometry

}  // namespace zclip::native
