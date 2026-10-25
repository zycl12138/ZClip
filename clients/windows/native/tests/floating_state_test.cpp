#include <gtest/gtest.h>

#include "zclip/native/floating_state.h"

using zclip::native::Edge;
using zclip::native::FloatingState;
using namespace zclip::native::geometry;

/// 验证收起、展开和输入保护的纯时间语义。
TEST(FloatingStateTest, CollapsesAfterDelayAndExpandsOnHover) {
  FloatingState state;
  state.Reset();
  state.Advance(1000, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kWaitingCollapse));
  state.Advance(1221, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kCollapsed));

  state.Advance(1300, true, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kWaitingExpand));
  state.Advance(1380, true, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kExpanded));
}

/// 真实输入保护一秒，焦点本身不在纯状态机中续期。
TEST(FloatingStateTest, ProtectsRecentInput) {
  FloatingState state;
  state.Activity(5000);
  state.Advance(5500, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kExpanded));
  state.Advance(6001, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kWaitingCollapse));
}

/// 拖动与吸附期间不收起，也不启动指针采样。
TEST(FloatingStateTest, DragAndSnapBlockCollapseAndPolling) {
  FloatingState state;
  state.BeginDrag();
  state.Advance(10000, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kDragging));
  EXPECT_FALSE(state.NeedsPointerPolling(true, true, true, true));
  state.Reset();
  state.BeginSnap();
  state.Advance(20000, false, true, false);
  EXPECT_EQ(static_cast<int>(state.phase()), static_cast<int>(FloatingState::Phase::kSnapping));
  EXPECT_FALSE(state.NeedsPointerPolling(true, true, true, true));
  state.Reset();
  EXPECT_TRUE(state.NeedsPointerPolling(true, true, true, true));
  EXPECT_FALSE(state.NeedsPointerPolling(false, true, true, true));
}

/// 几何规则按 24/36 DIP 和边界裁剪执行。
TEST(FloatingGeometryTest, SnapsWithinThresholdAndReleasesPastThreshold) {
  const zclip::native::Rect work{0, 0, 1920, 1040};
  const zclip::native::Rect frame{8, 300, 380, 510};
  EXPECT_EQ(static_cast<int>(NearestEdge(frame, work)), static_cast<int>(Edge::kLeft));
  EXPECT_EQ(static_cast<int>(DockingEdge(frame, work, Edge::kNone)), static_cast<int>(Edge::kLeft));
  const zclip::native::Rect aligned = Aligned(frame, work, Edge::kLeft);
  EXPECT_EQ(aligned.x, 0);
  EXPECT_TRUE(IsAligned(aligned, work, Edge::kLeft));
  EXPECT_FALSE(IsReleased(aligned, work, Edge::kLeft));
  zclip::native::Rect moved = aligned;
  moved.x = 40;
  EXPECT_TRUE(IsReleased(moved, work, Edge::kLeft));
  EXPECT_EQ(static_cast<int>(NearestEdge(moved, work)), static_cast<int>(Edge::kNone));
}

/// 浮窗尺寸受 300-560 和 300-760 限制并保持在负坐标工作区内。
TEST(FloatingGeometryTest, ClampsSizeAndNegativeCoordinates) {
  const zclip::native::Rect work{-2560, -200, 2560, 1080};
  const zclip::native::Rect frame{-5000, -5000, 900, 900};
  const zclip::native::Rect clamped = Clamped(frame, work);
  EXPECT_GE(clamped.width, 300);
  EXPECT_LE(clamped.width, 560);
  EXPECT_GE(clamped.height, 300);
  EXPECT_LE(clamped.height, 760);
  EXPECT_GE(clamped.left(), work.left());
  EXPECT_LE(clamped.right(), work.right());
  EXPECT_GE(clamped.top(), work.top());
  EXPECT_LE(clamped.bottom(), work.bottom());
}

/// 收起把手保持 8 DIP 并贴合边缘。
TEST(FloatingGeometryTest, BuildsCollapsedHandleAtEdge) {
  const zclip::native::Rect work{0, 0, 1920, 1040};
  const zclip::native::Rect expanded{1540, 300, 380, 510};
  const zclip::native::Rect handle =
      CollapsedFrame(expanded, work, Edge::kRight, 8, 70);
  EXPECT_EQ(handle.width, 8);
  EXPECT_EQ(handle.height, 70);
  EXPECT_EQ(handle.right(), work.right());
  const zclip::native::Rect hover = HoverRegion(handle, Edge::kRight, 16);
  EXPECT_FALSE(hover.width < 16);
}
