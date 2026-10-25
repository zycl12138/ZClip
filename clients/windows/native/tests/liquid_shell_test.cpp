#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <utility>
#include <vector>

#include "zclip/native/liquid_shell.h"

using zclip::native::Edge;
using zclip::native::ShellAmount;
using zclip::native::ShellFade;
using zclip::native::ShellOutline;
using zclip::native::ShellPoint;

namespace {

/// 判断点是否位于多边形内部，用于验证肩部真实内收。
bool Inside(const std::vector<ShellPoint>& polygon, double x, double y) {
  bool inside = false;
  for (size_t index = 0, previous = polygon.size() - 1;
       index < polygon.size(); previous = index++) {
    const ShellPoint& current = polygon[index];
    const ShellPoint& last = polygon[previous];
    if ((current.y > y) != (last.y > y)) {
      const double offset =
          (last.x - current.x) * (y - current.y) / (last.y - current.y) +
          current.x;
      if (x < offset) inside = !inside;
    }
  }
  return inside;
}

/// 计算轮廓在指定轴上的最小值和最大值。
std::pair<double, double> Range(const std::vector<ShellPoint>& points,
                                bool horizontal) {
  double low = 1e9;
  double high = -1e9;
  for (const ShellPoint& point : points) {
    const double value = horizontal ? point.x : point.y;
    low = std::min(low, value);
    high = std::max(high, value);
  }
  return {low, high};
}

}  // namespace

/// 四个边都能生成完整闭合轮廓，且不扩大窗口包围盒。
TEST(LiquidShellTest, FourEdgesStayInsideWindowBounds) {
  for (const Edge edge :
       {Edge::kLeft, Edge::kRight, Edge::kTop, Edge::kBottom}) {
    const auto rest = ShellOutline(380, 510, edge, 0);
    ASSERT_GT(rest.size(), 60u) << "缺边: " << static_cast<int>(edge);
    const auto [min_x, max_x] = Range(rest, true);
    const auto [min_y, max_y] = Range(rest, false);
    EXPECT_NEAR(min_x, 0, 0.001);
    EXPECT_NEAR(max_x, 380, 0.001);
    EXPECT_NEAR(min_y, 0, 0.001);
    EXPECT_NEAR(max_y, 510, 0.001);
    const auto joined = ShellOutline(380, 510, edge, 1);
    EXPECT_GE(joined.size(), rest.size());
    for (const ShellPoint& point : joined) {
      EXPECT_GE(point.x, -0.001);
      EXPECT_GE(point.y, -0.001);
      EXPECT_LE(point.x, 380.001);
      EXPECT_LE(point.y, 510.001);
    }
  }
}

/// 最大内收时贴边中部仍接触边缘，肩部向内收拢，中心正文区域不被裁掉。
TEST(LiquidShellTest, NeckTouchesEdgeAndShouldersRetract) {
  const auto outline = ShellOutline(380, 510, Edge::kLeft, 1);
  EXPECT_TRUE(Inside(outline, 25, 255));
  EXPECT_TRUE(Inside(outline, 0.5, 255));
  EXPECT_FALSE(Inside(outline, 0.5, 20));
  EXPECT_FALSE(Inside(outline, 9, 20));
  const auto [min_x, max_x] = Range(outline, true);
  EXPECT_NEAR(min_x, 0, 0.001);
  EXPECT_NEAR(max_x, 380, 0.001);
}

/// 右侧与左侧镜像，顶部与底部镜像。
TEST(LiquidShellTest, OppositeEdgesAreMirrored) {
  const auto left = ShellOutline(380, 510, Edge::kLeft, 1);
  const auto right = ShellOutline(380, 510, Edge::kRight, 1);
  ASSERT_EQ(left.size(), right.size());
  for (size_t index = 0; index < left.size(); ++index) {
    EXPECT_NEAR(left[index].x, 380 - right[index].x, 0.001);
    EXPECT_NEAR(left[index].y, right[index].y, 0.001);
  }
  std::vector<ShellPoint> transposed;
  for (const ShellPoint& point : left) {
    transposed.push_back(ShellPoint{point.y, point.x});
  }
  const auto top = ShellOutline(510, 380, Edge::kTop, 1);
  ASSERT_EQ(transposed.size(), top.size());
  for (size_t index = 0; index < top.size(); ++index) {
    EXPECT_NEAR(transposed[index].x, top[index].x, 0.001);
    EXPECT_NEAR(transposed[index].y, top[index].y, 0.001);
  }
  const auto bottom = ShellOutline(510, 380, Edge::kBottom, 1);
  for (size_t index = 0; index < bottom.size(); ++index) {
    EXPECT_NEAR(bottom[index].x, top[index].x, 0.001);
    EXPECT_NEAR(bottom[index].y, 380 - top[index].y, 0.001);
  }
}

/// 140ms 达到最大形变，208ms 回弹到 18%，260ms 完全复位。
TEST(LiquidShellTest, AnimationKeyframesReboundAndRest) {
  EXPECT_DOUBLE_EQ(ShellAmount(-1), 0);
  EXPECT_DOUBLE_EQ(ShellAmount(0), 0);
  EXPECT_NEAR(ShellAmount(140), 1, 0.01);
  EXPECT_NEAR(ShellAmount(208), 0.18, 0.001);
  EXPECT_NEAR(ShellAmount(259), 0.003, 0.005);
  EXPECT_DOUBLE_EQ(ShellAmount(260), 0);
  EXPECT_DOUBLE_EQ(ShellAmount(1000), 0);
}

/// 减少动态效果时背景遮罩 120ms 从 70% 淡入到 100%。
TEST(LiquidShellTest, ReducedMotionFadeIsShortAndMonotonic) {
  EXPECT_DOUBLE_EQ(ShellFade(0), 0.7);
  EXPECT_NEAR(ShellFade(60), 0.85, 0.001);
  EXPECT_DOUBLE_EQ(ShellFade(120), 1);
  EXPECT_DOUBLE_EQ(ShellFade(500), 1);
  EXPECT_LT(ShellFade(20), ShellFade(40));
}

/// 非贴边或非法尺寸不生成轮廓，交由普通圆角路径处理。
TEST(LiquidShellTest, InvalidInputFallsBack) {
  EXPECT_TRUE(ShellOutline(380, 510, Edge::kNone, 1).empty());
  EXPECT_TRUE(ShellOutline(0, 510, Edge::kLeft, 1).empty());
  EXPECT_TRUE(ShellOutline(380, 0, Edge::kLeft, 1).empty());
}
