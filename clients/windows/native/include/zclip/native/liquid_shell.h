#ifndef ZCLIP_NATIVE_LIQUID_SHELL_H_
#define ZCLIP_NATIVE_LIQUID_SHELL_H_

#include <cstdint>
#include <vector>

#include "zclip/native/floating_state.h"

namespace zclip::native {

/// 窗口局部坐标点，单位 DIP，原点在左上角。
struct ShellPoint {
  /// 横坐标。
  double x = 0;
  /// 纵坐标。
  double y = 0;
};

/// 生成贴齐外壳轮廓；只在贴边侧产生颈部与肩部内收，其余三边保持圆角。
std::vector<ShellPoint> ShellOutline(double width, double height, Edge edge,
                                     double amount);

/// 260ms 形变关键帧：140ms 达到最大内收，208ms 回弹，260ms 复位。
double ShellAmount(std::int64_t elapsed_ms);

/// 减少动态效果时的背景遮罩 120ms 淡入系数，从 0.7 到 1。
double ShellFade(std::int64_t elapsed_ms);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_LIQUID_SHELL_H_
