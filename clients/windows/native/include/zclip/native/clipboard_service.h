#ifndef ZCLIP_NATIVE_CLIPBOARD_SERVICE_H_
#define ZCLIP_NATIVE_CLIPBOARD_SERVICE_H_

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

#include "zclip/native/json_util.h"

namespace zclip::native {

/// 主线程剪贴板适配；图片转换在单个有界后台线程完成。
class ClipboardService {
 public:
  /// 后台任务完成后通知主线程的自定义消息。
  static constexpr unsigned int kMainTaskMessage = 0x8501;

  /// 原生事件出口，必须线程安全并负责回到界面线程。
  using EventCallback = std::function<void(Json)>;

  /// 异步写入结果。
  using WriteCompletion = std::function<void(bool)>;

  /// 图片选择结果。
  using ImageCompletion = std::function<void(std::optional<Json>)>;

  /// 建立格式监听和唯一图片工作线程，不读取正文。
  ClipboardService(HWND owner, EventCallback emit);

  /// 停止监听并等待图片线程结束。
  ~ClipboardService();

  ClipboardService(const ClipboardService&) = delete;
  ClipboardService& operator=(const ClipboardService&) = delete;

  /// 应用当前文本和图片容量限制。
  void SetLimits(const Json& capacity);

  /// 切换采集并返回精确操作基线；仅首次启动允许读取当前内容。
  Json Capture(bool enabled, bool capture_current);

  /// 读取单调时间与扩展变化编号。
  Json Clock();

  /// 异步写入剪贴板；图片在后台转换后回到主线程提交。
  void Write(Json content, std::optional<std::int64_t> expected_change_count,
             WriteCompletion done);

  /// 打开系统图片选择器，后台标准化为 PNG。
  void SelectImage(ImageCompletion done);

  /// 处理 WM_CLIPBOARDUPDATE。
  void HandleClipboardUpdate();

  /// 处理重试计时器。
  void HandleTimer(unsigned int id);

  /// 执行后台线程排入主线程的短任务。
  void HandleMainTaskMessage();

  /// 从既有加密检查点恢复 DWORD 回绕代次。
  void RestoreCheckpoint(const Json& checkpoint);

  /// 将任意图片解码为 PNG 并校验尺寸与容量；可在任意线程调用。
  /// `is_png` 为真按 PNG 解码；否则按 DIB；`container` 为真时按 WIC 容器解码。
  static Bytes NormalizePng(const Bytes& encoded, bool is_png, std::size_t limit,
                            bool container = false);

  /// 显式停止监听、取消等待并释放工作线程。
  void Shutdown();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_CLIPBOARD_SERVICE_H_
