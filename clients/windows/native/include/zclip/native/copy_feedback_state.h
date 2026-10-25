#ifndef ZCLIP_NATIVE_COPY_FEEDBACK_STATE_H_
#define ZCLIP_NATIVE_COPY_FEEDBACK_STATE_H_

#include <cstdint>
#include <optional>
#include <string>

namespace zclip::native {

/// 复制反馈请求与展示代次绑定的纯状态机。
class CopyFeedbackState {
 public:
  /// 固定浮窗成功反馈的保护时长，覆盖界面完整展示期。
  static constexpr std::int64_t kPinnedHoldMillis = 1200;

  /// 反馈命令对应的窗口动作。
  enum class Action {
    kNone,
    kClosePanel,
    kHoldThenRelease,
  };

  /// 建立空闲状态。
  CopyFeedbackState() = default;

  /// 当前反馈保护中的请求标识。
  const std::optional<std::string>& active_request() const {
    return active_request_;
  }

  /// 反馈保护是否生效。
  bool protecting() const { return protecting_; }

  /// 当前展示代次。
  std::int64_t generation() const { return generation_; }

  /// begin 总是接受；succeeded/failed 必须匹配当前请求。
  bool Accepts(const std::string& request_id, const std::string& phase) const;

  /// 处理一次反馈命令并返回窗口动作。
  Action Handle(const std::string& request_id, const std::string& phase,
                bool pinned, bool visible);

  /// 延迟关闭到期时复核请求、代次和固定状态。
  bool DelayedCloseMatches(const std::string& request_id, std::int64_t generation,
                           bool pinned);

  /// 固定浮窗反馈展示期结束后恢复自动收起判断。
  void ReleaseProtection();

  /// 关闭、隐藏或重新唤出时使旧请求与调度全部失效。
  void Invalidate();

 private:
  std::optional<std::string> active_request_;
  bool protecting_ = false;
  std::int64_t generation_ = 0;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_COPY_FEEDBACK_STATE_H_
