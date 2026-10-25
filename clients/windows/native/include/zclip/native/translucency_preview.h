#ifndef ZCLIP_NATIVE_TRANSLUCENCY_PREVIEW_H_
#define ZCLIP_NATIVE_TRANSLUCENCY_PREVIEW_H_

#include <optional>
#include <set>
#include <string>
#include <vector>

namespace zclip::native {

/// 双窗背景通透度的预览会话与可靠保存值状态机。
class TranslucencyPreview {
 public:
  /// 更新可靠保存值与系统材质能力，保留未结束的预览。
  void SetSaved(int main_window, int floating_window, bool material_active);

  /// 记录一次会话预览；已结束会话的迟到值被拒绝。
  bool Preview(const std::string& session_id,
               std::optional<int> main_window,
               std::optional<int> floating_window);

  /// 结束会话，立即回退到其他活动会话或可靠保存值。
  void End(const std::string& session_id);

  /// 当前生效的主窗通透度。
  int EffectiveMain() const;

  /// 当前生效的浮窗通透度。
  int EffectiveFloating() const;

  /// 将 0-100 通透度映射为背景遮罩 alpha；材质不可用时固定不透明。
  int BackgroundAlpha(int translucency) const;

  /// 当前系统材质是否实际可用。
  bool material_active() const { return material_active_; }

 private:
  struct Entry {
    std::string session;
    std::optional<int> main_window;
    std::optional<int> floating_window;
  };

  /// 将用户数值限制在 0-100。
  static int Clamp(int value);

  int saved_main_ = 100;
  int saved_floating_ = 100;
  bool material_active_ = false;
  std::vector<Entry> entries_;
  std::set<std::string> ended_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_TRANSLUCENCY_PREVIEW_H_
