#include "zclip/native/translucency_preview.h"

#include <algorithm>

namespace zclip::native {

int TranslucencyPreview::Clamp(int value) {
  return std::min(100, std::max(0, value));
}

void TranslucencyPreview::SetSaved(int main_window, int floating_window,
                                   bool material_active) {
  saved_main_ = Clamp(main_window);
  saved_floating_ = Clamp(floating_window);
  material_active_ = material_active;
}

bool TranslucencyPreview::Preview(const std::string& session_id,
                                  std::optional<int> main_window,
                                  std::optional<int> floating_window) {
  if (session_id.empty() || ended_.count(session_id) > 0) return false;
  auto item = std::find_if(entries_.begin(), entries_.end(),
                           [&session_id](const Entry& entry) {
                             return entry.session == session_id;
                           });
  if (item == entries_.end()) {
    entries_.push_back(Entry{session_id, std::nullopt, std::nullopt});
    item = entries_.end() - 1;
  }
  if (main_window.has_value()) item->main_window = Clamp(*main_window);
  if (floating_window.has_value()) {
    item->floating_window = Clamp(*floating_window);
  }
  return true;
}

void TranslucencyPreview::End(const std::string& session_id) {
  if (session_id.empty()) return;
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&session_id](const Entry& entry) {
                                  return entry.session == session_id;
                                }),
                 entries_.end());
  ended_.insert(session_id);
  // 只保留最近的结束标识，防止长期运行无界增长。
  while (ended_.size() > 64) ended_.erase(ended_.begin());
}

int TranslucencyPreview::EffectiveMain() const {
  for (auto item = entries_.rbegin(); item != entries_.rend(); ++item) {
    if (item->main_window.has_value()) return *item->main_window;
  }
  return saved_main_;
}

int TranslucencyPreview::EffectiveFloating() const {
  for (auto item = entries_.rbegin(); item != entries_.rend(); ++item) {
    if (item->floating_window.has_value()) return *item->floating_window;
  }
  return saved_floating_;
}

int TranslucencyPreview::BackgroundAlpha(int translucency) const {
  if (!material_active_) return 255;
  const int value = Clamp(translucency);
  return (255 * (100 - value) + 50) / 100;
}

}  // namespace zclip::native
