#include "zclip/native/copy_feedback_state.h"

namespace zclip::native {

bool CopyFeedbackState::Accepts(const std::string& request_id,
                                const std::string& phase) const {
  if (phase == "begin" || phase == "cancelled") return true;
  if (!active_request_.has_value()) return false;
  return request_id == *active_request_;
}

CopyFeedbackState::Action CopyFeedbackState::Handle(const std::string& request_id,
                                                    const std::string& phase,
                                                    bool pinned, bool visible) {
  if (!Accepts(request_id, phase)) return Action::kNone;
  if (phase == "begin") {
    ++generation_;
    active_request_ = request_id;
    protecting_ = true;
    return Action::kNone;
  }
  if (phase == "succeeded") {
    if (!protecting_) return Action::kNone;
    if (pinned || !visible) return Action::kHoldThenRelease;
    return Action::kClosePanel;
  }
  if (phase == "failed" || phase == "cancelled") {
    if (!active_request_.has_value() || request_id != *active_request_) {
      return Action::kNone;
    }
    ++generation_;
    active_request_.reset();
    protecting_ = false;
  }
  return Action::kNone;
}

bool CopyFeedbackState::DelayedCloseMatches(const std::string& request_id,
                                            std::int64_t generation,
                                            bool pinned) {
  if (generation_ != generation || !active_request_.has_value() ||
      *active_request_ != request_id || !protecting_) {
    return false;
  }
  if (pinned) {
    active_request_.reset();
    protecting_ = false;
    return false;
  }
  active_request_.reset();
  protecting_ = false;
  return true;
}

void CopyFeedbackState::ReleaseProtection() { protecting_ = false; }

void CopyFeedbackState::Invalidate() {
  ++generation_;
  active_request_.reset();
  protecting_ = false;
}

}  // namespace zclip::native
