#include <gtest/gtest.h>

#include "zclip/native/copy_feedback_state.h"

using zclip::native::CopyFeedbackState;

/// 临时浮窗成功反馈请求延迟关闭，固定浮窗保留保护期。
TEST(CopyFeedbackStateTest, TemporaryClosesAndPinnedHolds) {
  CopyFeedbackState state;
  EXPECT_EQ(static_cast<int>(state.Handle("request-a", "begin", false, true)),
          static_cast<int>(CopyFeedbackState::Action::kNone));
  EXPECT_TRUE(state.protecting());
  EXPECT_EQ(static_cast<int>(state.Handle("request-a", "succeeded", false, true)),
          static_cast<int>(CopyFeedbackState::Action::kClosePanel));
  EXPECT_TRUE(state.DelayedCloseMatches("request-a", state.generation(), false));
  EXPECT_FALSE(state.protecting());

  CopyFeedbackState pinned;
  EXPECT_EQ(static_cast<int>(pinned.Handle("request-b", "begin", true, true)),
          static_cast<int>(CopyFeedbackState::Action::kNone));
  EXPECT_EQ(static_cast<int>(pinned.Handle("request-b", "succeeded", true, true)),
          static_cast<int>(CopyFeedbackState::Action::kHoldThenRelease));
  pinned.ReleaseProtection();
  EXPECT_FALSE(pinned.protecting());
}

/// 旧请求阶段不能结束新请求，失败和取消只清理匹配请求。
TEST(CopyFeedbackStateTest, RejectsStaleRequests) {
  CopyFeedbackState state;
  state.Handle("old", "begin", false, true);
  state.Handle("new", "begin", false, true);
  EXPECT_EQ(static_cast<int>(state.Handle("old", "succeeded", false, true)),
          static_cast<int>(CopyFeedbackState::Action::kNone));
  EXPECT_TRUE(state.active_request().has_value());
  EXPECT_EQ(*state.active_request(), "new");
  EXPECT_EQ(static_cast<int>(state.Handle("old", "failed", false, true)),
          static_cast<int>(CopyFeedbackState::Action::kNone));
  EXPECT_TRUE(state.protecting());
  state.Handle("new", "failed", false, true);
  EXPECT_FALSE(state.protecting());
  EXPECT_FALSE(state.active_request().has_value());
}

/// 关闭或重新唤出使延迟关闭资格失效。
TEST(CopyFeedbackStateTest, InvalidateCancelsDelayedClose) {
  CopyFeedbackState state;
  state.Handle("request", "begin", false, true);
  state.Handle("request", "succeeded", false, true);
  const std::int64_t generation = state.generation();
  state.Invalidate();
  EXPECT_FALSE(state.DelayedCloseMatches("request", generation, false));
}

/// 等待期间切换为固定时保留窗口并结束保护。
TEST(CopyFeedbackStateTest, PinnedChangeDuringDelayKeepsWindow) {
  CopyFeedbackState state;
  state.Handle("request", "begin", false, true);
  state.Handle("request", "succeeded", false, true);
  EXPECT_FALSE(state.DelayedCloseMatches("request", state.generation(), true));
  EXPECT_FALSE(state.protecting());
}
