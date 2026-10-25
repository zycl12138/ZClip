#include <gtest/gtest.h>

#include <optional>
#include <utility>

#include "zclip/native/translucency_preview.h"

using zclip::native::TranslucencyPreview;

/// 两窗字段独立生效，结束会话后回退到可靠保存值。
TEST(TranslucencyPreviewTest, IndependentFieldsAndFallback) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  ASSERT_TRUE(preview.Preview("session-a", 20, 80));
  EXPECT_EQ(preview.EffectiveMain(), 20);
  EXPECT_EQ(preview.EffectiveFloating(), 80);
  preview.End("session-a");
  EXPECT_EQ(preview.EffectiveMain(), 100);
  EXPECT_EQ(preview.EffectiveFloating(), 100);
}

/// 结束后的迟到预览不能覆盖最终外观。
TEST(TranslucencyPreviewTest, LatePreviewAfterEndIsRejected) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  ASSERT_TRUE(preview.Preview("session", 10, 20));
  preview.End("session");
  EXPECT_FALSE(preview.Preview("session", 0, 0));
  EXPECT_EQ(preview.EffectiveMain(), 100);
  EXPECT_EQ(preview.EffectiveFloating(), 100);
}

/// 保存失败时结束预览回退到旧可靠值，而不是预览值。
TEST(TranslucencyPreviewTest, FailedSaveKeepsCommittedValue) {
  TranslucencyPreview preview;
  preview.SetSaved(90, 70, true);
  ASSERT_TRUE(preview.Preview("session", 5, 15));
  preview.End("session");
  EXPECT_EQ(preview.EffectiveMain(), 90);
  EXPECT_EQ(preview.EffectiveFloating(), 70);
}

/// 0% 完全不透明，100% 为材质最大通透；材质不可用时固定不透明。
TEST(TranslucencyPreviewTest, MapsTranslucencyToMaskAlpha) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  EXPECT_EQ(preview.BackgroundAlpha(0), 255);
  EXPECT_EQ(preview.BackgroundAlpha(100), 0);
  EXPECT_EQ(preview.BackgroundAlpha(50), 128);
  preview.SetSaved(100, 100, false);
  EXPECT_EQ(preview.BackgroundAlpha(100), 255);
}

/// 预览只覆盖实际提供的字段，另一窗口保持可靠保存值。
TEST(TranslucencyPreviewTest, PartialFrameKeepsOtherWindow) {
  TranslucencyPreview preview;
  preview.SetSaved(70, 40, true);
  ASSERT_TRUE(preview.Preview("session", 10, std::nullopt));
  EXPECT_EQ(preview.EffectiveMain(), 10);
  EXPECT_EQ(preview.EffectiveFloating(), 40);
  ASSERT_TRUE(preview.Preview("session", std::nullopt, 90));
  EXPECT_EQ(preview.EffectiveMain(), 10);
  EXPECT_EQ(preview.EffectiveFloating(), 90);
}

/// 设置在预览结束前提交时，新保存值成为结束后的回退值。
TEST(TranslucencyPreviewTest, SavedCommitBeforeEndBecomesFallback) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  ASSERT_TRUE(preview.Preview("session", 20, 80));
  preview.SetSaved(20, 80, true);
  EXPECT_EQ(preview.EffectiveMain(), 20);
  preview.End("session");
  EXPECT_EQ(preview.EffectiveMain(), 20);
  EXPECT_EQ(preview.EffectiveFloating(), 80);
}

/// 空会话标识不能建立或结束预览。
TEST(TranslucencyPreviewTest, RejectsEmptySession) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  EXPECT_FALSE(preview.Preview("", 10, 10));
  preview.End("");
  EXPECT_EQ(preview.EffectiveMain(), 100);
  EXPECT_EQ(preview.EffectiveFloating(), 100);
}

/// 新会话覆盖同字段，结束新会话后回退到仍在活动的旧会话。
TEST(TranslucencyPreviewTest, NewerSessionWinsThenFallsBack) {
  TranslucencyPreview preview;
  preview.SetSaved(100, 100, true);
  ASSERT_TRUE(preview.Preview("old", 30, std::nullopt));
  ASSERT_TRUE(preview.Preview("new", 10, std::nullopt));
  EXPECT_EQ(preview.EffectiveMain(), 10);
  preview.End("new");
  EXPECT_EQ(preview.EffectiveMain(), 30);
  preview.End("old");
  EXPECT_EQ(preview.EffectiveMain(), 100);
}
