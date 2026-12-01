#include "zclip/native/network_wait.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

using zclip::native::ComputeNetworkWait;
using zclip::native::ComputeSessionInterest;
using zclip::native::ConnectProgress;
using zclip::native::DecideConnectProgress;
using zclip::native::FdSetBudget;
using zclip::native::IsPeerAuthorized;
using zclip::native::NetworkWaitInputs;
using zclip::native::SessionRevocationInput;
using zclip::native::ShouldRevokeSession;
using zclip::native::TlsWait;

/// 握手等待读取时不再订阅持续就绪的可写事件。
TEST(NetworkWaitTest, HandshakeWantsReadWithoutWritableWakeups) {
  const auto interest = ComputeSessionInterest(
      false, true, false, TlsWait::kRead, TlsWait::kNone, TlsWait::kNone);
  EXPECT_TRUE(interest.read);
  EXPECT_FALSE(interest.write);
}

/// 握手等待写入和首次发起握手均可由可写事件推进。
TEST(NetworkWaitTest, HandshakeWantsWriteAndInitialConnect) {
  for (const auto waiting : {TlsWait::kNone, TlsWait::kWrite}) {
    const auto interest = ComputeSessionInterest(
        false, true, false, waiting, TlsWait::kNone, TlsWait::kNone);
    EXPECT_FALSE(interest.read);
    EXPECT_TRUE(interest.write);
  }
  const auto interest = ComputeSessionInterest(
      true, false, false, TlsWait::kNone, TlsWait::kNone, TlsWait::kNone);
  EXPECT_TRUE(interest.write);
}

/// 写入等待读取时必须停止监听可写，读取等待写入时必须保留可写事件。
TEST(NetworkWaitTest, FollowsTlsReadWriteBackpressure) {
  const auto writing = ComputeSessionInterest(
      false, false, true, TlsWait::kNone, TlsWait::kRead, TlsWait::kRead);
  EXPECT_TRUE(writing.read);
  EXPECT_FALSE(writing.write);
  const auto reading = ComputeSessionInterest(
      false, false, false, TlsWait::kNone, TlsWait::kWrite, TlsWait::kNone);
  EXPECT_FALSE(reading.read);
  EXPECT_TRUE(reading.write);
}

/// 待发送消息立即监听写入，正常空闲连接只监听读取。
TEST(NetworkWaitTest, WatchesWritableOnlyWhenNeeded) {
  for (const bool queued : {false, true}) {
    const auto interest = ComputeSessionInterest(
        false, false, queued, TlsWait::kNone, TlsWait::kRead, TlsWait::kNone);
    EXPECT_TRUE(interest.read);
    EXPECT_EQ(interest.write, queued);
  }
}

/// 无组、无监听、无连接时不安排任何网络唤醒。
TEST(NetworkWaitTest, IdleHasNoDeadline) {
  NetworkWaitInputs inputs;
  const auto decision = ComputeNetworkWait(inputs, 100000);
  EXPECT_FALSE(decision.active);
  EXPECT_FALSE(decision.deadline.has_value());
}

/// 暂停时 discovery 关闭且无连接，同样保持空闲阻塞。
TEST(NetworkWaitTest, PausedWithoutSessionsStaysIdle) {
  NetworkWaitInputs inputs;
  inputs.discover = false;
  inputs.has_listener = false;
  inputs.mdns_sockets = 0;
  inputs.sessions = 0;
  const auto decision = ComputeNetworkWait(inputs, 200000);
  EXPECT_FALSE(decision.active);
}

/// 发现活动按上次查询的 5 秒截止时间唤醒，而不是固定 50Hz。
TEST(NetworkWaitTest, UsesLastQueryDeadline) {
  NetworkWaitInputs inputs;
  inputs.discover = true;
  inputs.has_listener = true;
  inputs.mdns_sockets = 2;
  inputs.last_query = 10000;
  inputs.last_announce = 20000;
  inputs.last_purge = 20000;
  const auto decision = ComputeNetworkWait(inputs, 12000);
  EXPECT_TRUE(decision.active);
  ASSERT_TRUE(decision.deadline.has_value());
  EXPECT_EQ(*decision.deadline, 15000);
}

/// 重试和握手截止时间取最早值，并允许立即处理到期任务。
TEST(NetworkWaitTest, UsesEarliestExplicitDeadline) {
  NetworkWaitInputs inputs;
  inputs.discover = false;
  inputs.sessions = 2;
  inputs.retries = 1;
  inputs.deadlines = {9000, 7000};
  const auto decision = ComputeNetworkWait(inputs, 8000);
  ASSERT_TRUE(decision.deadline.has_value());
  EXPECT_EQ(*decision.deadline, 8000);
}

/// 仅存在开放连接时阻塞等待套接字事件，不额外设定周期截止时间。
TEST(NetworkWaitTest, ConnectedSessionWaitsForSocketEvents) {
  NetworkWaitInputs inputs;
  inputs.sessions = 1;
  const auto decision = ComputeNetworkWait(inputs, 100);
  EXPECT_TRUE(decision.active);
  EXPECT_FALSE(decision.deadline.has_value());
}

/// 连接失败只出现在异常集合时必须立即判定失败，不能等到 5 秒超时空转。
TEST(NetworkWaitTest, ConnectFailureInExceptionalSetFailsImmediately) {
  EXPECT_EQ(DecideConnectProgress(1, false, true, true, 10061, false),
            ConnectProgress::kFailed);
  // 异常集合就绪即使 SO_ERROR 读到 0 也按失败处理。
  EXPECT_EQ(DecideConnectProgress(1, false, true, true, 0, false),
            ConnectProgress::kFailed);
}

/// 可写时以 SO_ERROR 为准：为 0 才算连接成功，读取失败或非零均失败。
TEST(NetworkWaitTest, WritableConnectUsesSocketError) {
  EXPECT_EQ(DecideConnectProgress(1, true, false, true, 0, false),
            ConnectProgress::kConnected);
  EXPECT_EQ(DecideConnectProgress(1, true, false, true, 10060, false),
            ConnectProgress::kFailed);
  EXPECT_EQ(DecideConnectProgress(1, true, false, false, 0, false),
            ConnectProgress::kFailed);
}

/// 未就绪时只在超时后失败；select 自身出错直接失败。
TEST(NetworkWaitTest, PendingConnectOnlyFailsAfterDeadline) {
  EXPECT_EQ(DecideConnectProgress(0, false, false, false, 0, false),
            ConnectProgress::kPending);
  EXPECT_EQ(DecideConnectProgress(0, false, false, false, 0, true),
            ConnectProgress::kFailed);
  EXPECT_EQ(DecideConnectProgress(-1, false, false, false, 0, false),
            ConnectProgress::kFailed);
}

/// 授权判定：批准指纹、主动配对或入站限时配对窗口之一即可，其余一律阻断。
TEST(NetworkWaitTest, PeerAuthorizationRequiresPinOrPairingWindow) {
  EXPECT_TRUE(IsPeerAuthorized(true, false, true, false));
  EXPECT_TRUE(IsPeerAuthorized(false, true, true, false));
  EXPECT_TRUE(IsPeerAuthorized(false, false, false, true));
  EXPECT_FALSE(IsPeerAuthorized(false, false, true, true));
  EXPECT_FALSE(IsPeerAuthorized(false, false, false, false));
  EXPECT_FALSE(IsPeerAuthorized(false, false, true, false));
}

/// 已有指纹的会话：批准保留，撤销后或配对窗口关闭后断开。
TEST(NetworkWaitTest, RevokesPinnedSessionsAfterApprovalRemoved) {
  SessionRevocationInput input;
  input.has_pin = true;
  input.outgoing = true;
  input.approved = true;
  EXPECT_FALSE(ShouldRevokeSession(input));
  input.approved = false;
  EXPECT_TRUE(ShouldRevokeSession(input));
  input.pairing_session = true;
  input.pairing_allowed = true;
  EXPECT_FALSE(ShouldRevokeSession(input));
  input.pairing_allowed = false;
  EXPECT_TRUE(ShouldRevokeSession(input));
  input.pairing_session = false;
  input.outgoing = false;
  input.pairing_allowed = true;
  EXPECT_FALSE(ShouldRevokeSession(input));
}

/// 连接中或握手中尚无指纹的会话也要随撤销或配对关闭一并断开。
TEST(NetworkWaitTest, RevokesHandshakingSessionsWithoutPin) {
  SessionRevocationInput input;
  input.outgoing = true;
  input.member_active = true;
  EXPECT_FALSE(ShouldRevokeSession(input));
  input.member_active = false;
  EXPECT_TRUE(ShouldRevokeSession(input));
  input.pairing_session = true;
  EXPECT_TRUE(ShouldRevokeSession(input));
  input.pairing_allowed = true;
  EXPECT_FALSE(ShouldRevokeSession(input));
  // 入站握手交由证书回调按最新批准列表校验，不在此处误杀合法成员。
  SessionRevocationInput incoming;
  EXPECT_FALSE(ShouldRevokeSession(incoming));
}

/// fd_set 预算扣除保留项后取较小值，容量不足时为 0 而不是回绕。
TEST(NetworkWaitTest, FdSetBudgetNeverExceedsCapacity) {
  EXPECT_EQ(FdSetBudget(64, 2, 16), 16u);
  EXPECT_EQ(FdSetBudget(64, 18, 100), 46u);
  EXPECT_EQ(FdSetBudget(64, 64, 5), 0u);
  EXPECT_EQ(FdSetBudget(64, 80, 5), 0u);
}
