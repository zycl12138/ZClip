#include "zclip/native/network_wait.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

using zclip::native::ComputeNetworkWait;
using zclip::native::ComputeSessionInterest;
using zclip::native::NetworkWaitInputs;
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
