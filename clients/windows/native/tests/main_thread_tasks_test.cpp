#include "zclip/native/main_thread_tasks.h"

#include <gtest/gtest.h>
#include <array>
#include <memory>
#include <thread>

namespace zclip::native {

/// 多个生产者的任务只在消费线程执行一次，不交给外部取消回调释放。
TEST(MainThreadTasksTest, RunsEachAcceptedReplyExactlyOnceOnConsumerThread) {
  MainThreadTasks queue;
  const auto consumer = std::this_thread::get_id();
  std::array<std::thread, 4> producers;
  int count = 0;
  for (auto& producer : producers) {
    producer = std::thread([&]() {
      for (int index = 0; index < 50; ++index) {
        queue.Post([&]() {
          EXPECT_EQ(std::this_thread::get_id(), consumer);
          ++count;
        });
      }
    });
  }
  for (auto& producer : producers) producer.join();
  EXPECT_EQ(count, 0);
  EXPECT_EQ(queue.Drain(), 200u);
  EXPECT_EQ(count, 200);
  EXPECT_EQ(queue.Drain(), 0u);
}

/// 停止仍完成已接纳回复，并在执行后释放捕获的结果对象。
TEST(MainThreadTasksTest, StopsAcceptingAndReleasesCompletedReply) {
  MainThreadTasks queue;
  auto result = std::make_shared<int>(0);
  const std::weak_ptr<int> retained = result;
  int completed = 0;
  EXPECT_TRUE(queue.Post([result, &completed]() { ++completed; }));
  result.reset();
  EXPECT_FALSE(retained.expired());
  queue.Stop();
  EXPECT_FALSE(queue.Post([&]() { ++completed; }));
  EXPECT_EQ(queue.Drain(), 1u);
  EXPECT_EQ(completed, 1);
  EXPECT_TRUE(retained.expired());
}

/// 回复触发下一次请求时不持有互斥量，新任务下一轮执行。
TEST(MainThreadTasksTest, ReentrantPostingWaitsForNextDrain) {
  MainThreadTasks queue;
  int count = 0;
  queue.Post([&]() { queue.Post([&]() { ++count; }); });
  EXPECT_EQ(queue.Drain(), 1u);
  EXPECT_EQ(count, 0);
  EXPECT_EQ(queue.Drain(), 1u);
  EXPECT_EQ(count, 1);
}

}  // namespace zclip::native
