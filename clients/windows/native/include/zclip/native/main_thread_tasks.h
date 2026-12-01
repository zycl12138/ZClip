#ifndef ZCLIP_NATIVE_MAIN_THREAD_TASKS_H_
#define ZCLIP_NATIVE_MAIN_THREAD_TASKS_H_

#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>

namespace zclip::native {

/// 由应用持有的跨线程回复队列；调用方通过窗口消息唤醒唯一消费线程。
class MainThreadTasks {
 public:
  /// 接纳一个任务，停止后拒绝新任务；回调始终只有队列持有所有权。
  bool Post(std::function<void()> task);

  /// 在消费线程执行本轮任务一次；执行期间的新任务留到下一轮。
  std::size_t Drain();

  /// 停止接纳新任务，已接纳的任务仍由 Drain 完成。
  void Stop();

 private:
  std::mutex mutex_;
  std::deque<std::function<void()>> tasks_;
  bool stopped_ = false;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_MAIN_THREAD_TASKS_H_
