#include "zclip/native/main_thread_tasks.h"

#include <utility>

namespace zclip::native {

bool MainThreadTasks::Post(std::function<void()> task) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (stopped_ || !task) return false;
  tasks_.push_back(std::move(task));
  return true;
}

std::size_t MainThreadTasks::Drain() {
  std::deque<std::function<void()>> ready;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    ready.swap(tasks_);
  }
  for (auto& task : ready) task();
  return ready.size();
}

void MainThreadTasks::Stop() {
  std::lock_guard<std::mutex> lock(mutex_);
  stopped_ = true;
}

}  // namespace zclip::native
