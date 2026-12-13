#include "native_bridge.h"

#include <flutter/event_stream_handler_functions.h>
#include <flutter/method_result_functions.h>
#include <flutter/standard_method_codec.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include "zclip/native/clipboard_service.h"
#include "zclip/native/crypto_service.h"
#include "zclip/native/encrypted_store.h"
#include "zclip/native/error.h"
#include "zclip/native/network_service.h"
#include "zclip/native/platform_util.h"
#include "zclip/native/secret_vault.h"

namespace {

using flutter::EncodableList;
using flutter::EncodableMap;
using flutter::EncodableValue;
using zclip::native::Json;

/// 将 Flutter 标准消息编码值转换为 JSON。
Json FromEncodable(const EncodableValue& value) {
  if (std::holds_alternative<std::monostate>(value)) return nullptr;
  if (const auto* boolean = std::get_if<bool>(&value)) return *boolean;
  if (const auto* integer = std::get_if<int32_t>(&value)) return *integer;
  if (const auto* integer = std::get_if<int64_t>(&value)) return *integer;
  if (const auto* number = std::get_if<double>(&value)) return *number;
  if (const auto* text = std::get_if<std::string>(&value)) return *text;
  if (const auto* list = std::get_if<EncodableList>(&value)) {
    Json result = Json::array();
    for (const auto& item : *list) result.push_back(FromEncodable(item));
    return result;
  }
  if (const auto* map = std::get_if<EncodableMap>(&value)) {
    Json result = Json::object();
    for (const auto& item : *map) {
      if (const auto* key = std::get_if<std::string>(&item.first)) {
        result[*key] = FromEncodable(item.second);
      }
    }
    return result;
  }
  if (const auto* bytes = std::get_if<std::vector<uint8_t>>(&value)) {
    Json result = Json::array();
    for (const auto byte : *bytes) result.push_back(byte);
    return result;
  }
  return nullptr;
}

/// 将 JSON 转换为 Flutter 标准消息编码值。
EncodableValue ToEncodable(const Json& value) {
  if (value.is_null()) return EncodableValue();
  if (value.is_boolean()) return EncodableValue(value.get<bool>());
  if (value.is_number_integer()) return EncodableValue(value.get<int64_t>());
  if (value.is_number_unsigned()) {
    return EncodableValue(static_cast<int64_t>(value.get<std::uint64_t>()));
  }
  if (value.is_number_float()) return EncodableValue(value.get<double>());
  if (value.is_string()) return EncodableValue(value.get<std::string>());
  if (value.is_array()) {
    EncodableList list;
    list.reserve(value.size());
    for (const auto& item : value) list.push_back(ToEncodable(item));
    return EncodableValue(std::move(list));
  }
  if (value.is_object()) {
    EncodableMap map;
    for (const auto& item : value.items()) {
      map[EncodableValue(item.key())] = ToEncodable(item.value());
    }
    return EncodableValue(std::move(map));
  }
  return EncodableValue();
}

/// 为副引擎快照附加实际可见性。
Json WithVisibility(Json snapshot, bool visible) {
  snapshot["floatingVisible"] = visible;
  return snapshot;
}

/// 从参数读取对象，缺失时返回空对象。
Json ObjectArgument(const Json& args, const std::string& key) {
  const auto item = args.find(key);
  return item != args.end() && item->is_object() ? *item : Json::object();
}

/// 从参数读取字符串。
std::string StringArgument(const Json& args, const std::string& key) {
  const auto item = args.find(key);
  return item != args.end() && item->is_string() ? item->get<std::string>()
                                                 : std::string();
}

}  // namespace

NativeBridge::NativeBridge(DesktopService* desktop, HWND window,
                           flutter::FlutterEngine* engine,
                           flutter::BinaryMessenger* messenger)
    : desktop_(desktop), window_(window), engine_(engine) {
  const auto* codec = &flutter::StandardMethodCodec::GetInstance();
  native_channel_ = std::make_unique<flutter::MethodChannel<EncodableValue>>(
      messenger, "zclip/native", codec);
  ui_channel_ = std::make_unique<flutter::MethodChannel<EncodableValue>>(
      messenger, "zclip/ui", codec);
  event_channel_ = std::make_unique<flutter::EventChannel<EncodableValue>>(
      messenger, "zclip/events", codec);
  native_channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
        HandleNativeCall(call, std::move(result));
      });
  ui_channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
        if (call.method_name() == "publishMeta" && call.arguments() != nullptr) {
          const Json meta = FromEncodable(*call.arguments());
          if (meta.is_object()) {
            for (const auto& item : meta.items()) {
              snapshot_[item.key()] = item.value();
            }
            if (desktop_ != nullptr) desktop_->UpdateSnapshot(snapshot_);
          }
          result->Success();
        } else if (call.method_name() == "publishFloating" &&
                   call.arguments() != nullptr) {
          const Json state = FromEncodable(*call.arguments());
          if (!floating_visible_ || floating_ui_ == nullptr ||
              !state.is_object()) {
            result->Success(ToEncodable(
                Json{{"delivered", false},
                     {"versions", FloatingVersionsJson()}}));
            return;
          }
          auto shared = std::shared_ptr<flutter::MethodResult<EncodableValue>>(
              result.release());
          auto alive = alive_;
          DeliverFloatingState(
              state, [this, alive, shared](bool delivered) {
                if (!alive->load()) return;
                shared->Success(ToEncodable(
                    Json{{"delivered", delivered},
                         {"versions", FloatingVersionsJson()}}));
              });
        } else if (call.method_name() == "publish" &&
                   call.arguments() != nullptr) {
          const Json state = FromEncodable(*call.arguments());
          if (state.is_object()) {
            for (const char* key : {"ready", "identity", "settings"}) {
              if (state.contains(key)) snapshot_[key] = state[key];
            }
            if (desktop_ != nullptr) desktop_->UpdateSnapshot(snapshot_);
            if (floating_visible_ && floating_ui_ != nullptr) {
              DeliverFloatingState(state);
            }
          }
          result->Success();
        } else {
          result->NotImplemented();
        }
      });
  event_channel_->SetStreamHandler(
      std::make_unique<flutter::StreamHandlerFunctions<EncodableValue>>(
          [this](const EncodableValue*,
                 std::unique_ptr<flutter::EventSink<EncodableValue>>&& sink)
              -> std::unique_ptr<flutter::StreamHandlerError<EncodableValue>> {
            event_sink_ = std::move(sink);
            event_sink_active_.store(true);
            for (const auto& event : pending_events_) {
              event_sink_->Success(ToEncodable(event));
            }
            pending_events_.clear();
            FlushEvents();
            return nullptr;
          },
          [this](const EncodableValue*)
              -> std::unique_ptr<flutter::StreamHandlerError<EncodableValue>> {
            event_sink_.reset();
            event_sink_active_.store(false);
            pending_events_.clear();
            std::lock_guard<std::mutex> lock(event_mutex_);
            queued_events_.clear();
            return nullptr;
          }));
  clipboard_ = std::make_unique<zclip::native::ClipboardService>(
      window_, [this](Json event) { Emit(std::move(event)); });
  worker_ = std::thread([this] { WorkerLoop(); });
}

NativeBridge::~NativeBridge() {
  alive_->store(false);
  if (worker_.joinable()) {
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      worker_stopping_ = true;
    }
    worker_condition_.notify_all();
    worker_.join();
  }
  main_replies_.Stop();
  // 引擎仍然有效，先完成已接纳回复，再释放通道及服务。
  main_replies_.Drain();
  clipboard_.reset();
  network_.reset();
  store_.reset();
  if (data_lock_ != INVALID_HANDLE_VALUE) {
    CloseHandle(data_lock_);
    data_lock_ = INVALID_HANDLE_VALUE;
  }
  crypto_.reset();
  vault_.reset();
  if (floating_ui_ != nullptr) floating_ui_->SetMethodCallHandler(nullptr);
  if (ui_channel_ != nullptr) ui_channel_->SetMethodCallHandler(nullptr);
  if (native_channel_ != nullptr) native_channel_->SetMethodCallHandler(nullptr);
  event_channel_->SetStreamHandler(nullptr);
}

void NativeBridge::MergeFloatingVersions(const Json& raw) {
  if (!raw.is_object()) return;
  for (const char* key : {"historyVersion", "tasksVersion", "membersVersion",
                          "appearanceVersion"}) {
    const auto item = raw.find(key);
    if (item == raw.end() || !item->is_number_integer() ||
        item->is_number_float()) {
      continue;
    }
    const std::int64_t value = item->get<std::int64_t>();
    const auto existing = floating_applied_versions_.find(key);
    if (existing != floating_applied_versions_.end() &&
        existing->second >= value) {
      continue;
    }
    floating_applied_versions_[key] = value;
  }
}

Json NativeBridge::FloatingVersionsJson() const {
  Json versions = Json::object();
  for (const auto& entry : floating_applied_versions_) {
    versions[entry.first] = entry.second;
  }
  return versions;
}

void NativeBridge::DeliverFloatingState(Json state,
                                        std::function<void(bool)> completion) {
  if (floating_ui_ == nullptr) {
    if (completion) completion(false);
    return;
  }
  auto alive = alive_;
  auto forward =
      std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
          [this, alive, completion](const EncodableValue* value) {
            if (!alive->load()) return;
            bool delivered = false;
            if (value != nullptr) {
              const Json versions = FromEncodable(*value);
              if (versions.is_object()) {
                MergeFloatingVersions(versions);
                delivered = true;
              }
            }
            if (completion) completion(delivered);
          },
          [alive, completion](const std::string&, const std::string&,
                              const EncodableValue*) {
            if (!alive->load()) return;
            if (completion) completion(false);
          },
          [alive, completion]() {
            if (!alive->load()) return;
            if (completion) completion(false);
          });
  floating_ui_->InvokeMethod(
      "state",
      std::make_unique<EncodableValue>(
          ToEncodable(WithVisibility(std::move(state), true))),
      std::move(forward));
}

void NativeBridge::RegisterFloating(flutter::BinaryMessenger* messenger) {
  floating_ui_ = std::make_unique<flutter::MethodChannel<EncodableValue>>(
      messenger, "zclip/ui", &flutter::StandardMethodCodec::GetInstance());
  floating_applied_versions_.clear();
  floating_ui_->SetMethodCallHandler(
      [this](const flutter::MethodCall<EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
        if (call.method_name() == "snapshot") {
          if (!floating_visible_ || ui_channel_ == nullptr) {
            result->Success(
                ToEncodable(WithVisibility(snapshot_, floating_visible_)));
            return;
          }
          auto shared = std::shared_ptr<flutter::MethodResult<EncodableValue>>(
              result.release());
          auto alive = alive_;
          const std::uint64_t seq = floating_visibility_seq_;
          auto forward =
              std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
                  [this, alive, shared, seq](const EncodableValue* value) {
                    if (!alive->load()) return;
                    if (floating_visible_ && floating_visibility_seq_ == seq &&
                        value != nullptr) {
                      const Json state = FromEncodable(*value);
                      if (state.is_object()) {
                        MergeFloatingVersions(state);
                        shared->Success(
                            ToEncodable(WithVisibility(state, true)));
                        return;
                      }
                    }
                    shared->Success(ToEncodable(
                        WithVisibility(snapshot_, floating_visible_)));
                  },
                  [this, alive, shared](const std::string&, const std::string&,
                                        const EncodableValue*) {
                    if (!alive->load()) return;
                    shared->Success(ToEncodable(
                        WithVisibility(snapshot_, floating_visible_)));
                  },
                  [this, alive, shared]() {
                    if (!alive->load()) return;
                    shared->Success(ToEncodable(
                        WithVisibility(snapshot_, floating_visible_)));
                  });
          ui_channel_->InvokeMethod("floatingSnapshot", nullptr,
                                    std::move(forward));
          return;
        }
        if (call.method_name() == "command" && call.arguments() != nullptr &&
            ui_channel_ != nullptr) {
          auto shared = std::shared_ptr<flutter::MethodResult<EncodableValue>>(
              result.release());
          auto forward =
              std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
                  [shared](const EncodableValue* value) {
                    if (value != nullptr) {
                      shared->Success(*value);
                    } else {
                      shared->Success();
                    }
                  },
                  [shared](const std::string& code, const std::string& message,
                           const EncodableValue* details) {
                    if (details != nullptr) {
                      shared->Error(code, message, *details);
                    } else {
                      shared->Error(code, message);
                    }
                  },
                  [shared]() { shared->NotImplemented(); });
          ui_channel_->InvokeMethod(
              "command",
              std::make_unique<EncodableValue>(*call.arguments()),
              std::move(forward));
          return;
        }
        result->NotImplemented();
      });
}

void NativeBridge::Emit(Json event) {
  // 无订阅者时不保留剪贴板正文或协议消息，避免启动竞态造成明文驻留。
  if (!event_sink_active_.load() && event.is_object()) {
    const std::string type = event.value("type", std::string());
    if (type == "clipboard" || type == "message") return;
  }
  {
    std::lock_guard<std::mutex> lock(event_mutex_);
    queued_events_.push_back(std::move(event));
  }
  PostMessageW(window_, NativeBridge::kEventMessage, 0, 0);
}

void NativeBridge::SetFloatingVisible(bool visible) {
  if (floating_visible_ == visible) return;
  floating_visible_ = visible;
  ++floating_visibility_seq_;
  const std::uint64_t seq = floating_visibility_seq_;
  if (!visible) {
    if (floating_ui_ != nullptr) {
      floating_ui_->InvokeMethod(
          "visibility", std::make_unique<EncodableValue>(false));
    }
    if (ui_channel_ != nullptr) {
      ui_channel_->InvokeMethod(
          "floatingVisibility",
          std::make_unique<EncodableValue>(ToEncodable(
              Json{{"visible", false}, {"versions", FloatingVersionsJson()}})));
    }
    return;
  }
  if (ui_channel_ == nullptr) {
    if (floating_ui_ != nullptr) {
      floating_ui_->InvokeMethod(
          "visibility", std::make_unique<EncodableValue>(true));
    }
    return;
  }
  // 显式展开时携带副窗实际落地版本向主引擎对齐，隐藏期间不推送历史数据。
  auto alive = alive_;
  auto forward =
      std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
          [this, alive, seq](const EncodableValue* value) {
            if (!alive->load() || !floating_visible_ ||
                floating_visibility_seq_ != seq || floating_ui_ == nullptr) {
              return;
            }
            if (value != nullptr) {
              const Json state = FromEncodable(*value);
              if (state.is_object() && !state.value("unchanged", false)) {
                DeliverFloatingState(state);
                return;
              }
            }
            floating_ui_->InvokeMethod(
                "visibility", std::make_unique<EncodableValue>(true));
          },
          [this, alive, seq](const std::string&, const std::string&,
                             const EncodableValue*) {
            if (!alive->load() || !floating_visible_ ||
                floating_visibility_seq_ != seq || floating_ui_ == nullptr) {
              return;
            }
            floating_ui_->InvokeMethod(
                "visibility", std::make_unique<EncodableValue>(true));
          },
          [this, alive, seq]() {
            if (!alive->load() || !floating_visible_ ||
                floating_visibility_seq_ != seq || floating_ui_ == nullptr) {
              return;
            }
            floating_ui_->InvokeMethod(
                "visibility", std::make_unique<EncodableValue>(true));
          });
  ui_channel_->InvokeMethod(
      "floatingVisibility",
      std::make_unique<EncodableValue>(ToEncodable(
          Json{{"visible", true}, {"versions", FloatingVersionsJson()}})),
      std::move(forward));
}

void NativeBridge::FocusFloating() {
  if (floating_ui_ != nullptr) floating_ui_->InvokeMethod("focus", nullptr);
}

void NativeBridge::RequestMainCommand(
    const std::string& name, Json arguments,
    std::function<void(std::optional<std::string>)> completion) {
  if (ui_channel_ == nullptr || snapshot_.value("ready", false) != true) {
    if (completion) completion("应用正在恢复，请稍后重试");
    return;
  }
  Json command = {
      {"name", name},
      {"arguments", std::move(arguments)},
  };
  auto forward =
      std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
          [completion](const EncodableValue*) {
            if (completion) completion(std::nullopt);
          },
          [completion](const std::string& code, const std::string& message,
                       const EncodableValue*) {
            if (completion) completion(message.empty() ? code : message);
          },
          [completion]() {
            if (completion) completion("设置保存失败");
          });
  ui_channel_->InvokeMethod(
      "command", std::make_unique<EncodableValue>(ToEncodable(command)),
      std::move(forward));
}

/// 仅从主窗口接收剪贴板、主线程回复和退出消息。
void NativeBridge::HandleWindowMessage(HWND window, UINT message, WPARAM wparam,
                                       LPARAM lparam) {
  if (window != window_) return;
  (void)lparam;
  if (message == NativeBridge::kEventMessage) {
    FlushEvents();
    return;
  }
  if (message == NativeBridge::kQuitMessage) {
    if (desktop_ != nullptr) desktop_->Quit();
    return;
  }
  if (message == WM_CLIPBOARDUPDATE && clipboard_ != nullptr) {
    clipboard_->HandleClipboardUpdate();
    return;
  }
  if (message == zclip::native::ClipboardService::kMainTaskMessage &&
      clipboard_ != nullptr) {
    clipboard_->HandleMainTaskMessage();
    return;
  }
  if (message == WM_TIMER) {
    if (static_cast<UINT_PTR>(wparam) == NativeBridge::kQuitWatchdog) {
      KillTimer(window_, NativeBridge::kQuitWatchdog);
      quit_watchdog_active_ = false;
      MessageBoxW(window_,
                  L"ZClip 正在完成安全保存，请稍候；资源和待发任务仍会保留。",
                  L"ZClip", MB_OK | MB_ICONINFORMATION);
      return;
    }
    if (clipboard_ != nullptr) {
      clipboard_->HandleTimer(static_cast<unsigned int>(wparam));
    }
  }
}

void NativeBridge::StartQuitWatchdog() {
  if (quit_watchdog_active_) return;
  quit_watchdog_active_ =
      SetTimer(window_, NativeBridge::kQuitWatchdog, 15000, nullptr) != 0;
}

void NativeBridge::FlushEvents() {
  main_replies_.Drain();
  std::deque<Json> pending;
  {
    std::lock_guard<std::mutex> lock(event_mutex_);
    pending.swap(queued_events_);
  }
  for (auto& event : pending) {
    if (event.is_object() && event.value("type", std::string()) ==
                                 "desktopCommand" &&
        event.value("name", std::string()) == "quit") {
      StartQuitWatchdog();
    }
    if (event_sink_ != nullptr) {
      event_sink_->Success(ToEncodable(event));
      continue;
    }
    const std::string type =
        event.is_object() ? event.value("type", std::string()) : std::string();
    if ((type == "clipboard" || type == "message") || pending_events_.size() >= 64) {
      continue;
    }
    pending_events_.push_back(std::move(event));
  }
}

void NativeBridge::PostMain(std::function<void()> task) {
  if (main_replies_.Post(std::move(task))) {
    PostMessageW(window_, NativeBridge::kEventMessage, 0, 0);
  }
}

void NativeBridge::Post(std::function<void()> task) {
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    if (worker_stopping_) return;
    tasks_.push_back(std::move(task));
  }
  worker_condition_.notify_one();
}

void NativeBridge::WorkerLoop() {
  while (true) {
    std::function<void()> task;
    {
      std::unique_lock<std::mutex> lock(worker_mutex_);
      worker_condition_.wait(lock, [this] {
        return worker_stopping_ || !tasks_.empty();
      });
      if (worker_stopping_ && tasks_.empty()) break;
      task = std::move(tasks_.front());
      tasks_.pop_front();
    }
    task();
  }
}

void NativeBridge::ReplySuccess(
    const std::shared_ptr<flutter::MethodResult<EncodableValue>>& result,
    const Json& value) {
  if (result == nullptr) return;
  if (value.is_null()) {
    result->Success();
  } else {
    result->Success(ToEncodable(value));
  }
}

void NativeBridge::ReplyError(
    const std::shared_ptr<flutter::MethodResult<EncodableValue>>& result,
    const std::string& code, const std::string& message) {
  if (result != nullptr) result->Error(code, message);
}

std::uint64_t NativeBridge::BeginSearchScope(const std::string& scope) {
  std::lock_guard<std::mutex> lock(search_mutex_);
  std::uint64_t next = search_generations_[scope] + 1;
  if (next == 0) next = 1;
  search_generations_[scope] = next;
  return next;
}

bool NativeBridge::IsSearchCancelled(const std::string& scope,
                                     std::uint64_t token) {
  std::lock_guard<std::mutex> lock(search_mutex_);
  const auto item = search_generations_.find(scope);
  return item == search_generations_.end() || item->second != token;
}

void NativeBridge::HandleNativeCall(
    const flutter::MethodCall<EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
  const std::string method = call.method_name();
  const Json args =
      call.arguments() == nullptr ? Json::object() : FromEncodable(*call.arguments());
  auto shared = std::shared_ptr<flutter::MethodResult<EncodableValue>>(
      result.release());
  if (method == "store.cancelSearch") {
    const std::string scope = StringArgument(args, "scope");
    if (!scope.empty()) BeginSearchScope(scope);
    ReplySuccess(shared, Json(nullptr));
    return;
  }
  if (method.rfind("clipboard.", 0) == 0 || method.rfind("desktop.", 0) == 0) {
    HandleMainCall(method, args, shared);
    return;
  }
  std::function<bool()> should_cancel;
  if (method == "store.list") {
    const std::string scope = StringArgument(args, "scope");
    if (!scope.empty()) {
      const std::uint64_t token = BeginSearchScope(scope);
      auto alive = alive_;
      should_cancel = [this, alive, scope, token]() {
        if (!alive->load()) return true;
        return IsSearchCancelled(scope, token);
      };
    }
  }
  Post([this, method, args, shared, should_cancel = std::move(should_cancel)]() {
    try {
      const Json value = BackgroundCall(method, args, should_cancel);
      PostMain(
          [this, shared, value]() { ReplySuccess(shared, value); });
    } catch (const zclip::native::NativeError& error) {
      const std::string code = zclip::native::ErrorCodeName(error.code());
      const std::string message = error.what();
      PostMain(
          [this, shared, code, message]() { ReplyError(shared, code, message); });
    } catch (const std::exception&) {
      PostMain([this, shared]() {
        ReplyError(shared, "security", "安全校验或密钥访问失败，已停止对应操作");
      });
    }
  });
}

void NativeBridge::HandleMainCall(
    const std::string& method, const Json& args,
    std::shared_ptr<flutter::MethodResult<EncodableValue>> result) {
  try {
    if (method == "desktop.ready") {
      ReplySuccess(result, Json(true));
      return;
    }
    if (method == "clipboard.capture") {
      if (clipboard_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "剪贴板服务尚未初始化");
      }
      if (!restored_checkpoint_) {
        Json checkpoint;
        {
          std::lock_guard<std::mutex> lock(checkpoint_mutex_);
          checkpoint = capture_checkpoint_;
        }
        clipboard_->RestoreCheckpoint(checkpoint);
        restored_checkpoint_ = true;
      }
      clipboard_->SetLimits(ObjectArgument(args, "capacity"));
      ReplySuccess(result,
                   clipboard_->Capture(args.value("enabled", false),
                                       args.value("captureCurrent", false)));
      return;
    }
    if (method == "clipboard.clock") {
      if (clipboard_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "剪贴板服务尚未初始化");
      }
      ReplySuccess(result, clipboard_->Clock());
      return;
    }
    if (method == "clipboard.write") {
      if (clipboard_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "剪贴板服务尚未初始化");
      }
      const Json content = ObjectArgument(args, "content");
      std::optional<std::int64_t> expected;
      if (args.contains("expectedChangeCount") &&
          args["expectedChangeCount"].is_number_integer()) {
        expected = args["expectedChangeCount"].get<std::int64_t>();
      }
      clipboard_->Write(content, expected,
                        [this, result](bool success) {
                          ReplySuccess(result, Json(success));
                        });
      return;
    }
    if (method == "clipboard.selectImage") {
      if (clipboard_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "剪贴板服务尚未初始化");
      }
      clipboard_->SelectImage([this, result](std::optional<Json> image) {
        ReplySuccess(result, image.has_value() ? *image : Json(nullptr));
      });
      return;
    }
    if (method == "desktop.apply") {
      if (desktop_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "桌面服务尚未初始化");
      }
      if (clipboard_ != nullptr) {
        clipboard_->SetLimits(ObjectArgument(args, "capacity"));
      }
      ReplySuccess(result, desktop_->Apply(args));
      return;
    }
    if (method == "desktop.shortcut") {
      const Json nested = ObjectArgument(args, "shortcut");
      const Json shortcut = nested.empty() ? args : nested;
      if (desktop_ != nullptr) desktop_->ApplyShortcutIfNeeded(shortcut);
      ReplySuccess(result, Json(nullptr));
      return;
    }
    if (method == "desktop.shortcut.prepare") {
      ReplySuccess(result,
                   desktop_->PrepareShortcut(ObjectArgument(args, "shortcut")));
      return;
    }
    if (method == "desktop.shortcut.commit") {
      desktop_->CommitShortcut(StringArgument(args, "ticket"));
      ReplySuccess(result, Json(nullptr));
      return;
    }
    if (method == "desktop.shortcut.rollback") {
      desktop_->RollbackShortcut(StringArgument(args, "ticket"));
      ReplySuccess(result, Json(nullptr));
      return;
    }
    if (method == "desktop.appearancePreview" ||
        method == "desktop.appearancePreviewEnd") {
      if (desktop_ == nullptr) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                         "桌面服务尚未初始化");
      }
      const Json outcome =
          method == "desktop.appearancePreview"
              ? desktop_->AppearancePreview(args)
              : desktop_->AppearancePreviewEnd(args);
      ReplySuccess(result, outcome);
      return;
    }
    if (method == "desktop.action") {
      if (desktop_ != nullptr) desktop_->Action(args);
      ReplySuccess(result, Json(nullptr));
      return;
    }
    if (method == "desktop.quit") {
      if (quit_watchdog_active_) {
        KillTimer(window_, NativeBridge::kQuitWatchdog);
        quit_watchdog_active_ = false;
      }
      ReplySuccess(result, Json(nullptr));
      PostMessageW(window_, NativeBridge::kQuitMessage, 0, 0);
      return;
    }
    result->NotImplemented();
  } catch (const zclip::native::NativeError& error) {
    ReplyError(result, zclip::native::ErrorCodeName(error.code()), error.what());
  } catch (const std::exception&) {
    ReplyError(result, "security", "安全校验或密钥访问失败，已停止对应操作");
  }
}

/// 初始化私有存储，所有步骤成功后才接管排他目录锁与各项服务。
Json NativeBridge::Initialize() {
  if (initialized_) return nullptr;
  const std::filesystem::path root = zclip::native::DefaultDataRoot();
  zclip::native::EnsurePrivateDirectory(root.parent_path());
  zclip::native::EnsurePrivateDirectory(root);
  const std::filesystem::path lock_path = root / L".lock";
  HANDLE handle = CreateFileW(
      lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
      FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                     "无法打开本机数据目录锁");
  }
  OVERLAPPED overlap{};
  bool locked = false;
  // 初始化失败时先主动解锁，再关闭句柄，使下一次初始化能立即重试。
  const auto close_lock = [&overlap, &locked](HANDLE file) {
    if (locked) UnlockFileEx(file, 0, 1, 0, &overlap);
    CloseHandle(file);
  };
  std::unique_ptr<void, decltype(close_lock)> lock_handle(handle, close_lock);
  zclip::native::SecurePrivateFile(lock_path);
  locked = LockFileEx(lock_handle.get(),
                      LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                      0, 1, 0, &overlap) != FALSE;
  if (!locked) {
    throw zclip::native::NativeError(
        zclip::native::ErrorCode::kStorage,
        "另一个 ZClip 实例正在使用本机数据目录");
  }
  auto vault = std::make_unique<zclip::native::SecretVault>(
      std::make_unique<zclip::native::WindowsSecretFiles>(
          zclip::native::DefaultSecretsDirectory()));
  auto crypto = std::make_unique<zclip::native::CryptoService>(*vault);
  const std::filesystem::path database = root / L"zclip.sqlite3";
  const bool existing = std::filesystem::exists(database);
  if (existing) {
    crypto->Material("device.sign", false);
    crypto->Material("device.exchange", false);
    crypto->Material("tls.key", false);
    if (!vault->Read("tls.certificate").has_value()) {
      throw zclip::native::NativeError(
          zclip::native::ErrorCode::kSecurity,
          "既有数据库缺少 TLS 证书，已停止生成替代身份");
    }
  }
  crypto->Identity();
  auto store = std::make_unique<zclip::native::EncryptedStore>(database, *crypto);
  auto network = std::make_unique<zclip::native::NetworkService>(
      *crypto, [this](Json event) { Emit(std::move(event)); });
  if (const auto checkpoint = store->Get("meta", "captureCheckpoint");
      checkpoint.has_value()) {
    std::lock_guard<std::mutex> lock(checkpoint_mutex_);
    capture_checkpoint_ = *checkpoint;
  }
  vault_ = std::move(vault);
  crypto_ = std::move(crypto);
  store_ = std::move(store);
  network_ = std::move(network);
  initialized_ = true;
  data_lock_ = lock_handle.release();
  return nullptr;
}

Json NativeBridge::BackgroundCall(
    const std::string& method, const Json& args,
    const std::function<bool()>& should_cancel) {
  if (method == "initialize") return Initialize();
  if (method == "network.stop" && network_ == nullptr) return nullptr;
  if (store_ == nullptr || crypto_ == nullptr) {
    throw zclip::native::NativeError(zclip::native::ErrorCode::kStorage,
                                     "本机服务尚未初始化");
  }
  if (method == "store.get") {
    const auto value =
        store_->Get(zclip::native::RequiredString(args, "collection"),
                    zclip::native::RequiredString(args, "id"));
    return value.has_value() ? *value : Json(nullptr);
  }
  if (method == "store.list") {
    const int offset = args.value("offset", 0);
    const int limit = args.value("limit", 10000);
    const std::string kind = StringArgument(args, "kind");
    std::optional<std::int64_t> before_created;
    if (args.contains("beforeCreated") &&
        args["beforeCreated"].is_number_integer() &&
        !args["beforeCreated"].is_number_float()) {
      before_created = args["beforeCreated"].get<std::int64_t>();
    }
    std::optional<std::string> before_id;
    if (args.contains("beforeId") && args["beforeId"].is_string()) {
      before_id = args["beforeId"].get<std::string>();
    }
    return store_->List(zclip::native::RequiredString(args, "collection"), offset,
                        limit, args.value("query", std::string()), kind,
                        before_created, before_id, should_cancel);
  }
  if (method == "store.commit") {
    const auto item = args.find("mutations");
    if (item == args.end() || !item->is_array()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "存储变更格式无效");
    }
    store_->Commit(*item);
    return nullptr;
  }
  if (method == "crypto.identity") return crypto_->Identity();
  if (method == "crypto.admin") {
    return crypto_->AdminKey(zclip::native::RequiredString(args, "groupId"));
  }
  if (method == "crypto.sign") {
    const auto bytes = zclip::native::Base64Decode(
        zclip::native::RequiredString(args, "bytes"));
    std::optional<std::string> group;
    if (args.contains("groupId") && args["groupId"].is_string()) {
      group = args["groupId"].get<std::string>();
    }
    return crypto_->Sign(bytes, group);
  }
  if (method == "crypto.verify") {
    return crypto_->Verify(
        zclip::native::Base64Decode(zclip::native::RequiredString(args, "bytes")),
        zclip::native::RequiredString(args, "signature"),
        zclip::native::RequiredString(args, "publicKey"));
  }
  if (method == "crypto.seal") {
    return crypto_->Seal(
        ObjectArgument(args, "header"),
        zclip::native::Base64Decode(
            zclip::native::RequiredString(args, "headerBytes")),
        zclip::native::Base64Decode(
            zclip::native::RequiredString(args, "plaintext")),
        args.contains("recipients") && args["recipients"].is_array()
            ? args["recipients"]
            : Json::array());
  }
  if (method == "crypto.open") {
    if (!args.contains("envelope") || !args["envelope"].is_object()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "信封格式无效");
    }
    const zclip::native::Bytes plaintext = crypto_->Open(
        args["envelope"], zclip::native::RequiredString(args, "sourceKey"),
        zclip::native::RequiredString(args, "ownId"));
    const Json payload = zclip::native::ParseJsonObject(
        zclip::native::BytesString(plaintext));
    if (payload.value("kind", std::string()) == "image") {
      const auto png = payload.find("png");
      if (png != payload.end() && png->is_string()) {
        zclip::native::ClipboardService::NormalizePng(
            zclip::native::Base64Decode(png->get<std::string>()), true,
            24 * 1024 * 1024);
      }
    }
    return zclip::native::Base64Encode(plaintext);
  }
  if (network_ == nullptr) {
    throw zclip::native::NativeError(zclip::native::ErrorCode::kNetwork,
                                     "局域网服务尚未初始化");
  }
  if (method == "network.configure") {
    network_->Configure(args);
    return nullptr;
  }
  if (method == "network.connect") {
    network_->Connect(zclip::native::RequiredString(args, "id"),
                      args.value("pairing", false));
    return nullptr;
  }
  if (method == "network.send") {
    network_->Send(zclip::native::RequiredString(args, "id"),
                   ObjectArgument(args, "message"));
    return nullptr;
  }
  if (method == "network.code") {
    return network_->PairingCode(
        zclip::native::RequiredString(args, "id"),
        zclip::native::Base64Decode(
            zclip::native::RequiredString(args, "transcript")));
  }
  if (method == "network.disconnect") {
    network_->Disconnect(zclip::native::RequiredString(args, "id"));
    return nullptr;
  }
  if (method == "network.stop") {
    network_->Stop();
    return nullptr;
  }
  throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                   "不支持的本机操作");
}
