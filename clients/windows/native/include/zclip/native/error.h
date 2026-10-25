#ifndef ZCLIP_NATIVE_ERROR_H_
#define ZCLIP_NATIVE_ERROR_H_

#include <stdexcept>
#include <string>

namespace zclip::native {

/// 原生受控错误类别；Dart 侧只接收固定说明，不包含业务正文。
enum class ErrorCode {
  kInvalid,
  kCaptureIdentity,
  kSecurity,
  kStorage,
  kNetwork,
  kBusy,
  kNotFound,
};

/// 不携带敏感数据的原生异常。
class NativeError : public std::runtime_error {
 public:
  /// 使用错误类别和固定中文说明创建异常。
  NativeError(ErrorCode code, const std::string& message)
      : std::runtime_error(message), code_(code) {}

  /// 返回稳定错误类别。
  ErrorCode code() const noexcept { return code_; }

 private:
  ErrorCode code_;
};

/// 抛出受控原生错误。
[[noreturn]] inline void Fail(ErrorCode code, const std::string& message) {
  throw NativeError(code, message);
}

/// 返回与 Dart 通道一致的错误代码。
inline const char* ErrorCodeName(ErrorCode code) {
  switch (code) {
    case ErrorCode::kInvalid:
      return "invalid";
    case ErrorCode::kCaptureIdentity:
      return "captureIdentity";
    case ErrorCode::kSecurity:
      return "security";
    case ErrorCode::kStorage:
      return "storage";
    case ErrorCode::kNetwork:
      return "network";
    case ErrorCode::kBusy:
      return "busy";
    case ErrorCode::kNotFound:
      return "missing";
  }
  return "security";
}

/// 返回不包含底层异常的用户说明。
inline const char* ErrorCodeMessage(ErrorCode code) {
  switch (code) {
    case ErrorCode::kInvalid:
      return "数据格式、图片尺寸或大小不符合当前限制";
    case ErrorCode::kCaptureIdentity:
      return "无法读取系统启动代次，未创建剪贴板历史；请重新启动应用";
    case ErrorCode::kSecurity:
      return "安全校验或密钥访问失败，已停止对应操作";
    case ErrorCode::kStorage:
      return "本机存储无法可靠保存，请检查磁盘空间和目录权限";
    case ErrorCode::kNetwork:
      return "局域网连接暂不可用，内容保留在待发队列";
    case ErrorCode::kBusy:
      return "操作过于频繁，请稍后重试";
    case ErrorCode::kNotFound:
      return "请求的记录不存在或已被清理";
  }
  return "安全校验或密钥访问失败，已停止对应操作";
}

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_ERROR_H_
