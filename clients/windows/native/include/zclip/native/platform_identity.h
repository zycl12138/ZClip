#ifndef ZCLIP_NATIVE_PLATFORM_IDENTITY_H_
#define ZCLIP_NATIVE_PLATFORM_IDENTITY_H_

#include <string>

namespace zclip::native {

/// 构建不透明的本机启动身份：WMI LastBootUpTime、登录 AuthenticationId、
/// Session、Window Station 与 Desktop。任一项不可用时抛出 captureIdentity。
std::string SystemBootIdentity();

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_PLATFORM_IDENTITY_H_
