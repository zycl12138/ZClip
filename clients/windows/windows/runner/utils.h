#ifndef RUNNER_UTILS_H_
#define RUNNER_UTILS_H_

#include <string>
#include <vector>

/// 为当前进程创建控制台，并重定向标准输出和标准错误。
/// 原生启动器与 Flutter 库共享该控制台。
void CreateAndAttachConsole();

/// 将以空字符结尾的 UTF-16 字符串转换为标准字符串。
/// 输出采用 UTF-8 编码，转换失败时返回空字符串。
std::string Utf8FromUtf16(const wchar_t* utf16_string);

/// 读取命令行参数并返回字符串列表。
/// 列表采用 UTF-8 编码，读取失败时返回空列表。
std::vector<std::string> GetCommandLineArguments();

#endif  // RUNNER_UTILS_H_ 头文件保护结束
