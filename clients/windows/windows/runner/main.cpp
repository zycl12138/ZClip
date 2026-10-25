#include <windows.h>

#include <objbase.h>

#include <cstdlib>
#include <exception>

#include "app_host.h"
#include "utils.h"

namespace {

/// 单实例互斥量名称；同一用户会话只允许一个业务核心。
constexpr wchar_t kSingleInstance[] = L"Local\\ZClip.Windows.SingleInstance";
/// 第二个实例请求显示现有主窗口。
constexpr UINT kShowExistingMessage = WM_APP + 0x103;

/// 唤醒已运行实例；找不到窗口时短暂等待启动完成。
bool ShowExistingInstance() {
  for (int attempt = 0; attempt < 30; ++attempt) {
    HWND existing = FindWindowW(L"ZClipMainWindow", nullptr);
    if (existing != nullptr) {
      PostMessageW(existing, kShowExistingMessage, 0, 0);
      return true;
    }
    Sleep(100);
  }
  return false;
}

}  // namespace

/// 初始化原生运行环境并启动 ZClip。
int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE previous,
                      _In_ wchar_t* command_line, _In_ int show_command) {
  (void)previous;
  (void)command_line;
  (void)show_command;
  if (!AttachConsole(ATTACH_PARENT_PROCESS) && IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }
  const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  if (FAILED(com)) {
    return EXIT_FAILURE;
  }
  // WMI 启动时间查询需要进程级安全设置；已经设置时忽略。
  CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                       RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);

  HANDLE mutex = CreateMutexW(nullptr, TRUE, kSingleInstance);
  if (mutex != nullptr && GetLastError() == ERROR_ALREADY_EXISTS) {
    ShowExistingInstance();
    CloseHandle(mutex);
    CoUninitialize();
    return EXIT_SUCCESS;
  }

  int result = EXIT_FAILURE;
  try {
    AppHost host(instance);
    if (host.Initialize()) {
      result = host.Run();
    }
  } catch (const std::exception&) {
    result = EXIT_FAILURE;
  }
  if (result == EXIT_FAILURE) {
    MessageBoxW(nullptr, L"ZClip 无法初始化本机窗口、安全存储或界面引擎。",
                L"ZClip", MB_OK | MB_ICONERROR);
  }
  if (mutex != nullptr) CloseHandle(mutex);
  CoUninitialize();
  return result;
}
