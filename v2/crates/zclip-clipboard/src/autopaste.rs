//! 跨平台一键直贴（Auto-Paste）原生适配模块。
//!
//! 职责边界：
//! - 捕获当前非本进程的前台应用/窗口句柄，便于唤出 ZClip 浮窗前保存原目标并在用户点击历史项后切回；
//! - 静默检测系统辅助功能/输入模拟权限（macOS 严禁弹出系统授权提示框干扰用户）；
//! - 切回原目标窗口并发送系统级粘贴快捷键（macOS `Cmd + V`，Windows `Ctrl + V`）。
//!
//! 安全与内存约束：
//! - 每次 macOS AppKit 调用均包裹在独立 `autoreleasepool` 与 `catch_unwind` 中，防止后台线程泄漏或无 GUI 崩溃；
//! - CoreGraphics 键盘事件通过 RAII 守卫确保 `CFRelease` 成对释放，绝不泄漏原生句柄；
//! - 严禁在日志中输出任何窗口标题或剪贴板明文。

use serde::{Deserialize, Serialize};

use crate::backend::ClipboardResult;

/// 一键直贴执行结果枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoPasteOutcome {
    /// 已成功向系统投递粘贴快捷键。
    Pasted,
    /// 缺少系统辅助功能/输入模拟权限，上层应优雅降级为“仅已复制到剪贴板”。
    PermissionRequired,
    /// 当前操作系统暂不支持系统级直贴模拟。
    Unsupported,
}

/// 切换至 ZClip 浮窗前捕获的前台目标应用/窗口句柄快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedForegroundTarget {
    /// macOS 目标前台进程 ID（已排除本进程自身）。
    #[cfg(target_os = "macos")]
    pid: i32,
    /// Windows 目标前台窗口句柄 `HWND`（已排除本进程自身窗口）。
    #[cfg(target_os = "windows")]
    hwnd: isize,
    /// 非 macOS / Windows 平台的空占位字段。
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    _unsupported: (),
}

/// 捕获当前系统的前台目标应用或窗口（自动排除本进程自身）。
///
/// - macOS：记录当前最前 `NSRunningApplication` 的 `processIdentifier`；
/// - Windows：记录 `GetForegroundWindow()` 返回的非本进程窗口 `HWND`；
/// - 其他平台：返回 `None`。
pub fn capture_foreground_target() -> Option<SavedForegroundTarget> {
    platform::capture_foreground_target()
}

/// 将先前捕获的前台目标重新激活为当前焦点窗口。
///
/// - macOS：通过 `NSRunningApplication::runningApplicationWithProcessIdentifier` 与 `activateWithOptions` 切回原应用；
/// - Windows：校验窗口仍有效后调用 `SetForegroundWindow` 切回原窗口；
/// - 其他平台：返回 `false`。
pub fn activate_foreground_target(target: &SavedForegroundTarget) -> bool {
    platform::activate_foreground_target(target)
}

/// 静默检测当前进程是否具备系统一键直贴权限。
///
/// - macOS：调用 `ApplicationServices` 的 `AXIsProcessTrusted()`（绝不触发系统弹窗提示）；
/// - Windows：同权限桌面窗口 `SendInput` 无需额外授权，直接返回 `true`；
/// - 其他平台：返回 `false`。
pub fn has_auto_paste_permission() -> bool {
    platform::has_auto_paste_permission()
}

/// 触发一次操作系统级别的粘贴组合键（macOS `Cmd + V`，Windows `Ctrl + V`）。
///
/// 当传入 `target` 且目标可重新激活时，会先切回原应用并等待约 40ms 让窗口焦点稳定，再发送粘贴按键。
/// macOS 未获得辅助功能权限时直接返回 `Ok(AutoPasteOutcome::PermissionRequired)`，不弹窗、不报错。
pub fn trigger_system_paste(
    target: Option<&SavedForegroundTarget>,
) -> ClipboardResult<AutoPasteOutcome> {
    platform::trigger_system_paste(target)
}

#[cfg(target_os = "macos")]
mod platform {
    //! macOS 原生辅助功能权限静默查询、前台应用切换与 CoreGraphics `Cmd + V` 投递实现。

    use std::ffi::c_void;
    use std::ptr::null;
    use std::time::Duration;

    use objc2::msg_send;
    use objc2::rc::{autoreleasepool, Retained};
    use objc2::ClassType;
    use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};

    use super::{AutoPasteOutcome, SavedForegroundTarget};
    use crate::backend::{ClipboardError, ClipboardResult};

    /// 切回原应用后等待窗口焦点稳定的短暂延时（毫秒）。
    const FOCUS_SETTLE_DELAY_MS: u64 = 40;

    /// macOS 美式键盘布局中字母 `V` 的虚拟键码（`kVK_ANSI_V`）。
    const K_VK_ANSI_V: u16 = 9;

    /// CoreGraphics Command 修饰键掩码（`kCGEventFlagMaskCommand`）。
    const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

    /// CoreGraphics HID 事件注入位置（`kCGHIDEventTap`）。
    const K_CG_HID_EVENT_TAP: u32 = 0;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        /// 静默检查当前进程是否已获 macOS 辅助功能信任（`Boolean` 为单字节非零值）。
        fn AXIsProcessTrusted() -> u8;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        /// 创建单个 CoreGraphics 键盘事件对象。
        fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;

        /// 设置 CoreGraphics 事件的修饰键掩码。
        fn CGEventSetFlags(event: *mut c_void, flags: u64);

        /// 将 CoreGraphics 事件投递到指定系统事件节点。
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        /// 释放 CoreFoundation / CoreGraphics 托管对象引用。
        fn CFRelease(cf: *const c_void);
    }

    /// CoreGraphics 事件句柄 RAII 守卫：离开作用域自动 `CFRelease`，防止原生内存泄漏。
    struct CfEventGuard(*mut c_void);

    impl CfEventGuard {
        /// 接管非空 CoreGraphics 事件指针；若为空指针则返回 `None`。
        fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        /// 返回内部原始事件指针供 CoreGraphics API 调用。
        #[inline]
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for CfEventGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: 句柄来自 `CGEventCreateKeyboardEvent` 的 +1 Create 规则，析构时精确释放一次。
                unsafe {
                    CFRelease(self.0.cast::<c_void>());
                }
            }
        }
    }

    /// 安全获取 `NSWorkspace::sharedWorkspace()`，避免无 GUI 会话下返回 `nil` 触发崩溃。
    fn try_shared_workspace() -> Option<Retained<NSWorkspace>> {
        std::panic::catch_unwind(|| {
            // SAFETY: `[NSWorkspace sharedWorkspace]` 为标准类方法，显式以 `Option` 接收防止 nil 崩溃。
            unsafe {
                let cls = NSWorkspace::class();
                let ws: Option<Retained<NSWorkspace>> = msg_send![cls, sharedWorkspace];
                ws
            }
        })
        .ok()
        .flatten()
    }

    /// 捕获当前最前非本进程的 macOS `NSRunningApplication` 进程 ID。
    pub(super) fn capture_foreground_target() -> Option<SavedForegroundTarget> {
        let self_pid = i32::try_from(std::process::id()).ok()?;
        autoreleasepool(|_| {
            std::panic::catch_unwind(|| {
                let workspace = try_shared_workspace()?;
                let app = workspace.frontmostApplication()?;
                // SAFETY: `processIdentifier` 返回 `pid_t`（macOS 上为 `i32`），无内存所有权转移。
                let pid: i32 = unsafe { msg_send![&*app, processIdentifier] };
                if pid <= 0 || pid == self_pid {
                    return None;
                }
                Some(SavedForegroundTarget { pid })
            })
            .ok()
            .flatten()
        })
    }

    /// 通过 PID 查找并激活先前捕获的 macOS 前台应用。
    pub(super) fn activate_foreground_target(target: &SavedForegroundTarget) -> bool {
        if target.pid <= 0 {
            return false;
        }
        let pid = target.pid;
        autoreleasepool(|_| {
            std::panic::catch_unwind(|| {
                // SAFETY: `[NSRunningApplication runningApplicationWithProcessIdentifier:]` 接收 `pid_t`（`i32`），
                // 返回可空 `NSRunningApplication`，由 `Option<Retained<_>>` 安全接管。
                let app: Option<Retained<NSRunningApplication>> = unsafe {
                    let cls = NSRunningApplication::class();
                    msg_send![cls, runningApplicationWithProcessIdentifier: pid]
                };
                let Some(app) = app else {
                    return false;
                };
                // macOS 14+ 标记 `ActivateIgnoringOtherApps` 为弃用但仍保持向后兼容，保留以兼容 macOS 12/13。
                #[allow(deprecated)]
                let options = NSApplicationActivationOptions::ActivateIgnoringOtherApps;
                app.activateWithOptions(options)
            })
            .unwrap_or(false)
        })
    }

    /// 静默调用 `AXIsProcessTrusted()` 检测辅助功能权限，绝不弹出系统提示框。
    pub(super) fn has_auto_paste_permission() -> bool {
        // SAFETY: 无参数纯只读系统框架调用，不涉及指针或内存所有权。
        unsafe { AXIsProcessTrusted() != 0 }
    }

    /// 校验权限、按需切回目标应用并投递一次 `Cmd + V` 按键按下与抬起事件。
    pub(super) fn trigger_system_paste(
        target: Option<&SavedForegroundTarget>,
    ) -> ClipboardResult<AutoPasteOutcome> {
        if !has_auto_paste_permission() {
            return Ok(AutoPasteOutcome::PermissionRequired);
        }

        if let Some(saved) = target {
            if activate_foreground_target(saved) {
                std::thread::sleep(Duration::from_millis(FOCUS_SETTLE_DELAY_MS));
            }
        }

        // SAFETY: 使用默认事件源创建合法虚拟键码的按下与抬起事件，并通过 `CfEventGuard` 托管释放。
        let key_down =
            CfEventGuard::new(unsafe { CGEventCreateKeyboardEvent(null(), K_VK_ANSI_V, true) })
                .ok_or_else(|| {
                    ClipboardError::Unavailable("macOS 创建 Cmd+V 按下键盘事件失败".to_string())
                })?;
        let key_up =
            CfEventGuard::new(unsafe { CGEventCreateKeyboardEvent(null(), K_VK_ANSI_V, false) })
                .ok_or_else(|| {
                    ClipboardError::Unavailable("macOS 创建 Cmd+V 抬起键盘事件失败".to_string())
                })?;

        // SAFETY: 两个事件指针均已校验非空，依次附加 Command 修饰掩码并投递到 HID 事件流。
        unsafe {
            CGEventSetFlags(key_down.as_ptr(), K_CG_EVENT_FLAG_MASK_COMMAND);
            CGEventSetFlags(key_up.as_ptr(), K_CG_EVENT_FLAG_MASK_COMMAND);
            CGEventPost(K_CG_HID_EVENT_TAP, key_down.as_ptr());
            CGEventPost(K_CG_HID_EVENT_TAP, key_up.as_ptr());
        }

        Ok(AutoPasteOutcome::Pasted)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    //! Windows 原生前台窗口句柄捕获、焦点恢复与 `SendInput` `Ctrl + V` 原子投递实现。

    use std::mem::size_of;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, VK_CONTROL, VK_V,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId, IsWindow, SetForegroundWindow,
    };

    use super::{AutoPasteOutcome, SavedForegroundTarget};
    use crate::backend::{ClipboardError, ClipboardResult};

    /// 切回原窗口后等待焦点稳定的短暂延时（毫秒）。
    const FOCUS_SETTLE_DELAY_MS: u64 = 40;

    /// 捕获当前非本进程的 Windows 前台窗口句柄。
    pub(super) fn capture_foreground_target() -> Option<SavedForegroundTarget> {
        // SAFETY: 只读 Win32 窗口与进程 ID 查询，不持有句柄所有权。
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if pid == 0 || pid == std::process::id() {
            return None;
        }
        Some(SavedForegroundTarget {
            hwnd: hwnd as isize,
        })
    }

    /// 校验先前捕获的窗口句柄仍有效后调用 `SetForegroundWindow` 切回焦点。
    pub(super) fn activate_foreground_target(target: &SavedForegroundTarget) -> bool {
        if target.hwnd == 0 {
            return false;
        }
        let hwnd = target.hwnd as HWND;
        // SAFETY: 先通过 `IsWindow` 校验句柄仍然指向有效窗口，再请求置前。
        unsafe { IsWindow(hwnd) != 0 && SetForegroundWindow(hwnd) != 0 }
    }

    /// Windows 同权限桌面窗口使用 `SendInput` 无需额外权限授权，直接返回 `true`。
    pub(super) fn has_auto_paste_permission() -> bool {
        true
    }

    /// 构造单个 Win32 键盘事件 `INPUT` 结构体。
    #[inline]
    fn build_key_input(vk: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// 按需切回原窗口并通过 `SendInput` 原子提交 4 个键盘事件完成 `Ctrl + V`。
    pub(super) fn trigger_system_paste(
        target: Option<&SavedForegroundTarget>,
    ) -> ClipboardResult<AutoPasteOutcome> {
        if let Some(saved) = target {
            if activate_foreground_target(saved) {
                std::thread::sleep(Duration::from_millis(FOCUS_SETTLE_DELAY_MS));
            }
        }

        let inputs = [
            build_key_input(VK_CONTROL, 0),
            build_key_input(VK_V, 0),
            build_key_input(VK_V, KEYEVENTF_KEYUP),
            build_key_input(VK_CONTROL, KEYEVENTF_KEYUP),
        ];

        // SAFETY: `inputs` 为合法连续的 4 个 `INPUT` 数组，元素尺寸由 `size_of::<INPUT>()` 准确给出。
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                size_of::<INPUT>() as i32,
            )
        };
        if sent != inputs.len() as u32 {
            return Err(ClipboardError::Unavailable(
                "Windows SendInput 发送粘贴组合键失败或被权限边界拦截".to_string(),
            ));
        }

        Ok(AutoPasteOutcome::Pasted)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    //! 非 macOS / Windows 平台的一键直贴安全兜底实现。

    use super::{AutoPasteOutcome, SavedForegroundTarget};
    use crate::backend::ClipboardResult;

    /// 非 macOS / Windows 平台暂不支持捕获前台目标。
    pub(super) fn capture_foreground_target() -> Option<SavedForegroundTarget> {
        None
    }

    /// 非 macOS / Windows 平台暂不支持激活前台目标。
    pub(super) fn activate_foreground_target(_target: &SavedForegroundTarget) -> bool {
        false
    }

    /// 非 macOS / Windows 平台默认不具备直贴权限。
    pub(super) fn has_auto_paste_permission() -> bool {
        false
    }

    /// 非 macOS / Windows 平台返回 `Unsupported` 供上层优雅降级。
    pub(super) fn trigger_system_paste(
        _target: Option<&SavedForegroundTarget>,
    ) -> ClipboardResult<AutoPasteOutcome> {
        Ok(AutoPasteOutcome::Unsupported)
    }
}
