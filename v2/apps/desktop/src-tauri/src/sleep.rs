//! 桌面端窗口生命周期与快捷浮窗智能休眠状态机。
//!
//! 设计要点：
//! - 纯逻辑状态机，不直接持有平台窗口句柄或定时器，确保所有状态转换确定且可单元测试；
//! - 主窗口关闭即销毁释放 WebView，回归纯 Rust 后台常驻态；
//! - 快捷浮窗支持固定/取消固定与三档智能休眠（立即释放 / 闲置倒计时释放 / 保持常驻）；
//! - 通过单调递增的展示代次（`generation`）和可取消休眠令牌（`sleep_token`），
//!   确保旧复制反馈绝不误关新打开的浮窗、超时前重新唤出浮窗时旧休眠令牌立即失效。

use serde::{Deserialize, Serialize};

/// 快捷浮窗默认的闲置休眠释放时长（秒，5 分钟）。
pub const DEFAULT_QUICK_SLEEP_SECS: u64 = 300;

/// 快捷浮窗隐藏后的智能休眠策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "secs", rename_all = "snake_case")]
pub enum QuickWindowSleepMode {
    /// 隐藏后立即销毁 WebView，后台保持纯 Rust 零 WebView 占用。
    Immediate,
    /// 隐藏后在指定秒数内无再次唤出时自动销毁 WebView（默认 300 秒）。
    AfterIdleSecs(u64),
    /// 隐藏后保持 WebView 常驻热态，换取再次唤出秒开体验。
    KeepWarm,
}

impl Default for QuickWindowSleepMode {
    fn default() -> Self {
        Self::AfterIdleSecs(DEFAULT_QUICK_SLEEP_SECS)
    }
}

/// 触发快捷浮窗隐藏的来源原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickHideReason {
    /// 窗口失去焦点。
    Blur,
    /// 历史条目串行复制完成反馈（携带发起复制时的窗口展示代次，防止旧请求污染新窗口）。
    CopyCompleted {
        /// 发起该复制请求时的浮窗展示代次。
        request_generation: u64,
    },
    /// 用户按下 `Esc`、点击关闭按钮或通过全局快捷键显式收起浮窗。
    ExplicitClose,
}

/// 状态机针对隐藏请求给出的确定性动作指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickHideAction {
    /// 忽略本次请求（例如已处于隐藏态、固定态失焦或过期展示代次的复制反馈）。
    Ignored,
    /// 立即销毁快捷浮窗 WebView 释放内存。
    DestroyImmediately {
        /// 本次关闭对应的展示代次。
        generation: u64,
    },
    /// 先隐藏浮窗并启动可取消的闲置休眠倒计时，到期仅当令牌仍匹配时销毁 WebView。
    ScheduleSleep {
        /// 本次休眠任务唯一令牌。
        token: u64,
        /// 休眠等待秒数。
        delay_secs: u64,
        /// 本次隐藏对应的展示代次。
        generation: u64,
    },
    /// 仅隐藏浮窗并保持热态，不安排销毁计时器。
    HideKeepWarm {
        /// 本次隐藏对应的展示代次。
        generation: u64,
    },
}

/// 对外暴露的窗口运行状态轻量摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowStateSummary {
    /// 主窗口 WebView 当前是否存在。
    pub main_window_exists: bool,
    /// 快捷浮窗 WebView 当前是否存在。
    pub quick_window_exists: bool,
    /// 快捷浮窗当前是否处于可见展示态。
    pub quick_visible: bool,
    /// 快捷浮窗当前是否处于固定态。
    pub quick_pinned: bool,
    /// 快捷浮窗当前展示代次（每次唤出单调递增）。
    pub quick_generation: u64,
    /// 当前是否挂载了等待触发的休眠倒计时令牌。
    pub sleep_armed: bool,
    /// 当前生效的快捷浮窗休眠策略。
    pub sleep_mode: QuickWindowSleepMode,
}

/// 主窗口与快捷浮窗统一生命周期状态机。
#[derive(Debug, Clone)]
pub struct WindowLifecycleState {
    main_window_exists: bool,
    quick_window_exists: bool,
    quick_visible: bool,
    pinned: bool,
    generation: u64,
    sleep_token: u64,
    pending_sleep_token: Option<u64>,
    sleep_mode: QuickWindowSleepMode,
}

impl WindowLifecycleState {
    /// 按初始固定状态与休眠策略创建生命周期状态机（默认零窗口后台态）。
    pub fn new(pinned: bool, sleep_mode: QuickWindowSleepMode) -> Self {
        Self {
            main_window_exists: false,
            quick_window_exists: false,
            quick_visible: false,
            pinned,
            generation: 0,
            sleep_token: 0,
            pending_sleep_token: None,
            sleep_mode,
        }
    }

    /// 标记主窗口已创建并打开。
    pub fn on_main_opened(&mut self) {
        self.main_window_exists = true;
    }

    /// 标记主窗口已关闭并销毁 WebView。
    pub fn on_main_destroyed(&mut self) {
        self.main_window_exists = false;
    }

    /// 返回主窗口当前是否存在。
    pub fn main_window_exists(&self) -> bool {
        self.main_window_exists
    }

    /// 返回快捷浮窗 WebView 当前是否存在。
    pub fn quick_window_exists(&self) -> bool {
        self.quick_window_exists
    }

    /// 返回快捷浮窗当前是否可见。
    pub fn is_quick_visible(&self) -> bool {
        self.quick_visible
    }

    /// 返回快捷浮窗当前是否固定。
    pub fn is_pinned(&self) -> bool {
        self.pinned
    }

    /// 返回快捷浮窗当前展示代次。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 返回当前休眠令牌最新序号。
    pub fn current_sleep_token(&self) -> u64 {
        self.sleep_token
    }

    /// 返回当前生效的休眠策略。
    pub fn sleep_mode(&self) -> QuickWindowSleepMode {
        self.sleep_mode
    }

    /// 标记快捷浮窗已唤出显示：递增展示代次并立即使所有旧休眠令牌失效。
    pub fn on_quick_shown(&mut self) -> u64 {
        self.quick_window_exists = true;
        self.quick_visible = true;
        self.generation = self.generation.saturating_add(1);
        // 递增令牌并清空挂起令牌，确保此前仍在等待的旧休眠倒计时绝不会误杀新唤出的浮窗。
        self.sleep_token = self.sleep_token.saturating_add(1);
        self.pending_sleep_token = None;
        self.generation
    }

    /// 更新快捷浮窗固定状态。
    pub fn set_pinned(&mut self, pinned: bool) {
        self.pinned = pinned;
    }

    /// 更新快捷浮窗休眠策略；若当前浮窗正处于隐藏热态，则按新策略返回必要的重新调度动作。
    pub fn set_sleep_mode(&mut self, mode: QuickWindowSleepMode) -> QuickHideAction {
        self.sleep_mode = mode;
        if !self.quick_window_exists || self.quick_visible {
            return QuickHideAction::Ignored;
        }
        self.arm_sleep_for_hidden_quick()
    }

    /// 处理快捷浮窗隐藏请求并返回下一步应执行的确定性动作。
    pub fn on_quick_hide_requested(&mut self, reason: QuickHideReason) -> QuickHideAction {
        if !self.quick_window_exists || !self.quick_visible {
            return QuickHideAction::Ignored;
        }

        match reason {
            QuickHideReason::Blur => {
                // 固定态下失去焦点不自动隐藏，保持浮窗置顶可见。
                if self.pinned {
                    return QuickHideAction::Ignored;
                }
            }
            QuickHideReason::CopyCompleted { request_generation } => {
                // 固定态下复制后不自动隐藏；慢复制回调若属于旧展示代次则严禁关闭新窗口。
                if self.pinned || request_generation != self.generation {
                    return QuickHideAction::Ignored;
                }
            }
            QuickHideReason::ExplicitClose => {
                // Esc 或显式关闭按钮在固定态下也允许收起浮窗。
            }
        }

        self.quick_visible = false;
        self.arm_sleep_for_hidden_quick()
    }

    /// 休眠倒计时到期后校验令牌是否仍有效；仅返回 `true` 时调用方才应销毁快捷浮窗 WebView。
    pub fn should_destroy_on_sleep_timeout(&mut self, token: u64) -> bool {
        if self.quick_window_exists
            && !self.quick_visible
            && self.pending_sleep_token == Some(token)
        {
            self.quick_window_exists = false;
            self.pending_sleep_token = None;
            self.sleep_token = self.sleep_token.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// 标记快捷浮窗已被系统或外部流程销毁，清空所有隐藏态令牌。
    pub fn on_quick_destroyed(&mut self) {
        self.quick_window_exists = false;
        self.quick_visible = false;
        self.pending_sleep_token = None;
        self.sleep_token = self.sleep_token.saturating_add(1);
    }

    /// 导出当前窗口状态的轻量摘要快照。
    pub fn snapshot(&self) -> WindowStateSummary {
        WindowStateSummary {
            main_window_exists: self.main_window_exists,
            quick_window_exists: self.quick_window_exists,
            quick_visible: self.quick_visible,
            quick_pinned: self.pinned,
            quick_generation: self.generation,
            sleep_armed: self.pending_sleep_token.is_some(),
            sleep_mode: self.sleep_mode,
        }
    }

    /// 为已隐藏且仍存在的快捷浮窗按当前策略生成休眠令牌或销毁指令。
    fn arm_sleep_for_hidden_quick(&mut self) -> QuickHideAction {
        self.sleep_token = self.sleep_token.saturating_add(1);
        let token = self.sleep_token;
        let generation = self.generation;

        match self.sleep_mode {
            QuickWindowSleepMode::Immediate | QuickWindowSleepMode::AfterIdleSecs(0) => {
                self.quick_window_exists = false;
                self.pending_sleep_token = None;
                QuickHideAction::DestroyImmediately { generation }
            }
            QuickWindowSleepMode::AfterIdleSecs(delay_secs) => {
                self.pending_sleep_token = Some(token);
                QuickHideAction::ScheduleSleep {
                    token,
                    delay_secs,
                    generation,
                }
            }
            QuickWindowSleepMode::KeepWarm => {
                self.pending_sleep_token = None;
                QuickHideAction::HideKeepWarm { generation }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpinned_hide_schedules_sleep_and_destroys_on_matching_timeout() {
        let mut state = WindowLifecycleState::new(false, QuickWindowSleepMode::AfterIdleSecs(300));
        let gen1 = state.on_quick_shown();
        assert_eq!(gen1, 1);
        assert!(state.quick_window_exists());
        assert!(state.is_quick_visible());

        let action = state.on_quick_hide_requested(QuickHideReason::Blur);
        let token = match action {
            QuickHideAction::ScheduleSleep {
                token,
                delay_secs,
                generation,
            } => {
                assert_eq!(delay_secs, 300);
                assert_eq!(generation, 1);
                token
            }
            other => panic!("期望安排休眠倒计时，实际得到: {other:?}"),
        };
        assert!(state.quick_window_exists());
        assert!(!state.is_quick_visible());
        assert!(state.snapshot().sleep_armed);

        // 错令牌不会误杀窗口。
        assert!(!state.should_destroy_on_sleep_timeout(token + 99));
        assert!(state.quick_window_exists());

        // 匹配令牌到期后应触发销毁并回到零窗口态。
        assert!(state.should_destroy_on_sleep_timeout(token));
        assert!(!state.quick_window_exists());
        assert!(!state.snapshot().sleep_armed);

        // 同一令牌不可重复触发。
        assert!(!state.should_destroy_on_sleep_timeout(token));
    }

    #[test]
    fn reopening_quick_window_cancels_previous_sleep_token() {
        let mut state = WindowLifecycleState::new(false, QuickWindowSleepMode::AfterIdleSecs(300));
        let gen1 = state.on_quick_shown();
        assert_eq!(gen1, 1);

        let token1 = match state.on_quick_hide_requested(QuickHideReason::ExplicitClose) {
            QuickHideAction::ScheduleSleep { token, .. } => token,
            other => panic!("期望生成休眠令牌，实际得到: {other:?}"),
        };

        // 在倒计时结束前再次唤出浮窗。
        let gen2 = state.on_quick_shown();
        assert_eq!(gen2, 2);
        assert!(state.is_quick_visible());
        assert!(!state.snapshot().sleep_armed);

        // 旧令牌到期时绝不能误杀重新打开的浮窗。
        assert!(!state.should_destroy_on_sleep_timeout(token1));
        assert!(state.quick_window_exists());
        assert!(state.is_quick_visible());

        // 再次隐藏后生成新令牌，旧令牌依然无效，仅新令牌可销毁。
        let token2 = match state.on_quick_hide_requested(QuickHideReason::Blur) {
            QuickHideAction::ScheduleSleep { token, .. } => token,
            other => panic!("期望生成新休眠令牌，实际得到: {other:?}"),
        };
        assert_ne!(token1, token2);
        assert!(!state.should_destroy_on_sleep_timeout(token1));
        assert!(state.should_destroy_on_sleep_timeout(token2));
        assert!(!state.quick_window_exists());
    }

    #[test]
    fn pinned_window_ignores_blur_and_copy_but_allows_explicit_close() {
        let mut state = WindowLifecycleState::new(true, QuickWindowSleepMode::Immediate);
        let gen1 = state.on_quick_shown();

        // 固定态下失焦与复制完成都不隐藏。
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::Blur),
            QuickHideAction::Ignored
        );
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::CopyCompleted {
                request_generation: gen1,
            }),
            QuickHideAction::Ignored
        );
        assert!(state.is_quick_visible());

        // Esc / 显式关闭仍可隐藏并按策略立即销毁。
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::ExplicitClose),
            QuickHideAction::DestroyImmediately { generation: gen1 }
        );
        assert!(!state.quick_window_exists());
        assert!(!state.is_quick_visible());
    }

    #[test]
    fn stale_copy_feedback_cannot_close_newer_window_generation() {
        let mut state = WindowLifecycleState::new(false, QuickWindowSleepMode::KeepWarm);
        let gen1 = state.on_quick_shown();
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::ExplicitClose),
            QuickHideAction::HideKeepWarm { generation: gen1 }
        );

        let gen2 = state.on_quick_shown();
        assert_eq!(gen2, gen1 + 1);

        // 旧展示代次的慢复制回调晚到，必须被严格忽略。
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::CopyCompleted {
                request_generation: gen1,
            }),
            QuickHideAction::Ignored
        );
        assert!(state.is_quick_visible());

        // 匹配当前展示代次的复制完成回调才允许隐藏。
        assert_eq!(
            state.on_quick_hide_requested(QuickHideReason::CopyCompleted {
                request_generation: gen2,
            }),
            QuickHideAction::HideKeepWarm { generation: gen2 }
        );
        assert!(!state.is_quick_visible());
    }

    #[test]
    fn main_window_open_and_destroy_lifecycle_tracked() {
        let mut state = WindowLifecycleState::new(false, QuickWindowSleepMode::default());
        assert!(!state.main_window_exists());
        state.on_main_opened();
        assert!(state.main_window_exists());
        state.on_main_destroyed();
        assert!(!state.main_window_exists());
    }
}
