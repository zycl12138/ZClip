//! 可控时钟抽象模块。
//!
//! 生产环境使用 [`SystemClock`] 读取操作系统时间，
//! 单元测试与多设备模拟使用 [`FakeClock`] 精确控制 5 秒实时窗口、回执有效期与事件过期边界。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 跨平台同步引擎统一时钟契约（Unix 毫秒时间戳）。
pub trait Clock: Send + Sync {
    /// 返回当前 Unix 毫秒时间戳。
    fn now_ms(&self) -> u64;
}

/// 基于操作系统墙钟时间的生产环境时钟。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// 创建系统时钟实例。
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

/// 基于原子整数的可控测试时钟，用于无竞态地模拟时间推进与边界校验。
#[derive(Debug)]
pub struct FakeClock {
    now_ms: AtomicU64,
}

impl FakeClock {
    /// 以指定的初始 Unix 毫秒时间戳创建可控时钟。
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    /// 向前推进指定毫秒数（采用饱和加法避免溢出），返回推进后的当前时间。
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.now_ms
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                Some(curr.saturating_add(delta_ms))
            })
            .map(|prev| prev.saturating_add(delta_ms))
            .unwrap_or_else(|_| self.now_ms.load(Ordering::SeqCst))
    }

    /// 直接设置当前 Unix 毫秒时间戳。
    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_and_sets_deterministically() {
        let clock = FakeClock::new(10_000);
        assert_eq!(clock.now_ms(), 10_000);
        assert_eq!(clock.advance_ms(5_000), 15_000);
        assert_eq!(clock.now_ms(), 15_000);
        clock.set_ms(42_000);
        assert_eq!(clock.now_ms(), 42_000);
    }

    #[test]
    fn system_clock_returns_nonzero_epoch_ms() {
        let clock = SystemClock::new();
        assert!(clock.now_ms() > 0);
    }
}
