//! ZClip v2 极致轻量化命令行客户端核心库。
//!
//! 将核心业务逻辑（[`app`]）、跨进程排他文件锁（[`lock`]）与桌面端加密配置只读解析
//! （[`settings_reader`]）与命令行入口分离，便于无全局状态污染的完整单元测试与集成测试。

pub mod app;
pub mod lock;
pub mod settings_reader;
