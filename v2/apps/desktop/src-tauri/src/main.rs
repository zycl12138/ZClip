//! ZClip v2 桌面端可执行文件入口。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    zclip_desktop_lib::run();
}
