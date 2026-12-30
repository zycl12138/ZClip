//! 极简纯内存顺序粘贴队列（[`PasteStack`]）与纯文本粘贴清洗工具。
//!
//! 设计要点：
//! - 队列仅保存 `EventId` 与截断后的轻量预览文本，不驻留图片大字节，关闭或清空时立即释放容量；
//! - 严格遵循 FIFO（先进先出）顺序弹出，有界容量上限防内存无界增长，自动防连续重复入队；
//! - 纯文本清洗统一换行并剔除不可见零宽字符与首尾冗余空白，供 `Shift+Enter` 纯文本粘贴直接复用。

use std::collections::VecDeque;

use zclip_protocol::types::EventId;
use zclip_storage::__serde::{Deserialize, Serialize};

/// 顺序粘贴队列默认有界容量上限。
pub const DEFAULT_PASTE_STACK_CAPACITY: usize = 50;

/// 单条顺序粘贴队列预览文本的最大字符数（控制内存占用）。
const MAX_PREVIEW_CHARS: usize = 160;

/// 顺序粘贴队列中的轻量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "zclip_storage::__serde")]
pub struct PasteStackEntry {
    /// 对应历史记录事件标识（粘贴时按需从加密存储解密完整正文）。
    pub event_id: EventId,
    /// 截断后的展示预览文本。
    pub preview: String,
}

/// 顺序粘贴队列的当前状态快照（供桌面端界面渲染）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "zclip_storage::__serde")]
pub struct PasteStackSnapshot {
    /// 顺序粘贴队列当前是否处于开启状态。
    pub enabled: bool,
    /// 按 FIFO 顺序排列的待粘贴条目列表。
    pub items: Vec<PasteStackEntry>,
}

/// 极简纯内存有界 FIFO 顺序粘贴队列。
#[derive(Debug, Clone)]
pub struct PasteStack {
    enabled: bool,
    capacity: usize,
    items: VecDeque<PasteStackEntry>,
}

impl Default for PasteStack {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl PasteStack {
    /// 使用指定有界容量创建顺序粘贴队列（容量至少为 1，初始为关闭态）。
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            enabled: false,
            capacity: cap,
            items: VecDeque::new(),
        }
    }

    /// 使用默认容量（[`DEFAULT_PASTE_STACK_CAPACITY`]）创建顺序粘贴队列。
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_PASTE_STACK_CAPACITY)
    }

    /// 开启顺序粘贴模式。
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// 关闭顺序粘贴模式，并自动清空队列且回收堆内存。
    pub fn disable(&mut self) {
        self.enabled = false;
        self.items.clear();
        self.items.shrink_to_fit();
    }

    /// 查询顺序粘贴模式当前是否处于开启状态。
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// 返回队列允许的最大条目容量。
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 返回当前队列中尚未弹出的剩余条目数量。
    pub fn remaining(&self) -> usize {
        self.items.len()
    }

    /// 查询当前队列是否为空。
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 在开启状态下将新条目推入队尾；关闭态或与队尾 `event_id` 连续重复时忽略并返回 `false`。
    ///
    /// 超出有界容量时自动淘汰最早入队的条目，保证内存占用严格有界。
    pub fn push(&mut self, event_id: EventId, preview: impl Into<String>) -> bool {
        if !self.enabled {
            return false;
        }
        if self
            .items
            .back()
            .is_some_and(|last| last.event_id == event_id)
        {
            return false;
        }
        if self.items.len() >= self.capacity {
            self.items.pop_front();
        }
        let truncated_preview: String = preview.into().chars().take(MAX_PREVIEW_CHARS).collect();
        self.items.push_back(PasteStackEntry {
            event_id,
            preview: truncated_preview,
        });
        true
    }

    /// 按 FIFO（先进先出）顺序弹出队首下一条待粘贴条目；关闭态或队空时返回 `None`。
    pub fn pop_next(&mut self) -> Option<PasteStackEntry> {
        if !self.enabled {
            return None;
        }
        self.items.pop_front()
    }

    /// 清空队列中的全部条目并回收堆内存（不改变开启/关闭状态）。
    pub fn clear(&mut self) {
        self.items.clear();
        self.items.shrink_to_fit();
    }

    /// 导出当前队列状态与条目的轻量快照。
    pub fn snapshot(&self) -> PasteStackSnapshot {
        PasteStackSnapshot {
            enabled: self.enabled,
            items: self.items.iter().cloned().collect(),
        }
    }
}

/// 清洗用于纯文本粘贴（如 `Shift+Enter`）的字符串。
///
/// 规则：
/// - 统一 `\r\n` 与独立 `\r` 换行为 `\n`；
/// - 去除不可见零宽字符与 BOM（`\u{200B}`、`\u{200C}`、`\u{200D}`、`\u{2060}`、`\u{FEFF}`）；
/// - 去除首尾多余空白。
pub fn normalize_plain_text_for_paste(text: &str) -> String {
    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                normalized.push('\n');
            }
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' => {}
            other => normalized.push(other),
        }
    }
    let trimmed = normalized.trim();
    if trimmed.len() == normalized.len() {
        normalized
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paste_stack_fifo_dedup_capacity_and_disable_release() {
        let mut stack = PasteStack::new(2);
        let e1 = EventId::random();
        let e2 = EventId::random();
        let e3 = EventId::random();

        // 未开启时禁止入队与弹出。
        assert!(!stack.is_enabled());
        assert!(!stack.push(e1, "item-1"));
        assert!(stack.pop_next().is_none());

        stack.enable();
        assert!(stack.is_enabled());
        assert!(stack.push(e1, "item-1"));
        // 连续重复入队同 event_id 应自动忽略。
        assert!(!stack.push(e1, "item-1-dup"));
        assert!(stack.push(e2, "item-2"));
        assert_eq!(stack.remaining(), 2);

        // 超出有界容量 2 时自动淘汰最早的 e1。
        assert!(stack.push(e3, "item-3"));
        assert_eq!(stack.remaining(), 2);
        let snap = stack.snapshot();
        assert!(snap.enabled);
        assert_eq!(snap.items.len(), 2);
        assert_eq!(snap.items[0].event_id, e2);
        assert_eq!(snap.items[1].event_id, e3);

        // FIFO 依次弹出。
        assert_eq!(stack.pop_next().unwrap().event_id, e2);
        assert_eq!(stack.remaining(), 1);
        assert_eq!(stack.pop_next().unwrap().event_id, e3);
        assert_eq!(stack.remaining(), 0);
        assert!(stack.pop_next().is_none());

        // 关闭时自动清空队列。
        assert!(stack.push(e1, "again"));
        stack.disable();
        assert!(!stack.is_enabled());
        assert_eq!(stack.remaining(), 0);
        assert!(stack.snapshot().items.is_empty());
    }

    #[test]
    fn normalize_plain_text_cleans_crlf_and_zero_width() {
        let raw = "\u{FEFF}  hello\r\nworld\u{200B}\rnext\u{200D}line\u{2060}  \r\n";
        assert_eq!(
            normalize_plain_text_for_paste(raw),
            "hello\nworld\nnextline"
        );
        assert_eq!(normalize_plain_text_for_paste("  \u{200B}\u{FEFF}  "), "");
    }
}
