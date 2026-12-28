//! 多显示器桌面边缘吸附与快捷浮窗纯几何计算模块。
//!
//! 职责边界：
//! - 屏蔽 macOS（AppKit 统一逻辑点坐标系，`scale_factor == 1.0`）与 Windows（虚拟桌面物理像素坐标系）的底层差异；
//! - 严格识别显示器外边缘（[`is_outer_edge`]），防止浮窗被吸附到多显示器拼缝中导致无法唤出；
//! - 实现磁吸接近度计算（56 逻辑像素阈值）、边缘吸附与自由悬浮落点判定、光标所在屏展开选边以及 8 方向自由缩放计算；
//! - 全纯函数设计，零系统调用，方便全量单元测试覆盖单屏/多屏/混 DPI 边界场景。

/// 快捷浮窗默认展开宽度（逻辑像素）。
pub const DRAWER_EXPANDED_WIDTH: f64 = 380.0;
/// 快捷浮窗默认展开高度（逻辑像素）。
pub const DRAWER_EXPANDED_HEIGHT: f64 = 520.0;
/// 快捷浮窗最小展开宽度（逻辑像素）。
pub const DRAWER_MIN_WIDTH: f64 = 300.0;
/// 快捷浮窗最大展开宽度（逻辑像素）。
pub const DRAWER_MAX_WIDTH: f64 = 560.0;
/// 快捷浮窗最小展开高度（逻辑像素）。
pub const DRAWER_MIN_HEIGHT: f64 = 340.0;
/// 快捷浮窗最大展开高度（逻辑像素）。
pub const DRAWER_MAX_HEIGHT: f64 = 780.0;
/// 边缘收起细条宽度（逻辑像素）。
pub const DRAWER_COLLAPSED_WIDTH: f64 = 6.0;
/// 边缘收起宽条宽度（逻辑像素）。
pub const DRAWER_COLLAPSED_WIDTH_WIDE: f64 = 10.0;
/// 边缘收起条高度（逻辑像素）。
pub const DRAWER_COLLAPSED_HEIGHT: f64 = 136.0;
/// 悬停水滴预览窗口宽度（逻辑像素）。
pub const DRAWER_PEEK_WIDTH: f64 = 36.0;
/// 悬停水滴预览窗口高度（逻辑像素）。
pub const DRAWER_PEEK_HEIGHT: f64 = 180.0;
/// 显示器工作区安全留白（逻辑像素）。
pub const DRAWER_WORK_AREA_MARGIN: f64 = 16.0;
/// 拖动浮窗进入屏幕外边缘磁吸预览与自动吸附的逻辑距离阈值（逻辑像素）。
pub const DOCK_PROXIMITY_THRESHOLD: f64 = 56.0;

/// 判定相邻显示器拼缝的容差（坐标单位）。
const SEAM_OVERLAP_TOLERANCE: f64 = 24.0;
/// 两台显示器在垂直方向共享同一水平拼缝带的最小重叠量。
const MIN_VERTICAL_OVERLAP: f64 = 16.0;

/// 快捷浮窗各状态下的逻辑尺寸配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DrawerDimensions {
    /// 展开态宽度（逻辑像素）。
    pub expanded_width: f64,
    /// 展开态高度（逻辑像素）。
    pub expanded_height: f64,
    /// 收起边缘条宽度（6 或 10 逻辑像素）。
    pub collapsed_width: f64,
}

impl Default for DrawerDimensions {
    /// 返回默认浮窗尺寸配置。
    fn default() -> Self {
        Self {
            expanded_width: DRAWER_EXPANDED_WIDTH,
            expanded_height: DRAWER_EXPANDED_HEIGHT,
            collapsed_width: DRAWER_COLLAPSED_WIDTH,
        }
    }
}

impl DrawerDimensions {
    /// 将任意输入尺寸安全裁剪到合法范围。
    pub fn clamped(w: f64, h: f64, collapsed_w: f64) -> Self {
        let expanded_width = if w.is_finite() {
            w.clamp(DRAWER_MIN_WIDTH, DRAWER_MAX_WIDTH)
        } else {
            DRAWER_EXPANDED_WIDTH
        };
        let expanded_height = if h.is_finite() {
            h.clamp(DRAWER_MIN_HEIGHT, DRAWER_MAX_HEIGHT)
        } else {
            DRAWER_EXPANDED_HEIGHT
        };
        let collapsed_width = if collapsed_w.is_finite() && collapsed_w >= 8.0 {
            DRAWER_COLLAPSED_WIDTH_WIDE
        } else {
            DRAWER_COLLAPSED_WIDTH
        };
        Self {
            expanded_width,
            expanded_height,
            collapsed_width,
        }
    }
}

/// 校验缩放手柄边标识是否合法（支持四边与四角）。
pub fn is_valid_resize_edge(edge: &str) -> bool {
    let (w, h) = resize_edge_axes(edge);
    w || h
}

/// 返回指定缩放手柄影响的维度 `(是否影响宽度, 是否影响高度)`。
pub fn resize_edge_axes(edge: &str) -> (bool, bool) {
    match edge.trim().to_ascii_lowercase().as_str() {
        "e" | "w" => (true, false),
        "n" | "s" => (false, true),
        "ne" | "nw" | "se" | "sw" => (true, true),
        _ => (false, false),
    }
}

/// 单窗快捷抽屉的三种几何形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawerSizeMode {
    /// 正常展开态（可搜索、浏览、点击复制）。
    Expanded,
    /// 贴边收起态（6px 或 10px × 136px 细长触发条）。
    Collapsed,
    /// 悬停水滴预览态（36 × 180px 透明水滴热区）。
    Peek,
}

/// 屏幕边缘停靠方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockSide {
    /// 屏幕左侧外边缘。
    Left,
    /// 屏幕右侧外边缘。
    Right,
}

impl DockSide {
    /// 解析字符串为停靠方向（仅接受 `"left"` 与 `"right"`）。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "left" => Ok(Self::Left),
            "right" => Ok(Self::Right),
            _ => Err(format!("无效的停靠边 '{raw}'，仅支持 left 或 right")),
        }
    }

    /// 转换为协议与持久化使用的标准小写字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
        }
    }

    /// 返回对侧停靠方向。
    pub fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// 单台显示器的全屏矩形与可用工作区矩形描述。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MonitorRect {
    /// 显示器完整左上角 X 坐标（用于拼缝判定）。
    pub x: f64,
    /// 显示器完整左上角 Y 坐标。
    pub y: f64,
    /// 显示器完整宽度。
    pub width: f64,
    /// 显示器完整高度。
    pub height: f64,
    /// 扣除菜单栏/Dock/任务栏后的工作区左上角 X 坐标。
    pub work_x: f64,
    /// 扣除菜单栏/Dock/任务栏后的工作区左上角 Y 坐标。
    pub work_y: f64,
    /// 可用工作区宽度。
    pub work_width: f64,
    /// 可用工作区高度。
    pub work_height: f64,
    /// 缩放因子（macOS 归一化后恒为 1.0；Windows 为当前显示器 DPI 缩放比）。
    pub scale_factor: f64,
    /// 是否为主显示器。
    pub is_primary: bool,
}

impl MonitorRect {
    /// 构造工作区等于全屏区域的简化测试显示器描述。
    #[cfg(test)]
    pub fn simple(x: f64, y: f64, width: f64, height: f64, is_primary: bool) -> Self {
        Self {
            x,
            y,
            width,
            height,
            work_x: x,
            work_y: y,
            work_width: width,
            work_height: height,
            scale_factor: 1.0,
            is_primary,
        }
    }

    /// 返回显示器右边界坐标。
    pub fn right(&self) -> f64 {
        self.x + self.width
    }

    /// 返回显示器下边界坐标。
    pub fn bottom(&self) -> f64 {
        self.y + self.height
    }

    /// 返回显示器水平中心坐标。
    pub fn center_x(&self) -> f64 {
        self.x + self.width / 2.0
    }

    /// 返回显示器垂直中心坐标。
    pub fn center_y(&self) -> f64 {
        self.y + self.height / 2.0
    }

    /// 判断给定桌面坐标点是否落在该显示器内。
    pub fn contains_point(&self, px: f64, py: f64) -> bool {
        px >= self.x && px <= self.right() && py >= self.y && py <= self.bottom()
    }
}

/// 窗口在统一桌面坐标系中的矩形。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowRect {
    /// 左上角 X 坐标。
    pub x: f64,
    /// 左上角 Y 坐标。
    pub y: f64,
    /// 窗口宽度。
    pub width: f64,
    /// 窗口高度。
    pub height: f64,
}

impl WindowRect {
    /// 返回窗口几何中心点。
    pub fn center(&self) -> (f64, f64) {
        (self.x + self.width / 2.0, self.y + self.height / 2.0)
    }
}

/// 贴边定位计算完成后的目标窗口几何结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedDrawerPlacement {
    /// 目标显示器索引。
    pub monitor_index: usize,
    /// 目标左上角 X 坐标（macOS 为逻辑点，Windows 为物理像素）。
    pub physical_x: i32,
    /// 目标左上角 Y 坐标（macOS 为逻辑点，Windows 为物理像素）。
    pub physical_y: i32,
    /// 目标逻辑宽度。
    pub logical_width: f64,
    /// 目标逻辑高度。
    pub logical_height: f64,
    /// 目标物理宽度。
    pub physical_width: u32,
    /// 目标物理高度。
    pub physical_height: u32,
}

/// 拖动期间距离最近安全外边缘的磁吸接近度结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DockProximityResult {
    /// 候选吸附显示器索引。
    pub monitor_index: usize,
    /// 候选吸附边。
    pub side: DockSide,
    /// 距目标外边缘的逻辑距离（逻辑像素）。
    pub distance: f64,
    /// 线性磁吸强度（`0.0..=1.0`，用于渲染边缘微光与触发触感）。
    pub strength: f64,
}

/// 拖动松手后的落点决策：贴边吸附或自由悬浮。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DragDropResolution {
    /// 命中外边缘磁吸区，自动贴齐指定显示器的安全外边。
    Docked {
        /// 目标显示器索引。
        monitor_index: usize,
        /// 目标吸附边。
        side: DockSide,
    },
    /// 远离所有外边缘，保持自由悬浮并仅轻度裁剪到当前显示器工作区内。
    Floating {
        /// 裁剪后窗口左上角 X 坐标。
        x: f64,
        /// 裁剪后窗口左上角 Y 坐标。
        y: f64,
        /// 距离最近的参考边（用于清空磁吸视觉状态）。
        nearest_side: DockSide,
    },
}

/// 计算两台显示器在垂直方向上的重叠高度。
pub fn vertical_overlap(a: &MonitorRect, b: &MonitorRect) -> f64 {
    let top = a.y.max(b.y);
    let bottom = a.bottom().min(b.bottom());
    (bottom - top).max(0.0)
}

/// 判断第 `idx` 台显示器的 `side` 边是否为无遮挡外边缘（非多屏拼缝）。
pub fn is_outer_edge(monitors: &[MonitorRect], idx: usize, side: DockSide) -> bool {
    let Some(m) = monitors.get(idx) else {
        return false;
    };

    for (j, other) in monitors.iter().enumerate() {
        if j == idx || vertical_overlap(m, other) < MIN_VERTICAL_OVERLAP {
            continue;
        }
        match side {
            DockSide::Right => {
                if other.x >= m.right() - SEAM_OVERLAP_TOLERANCE {
                    return false;
                }
            }
            DockSide::Left => {
                if other.right() <= m.x + SEAM_OVERLAP_TOLERANCE {
                    return false;
                }
            }
        }
    }

    true
}

/// 查找包含（或距中心最近于）给定坐标点的显示器，无坐标时优先返回主显示器。
pub fn find_preferred_monitor(
    monitors: &[MonitorRect],
    point: Option<(f64, f64)>,
) -> Option<usize> {
    if monitors.is_empty() {
        return None;
    }

    if let Some((px, py)) = point {
        if let Some(idx) = monitors.iter().position(|m| m.contains_point(px, py)) {
            return Some(idx);
        }
        let mut best_idx = 0;
        let mut best_dist = f64::INFINITY;
        for (i, m) in monitors.iter().enumerate() {
            let dx = px - m.center_x();
            let dy = py - m.center_y();
            let dist = dx * dx + dy * dy;
            if dist < best_dist {
                best_dist = dist;
                best_idx = i;
            }
        }
        return Some(best_idx);
    }

    monitors.iter().position(|m| m.is_primary).or(Some(0))
}

/// 为指定停靠边选择最安全的显示器，严格避开多屏拼缝。
pub fn select_dock_monitor(
    monitors: &[MonitorRect],
    side: DockSide,
    current_center: Option<(f64, f64)>,
) -> Option<usize> {
    let preferred = find_preferred_monitor(monitors, current_center)?;
    if is_outer_edge(monitors, preferred, side) {
        return Some(preferred);
    }

    let pref_mon = &monitors[preferred];
    let safe_candidates: Vec<usize> = (0..monitors.len())
        .filter(|&i| is_outer_edge(monitors, i, side))
        .collect();

    if !safe_candidates.is_empty() {
        return safe_candidates.into_iter().min_by(|&a, &b| {
            let ma = &monitors[a];
            let mb = &monitors[b];
            let v_dist_a = (ma.center_y() - pref_mon.center_y()).abs();
            let v_dist_b = (mb.center_y() - pref_mon.center_y()).abs();
            v_dist_a
                .total_cmp(&v_dist_b)
                .then_with(|| mb.is_primary.cmp(&ma.is_primary))
                .then_with(|| {
                    let h_dist_a = (ma.center_x() - pref_mon.center_x()).abs();
                    let h_dist_b = (mb.center_x() - pref_mon.center_x()).abs();
                    h_dist_a.total_cmp(&h_dist_b)
                })
        });
    }

    match side {
        DockSide::Right => {
            (0..monitors.len()).max_by(|&a, &b| monitors[a].right().total_cmp(&monitors[b].right()))
        }
        DockSide::Left => {
            (0..monitors.len()).min_by(|&a, &b| monitors[a].x.total_cmp(&monitors[b].x))
        }
    }
}

/// 计算拖动中的浮窗距离最近安全外边缘的磁吸接近度。
pub fn compute_dock_proximity(
    monitors: &[MonitorRect],
    window_rect: WindowRect,
    threshold: f64,
) -> Option<DockProximityResult> {
    let idx = find_preferred_monitor(monitors, Some(window_rect.center()))?;
    let mon = &monitors[idx];
    let scale = if mon.scale_factor > 0.0 {
        mon.scale_factor
    } else {
        1.0
    };
    let eff_threshold = threshold.max(1.0);
    let mut best: Option<(usize, DockSide, f64)> = None;

    for side in [DockSide::Left, DockSide::Right] {
        if !is_outer_edge(monitors, idx, side) {
            continue;
        }
        let raw_dist = match side {
            DockSide::Left => (window_rect.x - mon.work_x).max(0.0),
            DockSide::Right => {
                ((mon.work_x + mon.work_width) - (window_rect.x + window_rect.width)).max(0.0)
            }
        };
        let logical_dist = raw_dist / scale;
        if best.map(|(_, _, d)| logical_dist < d).unwrap_or(true) {
            best = Some((idx, side, logical_dist));
        }
    }

    // 三屏及以上水平排列时，若当前位于中间屏，则检索同行左右外屏的安全外边缘。
    if best.is_none() {
        for (other_idx, other) in monitors.iter().enumerate() {
            if other_idx == idx || vertical_overlap(mon, other) < MIN_VERTICAL_OVERLAP {
                continue;
            }
            let other_scale = if other.scale_factor > 0.0 {
                other.scale_factor
            } else {
                1.0
            };
            for side in [DockSide::Left, DockSide::Right] {
                if !is_outer_edge(monitors, other_idx, side) {
                    continue;
                }
                let raw_dist = match side {
                    DockSide::Left => (window_rect.x - other.work_x).abs(),
                    DockSide::Right => ((other.work_x + other.work_width)
                        - (window_rect.x + window_rect.width))
                        .abs(),
                };
                let logical_dist = raw_dist / other_scale;
                if best.map(|(_, _, d)| logical_dist < d).unwrap_or(true) {
                    best = Some((other_idx, side, logical_dist));
                }
            }
        }
    }

    let (monitor_index, side, distance) = best?;
    let strength = if distance >= eff_threshold {
        0.0
    } else {
        (1.0 - distance / eff_threshold).clamp(0.0, 1.0)
    };

    Some(DockProximityResult {
        monitor_index,
        side,
        distance,
        strength,
    })
}

/// 将自由悬浮窗口坐标温和裁剪到当前显示器可用工作区内，不强制吸附边缘。
pub fn clamp_floating_drawer_to_monitor(monitors: &[MonitorRect], rect: WindowRect) -> (f64, f64) {
    let Some(idx) = find_preferred_monitor(monitors, Some(rect.center())) else {
        return (rect.x, rect.y);
    };
    let mon = &monitors[idx];
    let max_x = (mon.work_x + mon.work_width - rect.width).max(mon.work_x);
    let max_y = (mon.work_y + mon.work_height - rect.height).max(mon.work_y);
    (
        rect.x.clamp(mon.work_x, max_x),
        rect.y.clamp(mon.work_y, max_y),
    )
}

/// 在当前显示器工作区内安全调整自由悬浮窗口尺寸（先确定所在显示器，避免跨屏跳动）。
pub fn compute_floating_drawer_resize_on_current_monitor(
    monitors: &[MonitorRect],
    current_rect: WindowRect,
    dims: DrawerDimensions,
) -> WindowRect {
    let safe_dims = DrawerDimensions::clamped(
        dims.expanded_width,
        dims.expanded_height,
        dims.collapsed_width,
    );
    let Some(idx) = find_preferred_monitor(monitors, Some(current_rect.center())) else {
        return WindowRect {
            x: current_rect.x,
            y: current_rect.y,
            width: safe_dims.expanded_width,
            height: safe_dims.expanded_height,
        };
    };

    let mon = &monitors[idx];
    let scale = if mon.scale_factor > 0.0 {
        mon.scale_factor
    } else {
        1.0
    };
    let work_w = mon.work_width.max(1.0);
    let work_h = mon.work_height.max(1.0);
    let max_w_logical = ((work_w / scale) - DRAWER_WORK_AREA_MARGIN).clamp(1.0, DRAWER_MAX_WIDTH);
    let max_h_logical = ((work_h / scale) - DRAWER_WORK_AREA_MARGIN).clamp(1.0, DRAWER_MAX_HEIGHT);
    let target_w_phys = (safe_dims.expanded_width.min(max_w_logical) * scale)
        .round()
        .min(work_w)
        .max(1.0);
    let target_h_phys = (safe_dims.expanded_height.min(max_h_logical) * scale)
        .round()
        .min(work_h)
        .max(1.0);
    let max_x = (mon.work_x + work_w - target_w_phys).max(mon.work_x);
    let max_y = (mon.work_y + work_h - target_h_phys).max(mon.work_y);

    WindowRect {
        x: current_rect.x.clamp(mon.work_x, max_x),
        y: current_rect.y.clamp(mon.work_y, max_y),
        width: target_w_phys,
        height: target_h_phys,
    }
}

/// 拖动松手时的边缘磁吸判定：落入阈值内自动吸附，否则停留在用户松手位置自由悬浮。
pub fn resolve_edge_only_drag_drop(
    monitors: &[MonitorRect],
    current_rect: WindowRect,
    previous_side: DockSide,
    threshold: f64,
) -> DragDropResolution {
    if let Some(prox) = compute_dock_proximity(monitors, current_rect, threshold) {
        if prox.distance <= threshold {
            return DragDropResolution::Docked {
                monitor_index: prox.monitor_index,
                side: prox.side,
            };
        }
        let (x, y) = clamp_floating_drawer_to_monitor(monitors, current_rect);
        return DragDropResolution::Floating {
            x,
            y,
            nearest_side: prox.side,
        };
    }

    let (x, y) = clamp_floating_drawer_to_monitor(monitors, current_rect);
    DragDropResolution::Floating {
        x,
        y,
        nearest_side: previous_side,
    }
}

/// 收起或显式贴边时为当前窗口选择最邻近的安全外边缘，绝不回跳到原显示器。
pub fn resolve_drag_drop_dock(
    monitors: &[MonitorRect],
    current_rect: WindowRect,
    previous_side: DockSide,
) -> Option<(usize, DockSide)> {
    let idx = find_preferred_monitor(monitors, Some(current_rect.center()))?;
    let mon = &monitors[idx];
    let left_outer = is_outer_edge(monitors, idx, DockSide::Left);
    let right_outer = is_outer_edge(monitors, idx, DockSide::Right);

    match (left_outer, right_outer) {
        (true, false) => Some((idx, DockSide::Left)),
        (false, true) => Some((idx, DockSide::Right)),
        (true, true) => {
            let dist_left = (current_rect.x - mon.work_x).max(0.0);
            let dist_right =
                ((mon.work_x + mon.work_width) - (current_rect.x + current_rect.width)).max(0.0);
            if (dist_left - dist_right).abs() < 1.0 {
                Some((idx, previous_side))
            } else if dist_left < dist_right {
                Some((idx, DockSide::Left))
            } else {
                Some((idx, DockSide::Right))
            }
        }
        (false, false) => {
            let mut best: Option<(usize, DockSide, f64)> = None;
            for (other_idx, other) in monitors.iter().enumerate() {
                if other_idx == idx || vertical_overlap(mon, other) < MIN_VERTICAL_OVERLAP {
                    continue;
                }
                for side in [DockSide::Left, DockSide::Right] {
                    if !is_outer_edge(monitors, other_idx, side) {
                        continue;
                    }
                    let dist = match side {
                        DockSide::Left => (current_rect.x - other.work_x).abs(),
                        DockSide::Right => ((other.work_x + other.work_width)
                            - (current_rect.x + current_rect.width))
                            .abs(),
                    };
                    let better = match best {
                        None => true,
                        Some((_, prev_best_side, prev_dist)) => {
                            if (dist - prev_dist).abs() < 1.0 {
                                side == previous_side && prev_best_side != previous_side
                            } else {
                                dist < prev_dist
                            }
                        }
                    };
                    if better {
                        best = Some((other_idx, side, dist));
                    }
                }
            }
            if let Some((m, s, _)) = best {
                Some((m, s))
            } else {
                select_dock_monitor(monitors, previous_side, Some(current_rect.center()))
                    .map(|m| (m, previous_side))
            }
        }
    }
}

/// 快捷键或托盘唤出时的光标跟随策略：优先在鼠标所在显示器的安全外边缘展开。
pub fn resolve_cursor_expand_dock(
    monitors: &[MonitorRect],
    cursor: (f64, f64),
    preferred_side: DockSide,
) -> Option<(usize, DockSide)> {
    let idx = find_preferred_monitor(monitors, Some(cursor))?;
    if is_outer_edge(monitors, idx, preferred_side) {
        return Some((idx, preferred_side));
    }
    let alt = preferred_side.opposite();
    if is_outer_edge(monitors, idx, alt) {
        return Some((idx, alt));
    }
    select_dock_monitor(monitors, preferred_side, Some(cursor)).map(|m| (m, preferred_side))
}

/// 自动选屏并计算指定停靠边、形态与自定义尺寸的贴边矩形。
pub fn compute_drawer_rect_for_mode_with_dims(
    monitors: &[MonitorRect],
    side: DockSide,
    mode: DrawerSizeMode,
    current_rect: Option<WindowRect>,
    dims: DrawerDimensions,
) -> Option<ResolvedDrawerPlacement> {
    let current_center = current_rect.map(|r| r.center());
    let target_idx = select_dock_monitor(monitors, side, current_center)?;
    compute_drawer_rect_on_monitor_with_dims(monitors, target_idx, side, mode, current_rect, dims)
}

/// 在指定显示器与停靠边上精确计算展开、收起或水滴预览矩形（按工作区安全裁剪并保持垂直中心连贯）。
pub fn compute_drawer_rect_on_monitor_with_dims(
    monitors: &[MonitorRect],
    target_idx: usize,
    side: DockSide,
    mode: DrawerSizeMode,
    current_rect: Option<WindowRect>,
    dims: DrawerDimensions,
) -> Option<ResolvedDrawerPlacement> {
    let mon = monitors.get(target_idx)?;
    let current_center = current_rect.map(|r| r.center());
    let prev_monitor = find_preferred_monitor(monitors, current_center);
    let scale = if mon.scale_factor > 0.0 {
        mon.scale_factor
    } else {
        1.0
    };

    let safe_dims = DrawerDimensions::clamped(
        dims.expanded_width,
        dims.expanded_height,
        dims.collapsed_width,
    );
    let logical_work_w = (mon.work_width / scale).max(1.0);
    let logical_work_h = (mon.work_height / scale).max(1.0);
    let max_w_on_mon = (logical_work_w - DRAWER_WORK_AREA_MARGIN)
        .max(1.0)
        .min(logical_work_w);
    let max_h_on_mon = (logical_work_h - DRAWER_WORK_AREA_MARGIN)
        .max(1.0)
        .min(logical_work_h);

    let (logical_w, logical_h) = match mode {
        DrawerSizeMode::Expanded => (
            safe_dims.expanded_width.min(max_w_on_mon),
            safe_dims.expanded_height.min(max_h_on_mon),
        ),
        DrawerSizeMode::Collapsed => (safe_dims.collapsed_width, DRAWER_COLLAPSED_HEIGHT),
        DrawerSizeMode::Peek => (DRAWER_PEEK_WIDTH, DRAWER_PEEK_HEIGHT),
    };

    let phys_w = (logical_w * scale).round().max(1.0);
    let phys_h = (logical_h * scale).round().max(1.0);

    let phys_x = match side {
        DockSide::Left => mon.work_x,
        DockSide::Right => mon.work_x + mon.work_width - phys_w,
    };

    let min_y = mon.work_y;
    let max_y = (mon.work_y + mon.work_height - phys_h).max(min_y);

    let desired_y = match (current_rect, prev_monitor) {
        (Some(rect), Some(prev_idx)) if prev_idx == target_idx => {
            let center_y = rect.y + rect.height / 2.0;
            (center_y - phys_h / 2.0).clamp(min_y, max_y)
        }
        _ => (mon.work_y + (mon.work_height - phys_h) / 2.0).clamp(min_y, max_y),
    };

    Some(ResolvedDrawerPlacement {
        monitor_index: target_idx,
        physical_x: phys_x.round() as i32,
        physical_y: desired_y.round() as i32,
        logical_width: logical_w,
        logical_height: logical_h,
        physical_width: phys_w as u32,
        physical_height: phys_h as u32,
    })
}

/// 指针捕获缩放期间的纯几何帧计算（支持 `"e"|"w"|"n"|"s"|"ne"|"nw"|"se"|"sw"`）。
///
/// 吸附态下保持停靠外边缘绝对贴齐屏幕边界；自由悬浮态下锚定对侧边并限制在显示器工作区内。
pub fn compute_resized_drawer_rect(
    initial: WindowRect,
    monitor: &MonitorRect,
    edge: &str,
    dx: f64,
    dy: f64,
    docked: bool,
    dock_side: DockSide,
) -> WindowRect {
    let scale = if monitor.scale_factor > 0.0 {
        monitor.scale_factor
    } else {
        1.0
    };
    let dx = if dx.is_finite() { dx } else { 0.0 };
    let dy = if dy.is_finite() { dy } else { 0.0 };

    let work_left = monitor.work_x;
    let work_top = monitor.work_y;
    let work_w = monitor.work_width.max(1.0);
    let work_h = monitor.work_height.max(1.0);
    let work_right = work_left + work_w;
    let work_bottom = work_top + work_h;

    let max_w_logical = ((work_w / scale) - DRAWER_WORK_AREA_MARGIN).clamp(1.0, DRAWER_MAX_WIDTH);
    let max_h_logical = ((work_h / scale) - DRAWER_WORK_AREA_MARGIN).clamp(1.0, DRAWER_MAX_HEIGHT);
    let max_w_phys = (max_w_logical * scale).min(work_w).max(1.0);
    let max_h_phys = (max_h_logical * scale).min(work_h).max(1.0);
    let min_w_phys = (DRAWER_MIN_WIDTH * scale).min(max_w_phys);
    let min_h_phys = (DRAWER_MIN_HEIGHT * scale).min(max_h_phys);

    let edge_norm = edge.trim().to_ascii_lowercase();
    let moves_west = matches!(edge_norm.as_str(), "w" | "nw" | "sw");
    let moves_east = matches!(edge_norm.as_str(), "e" | "ne" | "se");
    let moves_north = matches!(edge_norm.as_str(), "n" | "nw" | "ne");
    let moves_south = matches!(edge_norm.as_str(), "s" | "sw" | "se");

    let init_right = initial.x + initial.width;
    let init_bottom = initial.y + initial.height;

    let (next_x, next_w) = if moves_west {
        let anchor_right = if docked && dock_side == DockSide::Right {
            work_right
        } else {
            init_right.clamp(work_left + min_w_phys, work_right)
        };
        let avail_w = (anchor_right - work_left).clamp(min_w_phys, max_w_phys);
        let target_w = (initial.width - dx).clamp(min_w_phys, avail_w);
        (anchor_right - target_w, target_w)
    } else if moves_east {
        let anchor_left = if docked && dock_side == DockSide::Left {
            work_left
        } else {
            initial
                .x
                .clamp(work_left, (work_right - min_w_phys).max(work_left))
        };
        let avail_w = (work_right - anchor_left).clamp(min_w_phys, max_w_phys);
        let target_w = (initial.width + dx).clamp(min_w_phys, avail_w);
        (anchor_left, target_w)
    } else if docked {
        let clamped_w = initial.width.clamp(min_w_phys, max_w_phys);
        let x = match dock_side {
            DockSide::Left => work_left,
            DockSide::Right => work_right - clamped_w,
        };
        (x, clamped_w)
    } else {
        let clamped_w = initial.width.clamp(min_w_phys, max_w_phys);
        let x = initial
            .x
            .clamp(work_left, (work_right - clamped_w).max(work_left));
        (x, clamped_w)
    };

    let (next_y, next_h) = if moves_north {
        let anchor_bottom = init_bottom.clamp(work_top + min_h_phys, work_bottom);
        let avail_h = (anchor_bottom - work_top).clamp(min_h_phys, max_h_phys);
        let target_h = (initial.height - dy).clamp(min_h_phys, avail_h);
        (anchor_bottom - target_h, target_h)
    } else if moves_south {
        let anchor_top = initial
            .y
            .clamp(work_top, (work_bottom - min_h_phys).max(work_top));
        let avail_h = (work_bottom - anchor_top).clamp(min_h_phys, max_h_phys);
        let target_h = (initial.height + dy).clamp(min_h_phys, avail_h);
        (anchor_top, target_h)
    } else {
        let clamped_h = initial.height.clamp(min_h_phys, max_h_phys);
        let y = initial
            .y
            .clamp(work_top, (work_bottom - clamped_h).max(work_top));
        (y, clamped_h)
    };

    WindowRect {
        x: next_x.round(),
        y: next_y.round(),
        width: next_w.round().max(1.0),
        height: next_h.round().max(1.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outer_edge_avoids_inter_monitor_seam() {
        let left = MonitorRect::simple(-1920.0, 0.0, 1920.0, 1080.0, false);
        let right = MonitorRect::simple(0.0, 0.0, 1920.0, 1080.0, true);
        let monitors = [left, right];

        assert!(is_outer_edge(&monitors, 0, DockSide::Left));
        assert!(!is_outer_edge(&monitors, 0, DockSide::Right));
        assert!(!is_outer_edge(&monitors, 1, DockSide::Left));
        assert!(is_outer_edge(&monitors, 1, DockSide::Right));
    }

    #[test]
    fn cursor_expand_switches_to_safe_outer_edge_on_left_monitor() {
        let left = MonitorRect::simple(-1920.0, 0.0, 1920.0, 1080.0, false);
        let right = MonitorRect::simple(0.0, 0.0, 1920.0, 1080.0, true);
        let monitors = [left, right];

        // 光标在左屏且偏好右侧时，右边缘是拼缝，自动切换到左屏安全左外边。
        let resolved = resolve_cursor_expand_dock(&monitors, (-400.0, 500.0), DockSide::Right);
        assert_eq!(resolved, Some((0, DockSide::Left)));
    }

    #[test]
    fn edge_only_drag_drop_snaps_within_threshold_and_floats_when_away() {
        let monitors = [MonitorRect::simple(0.0, 0.0, 1440.0, 900.0, true)];

        // 距右边缘 20px <= 56px，磁吸停靠右侧。
        let near_right = WindowRect {
            x: 1440.0 - 380.0 - 20.0,
            y: 200.0,
            width: 380.0,
            height: 520.0,
        };
        assert_eq!(
            resolve_edge_only_drag_drop(
                &monitors,
                near_right,
                DockSide::Left,
                DOCK_PROXIMITY_THRESHOLD
            ),
            DragDropResolution::Docked {
                monitor_index: 0,
                side: DockSide::Right,
            }
        );

        // 停在屏幕中央时保持自由悬浮，不强行跳回边缘。
        let center = WindowRect {
            x: 500.0,
            y: 180.0,
            width: 380.0,
            height: 520.0,
        };
        assert!(matches!(
            resolve_edge_only_drag_drop(
                &monitors,
                center,
                DockSide::Right,
                DOCK_PROXIMITY_THRESHOLD
            ),
            DragDropResolution::Floating { x, y, .. } if (x - 500.0).abs() < 0.5 && (y - 180.0).abs() < 0.5
        ));
    }

    #[test]
    fn docked_right_west_resize_keeps_right_edge_flush() {
        let mon = MonitorRect::simple(0.0, 0.0, 1440.0, 900.0, true);
        let initial = WindowRect {
            x: 1440.0 - 380.0,
            y: 190.0,
            width: 380.0,
            height: 520.0,
        };
        let resized =
            compute_resized_drawer_rect(initial, &mon, "w", -80.0, 0.0, true, DockSide::Right);
        assert_eq!(resized.width, 460.0);
        assert_eq!(resized.x + resized.width, 1440.0);
    }
}
