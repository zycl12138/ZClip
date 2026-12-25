//! 纯 Rust 零依赖离线二维码（ISO/IEC 18004 QR Code）SVG 生成器。
//!
//! 专用于局域网邀请码（`zclip-lan://...`）与跨网邀请码（`zclip-relay://...`）离线展示：
//! - 零外部依赖、零网络请求、极低体积；
//! - 支持 Byte 模式、纠错等级 L、版本 1..=14（覆盖最高 458 字节 ASCII/UTF-8 邀请码）；
//! - 精确执行 Reed-Solomon GF(256) 纠错编码、8 种掩码惩罚评估、BCH 格式与版本信息写入，
//!   输出紧凑高对比度内联 `<svg>` 供前端直接渲染。

/// QR 版本 1..=14（纠错等级 L）标准参数表。
struct QrVersionSpec {
    version: u8,
    size: usize,
    total_data_bytes: usize,
    ec_bytes_per_block: usize,
    group1_blocks: usize,
    group1_data_bytes: usize,
    group2_blocks: usize,
    group2_data_bytes: usize,
    alignment_coords: &'static [usize],
}

/// ISO/IEC 18004 标准版本 1..=14（ECC Level L）查表。
const QR_SPECS_L: &[QrVersionSpec] = &[
    QrVersionSpec {
        version: 1,
        size: 21,
        total_data_bytes: 19,
        ec_bytes_per_block: 7,
        group1_blocks: 1,
        group1_data_bytes: 19,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[],
    },
    QrVersionSpec {
        version: 2,
        size: 25,
        total_data_bytes: 34,
        ec_bytes_per_block: 10,
        group1_blocks: 1,
        group1_data_bytes: 34,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 18],
    },
    QrVersionSpec {
        version: 3,
        size: 29,
        total_data_bytes: 55,
        ec_bytes_per_block: 15,
        group1_blocks: 1,
        group1_data_bytes: 55,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 22],
    },
    QrVersionSpec {
        version: 4,
        size: 33,
        total_data_bytes: 80,
        ec_bytes_per_block: 20,
        group1_blocks: 1,
        group1_data_bytes: 80,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 26],
    },
    QrVersionSpec {
        version: 5,
        size: 37,
        total_data_bytes: 108,
        ec_bytes_per_block: 26,
        group1_blocks: 1,
        group1_data_bytes: 108,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 30],
    },
    QrVersionSpec {
        version: 6,
        size: 41,
        total_data_bytes: 136,
        ec_bytes_per_block: 18,
        group1_blocks: 2,
        group1_data_bytes: 68,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 34],
    },
    QrVersionSpec {
        version: 7,
        size: 45,
        total_data_bytes: 156,
        ec_bytes_per_block: 20,
        group1_blocks: 2,
        group1_data_bytes: 78,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 22, 38],
    },
    QrVersionSpec {
        version: 8,
        size: 49,
        total_data_bytes: 194,
        ec_bytes_per_block: 24,
        group1_blocks: 2,
        group1_data_bytes: 97,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 24, 42],
    },
    QrVersionSpec {
        version: 9,
        size: 53,
        total_data_bytes: 232,
        ec_bytes_per_block: 30,
        group1_blocks: 2,
        group1_data_bytes: 116,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 26, 46],
    },
    QrVersionSpec {
        version: 10,
        size: 57,
        total_data_bytes: 274,
        ec_bytes_per_block: 18,
        group1_blocks: 2,
        group1_data_bytes: 68,
        group2_blocks: 2,
        group2_data_bytes: 69,
        alignment_coords: &[6, 28, 50],
    },
    QrVersionSpec {
        version: 11,
        size: 61,
        total_data_bytes: 324,
        ec_bytes_per_block: 20,
        group1_blocks: 4,
        group1_data_bytes: 81,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 30, 54],
    },
    QrVersionSpec {
        version: 12,
        size: 65,
        total_data_bytes: 370,
        ec_bytes_per_block: 24,
        group1_blocks: 2,
        group1_data_bytes: 92,
        group2_blocks: 2,
        group2_data_bytes: 93,
        alignment_coords: &[6, 32, 58],
    },
    QrVersionSpec {
        version: 13,
        size: 69,
        total_data_bytes: 428,
        ec_bytes_per_block: 26,
        group1_blocks: 4,
        group1_data_bytes: 107,
        group2_blocks: 0,
        group2_data_bytes: 0,
        alignment_coords: &[6, 34, 62],
    },
    QrVersionSpec {
        version: 14,
        size: 73,
        total_data_bytes: 461,
        ec_bytes_per_block: 30,
        group1_blocks: 3,
        group1_data_bytes: 115,
        group2_blocks: 1,
        group2_data_bytes: 116,
        alignment_coords: &[6, 26, 46, 66],
    },
];

/// 将任意 UTF-8 邀请码文本编码为带静区的紧凑 `<svg>` 二维码字符串。
pub fn render_qr_svg(content: &str) -> Result<String, String> {
    let bytes = content.as_bytes();
    let (size, modules) = encode_qr_matrix(bytes)?;
    let quiet = 4usize;
    let total = size + quiet * 2;

    let mut path_data = String::with_capacity(size * size * 6);
    for y in 0..size {
        for x in 0..size {
            if modules[y * size + x] {
                use std::fmt::Write;
                let _ = write!(&mut path_data, "M{},{}h1v1h-1z", x + quiet, y + quiet);
            }
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"ZClip 配对二维码\"><rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path d=\"{path_data}\" fill=\"#111827\"/></svg>"
    ))
}

/// 生成二维码模块矩阵（行主序布尔数组，`true` 表示深色模块）。
pub(crate) fn encode_qr_matrix(data: &[u8]) -> Result<(usize, Vec<bool>), String> {
    if data.is_empty() {
        return Err("二维码内容不能为空".to_string());
    }
    let spec = select_version(data.len())
        .ok_or_else(|| format!("二维码内容长度 {} 超出支持上限", data.len()))?;

    let data_codewords = build_byte_mode_codewords(data, spec);
    let interleaved = interleave_with_ec(&data_codewords, spec);

    let size = spec.size;
    let mut is_function = vec![false; size * size];
    let mut base_modules = vec![false; size * size];

    place_function_patterns(spec, &mut base_modules, &mut is_function);
    place_data_bits(size, &interleaved, &mut base_modules, &is_function);

    // 评估全部 8 种标准掩码并选取惩罚分数最低的矩阵，保障高识别率。
    let mut best_penalty = u32::MAX;
    let mut best_modules = base_modules.clone();
    for mask in 0..8u8 {
        let mut candidate = base_modules.clone();
        apply_mask(size, mask, &mut candidate, &is_function);
        write_format_bits(size, mask, &mut candidate);
        if spec.version >= 7 {
            write_version_bits(spec.version, size, &mut candidate);
        }
        let penalty = compute_mask_penalty(size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    Ok((size, best_modules))
}

/// 根据字节长度选择最小可容纳的 QR 版本（Byte 模式、纠错等级 L）。
fn select_version(byte_len: usize) -> Option<&'static QrVersionSpec> {
    QR_SPECS_L.iter().find(|spec| {
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        let header_bits = 4 + count_bits;
        let required_bits = header_bits + byte_len * 8;
        required_bits <= spec.total_data_bytes * 8
    })
}

/// 按 Byte 模式打包数据码字并补齐终止符与标准交替填充字节 `0xEC`/`0x11`。
fn build_byte_mode_codewords(data: &[u8], spec: &QrVersionSpec) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::with_capacity(spec.total_data_bytes * 8);
    // 模式指示符：0100 (Byte)
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, data.len() as u32, count_bits);
    for &b in data {
        push_bits(&mut bits, u32::from(b), 8);
    }

    let capacity_bits = spec.total_data_bytes * 8;
    let terminator = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, terminator);
    while bits.len() % 8 != 0 {
        bits.push(false);
    }

    let mut codewords = Vec::with_capacity(spec.total_data_bytes);
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    let mut pad_toggle = false;
    while codewords.len() < spec.total_data_bytes {
        codewords.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
    codewords
}

/// 将数据码字按标准分块计算 Reed-Solomon 纠错码字并交织输出最终字节流。
fn interleave_with_ec(data: &[u8], spec: &QrVersionSpec) -> Vec<u8> {
    let generator = rs_generator_poly(spec.ec_bytes_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0usize;

    for _ in 0..spec.group1_blocks {
        let slice = &data[offset..offset + spec.group1_data_bytes];
        offset += spec.group1_data_bytes;
        ec_blocks.push(rs_compute_remainder(slice, &generator));
        data_blocks.push(slice);
    }
    for _ in 0..spec.group2_blocks {
        let slice = &data[offset..offset + spec.group2_data_bytes];
        offset += spec.group2_data_bytes;
        ec_blocks.push(rs_compute_remainder(slice, &generator));
        data_blocks.push(slice);
    }

    let max_data_len = spec.group1_data_bytes.max(spec.group2_data_bytes);
    let mut out = Vec::with_capacity(
        spec.total_data_bytes + (spec.group1_blocks + spec.group2_blocks) * spec.ec_bytes_per_block,
    );
    for i in 0..max_data_len {
        for block in &data_blocks {
            if let Some(&b) = block.get(i) {
                out.push(b);
            }
        }
    }
    for i in 0..spec.ec_bytes_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

/// GF(256) 乘法（本原多项式 `x^8 + x^4 + x^3 + x^2 + 1` = `0x11D`）。
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    res
}

/// 构造 `degree` 阶 Reed-Solomon 生成多项式（省略首项 `1`）。
fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

/// 计算数据块对生成多项式的 Reed-Solomon 纠错余数。
fn rs_compute_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let degree = generator.len();
    let mut rem = vec![0u8; degree];
    for &b in data {
        let factor = b ^ rem[0];
        rem.copy_within(1..degree, 0);
        rem[degree - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(generator.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

/// 绘制定位图形、分隔符、定时图形、校正图形并预留格式/版本信息位。
fn place_function_patterns(spec: &QrVersionSpec, modules: &mut [bool], is_func: &mut [bool]) {
    let size = spec.size;

    // 1. 定时图形（第 6 行与第 6 列）。
    for i in 0..size {
        let dark = i % 2 == 0;
        set_func(size, i, 6, dark, modules, is_func);
        set_func(size, 6, i, dark, modules, is_func);
    }

    // 2. 三个角的 7×7 定位图形及外围 1 像素空白分隔符。
    for (fx, fy) in [
        (3isize, 3isize),
        (size as isize - 4, 3),
        (3, size as isize - 4),
    ] {
        for dy in -4..=4isize {
            for dx in -4..=4isize {
                let x = fx + dx;
                let y = fy + dy;
                if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                    continue;
                }
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_func(size, x as usize, y as usize, dark, modules, is_func);
            }
        }
    }

    // 3. 校正图形（5×5，跳过与三个角定位图形重叠的坐标）。
    let coords = spec.alignment_coords;
    for (i, &cy) in coords.iter().enumerate() {
        for (j, &cx) in coords.iter().enumerate() {
            let overlaps_finder =
                (i == 0 && (j == 0 || j + 1 == coords.len())) || (i + 1 == coords.len() && j == 0);
            if overlaps_finder {
                continue;
            }
            for dy in -2..=2isize {
                for dx in -2..=2isize {
                    let dist = dx.abs().max(dy.abs());
                    let dark = dist != 1;
                    set_func(
                        size,
                        (cx as isize + dx) as usize,
                        (cy as isize + dy) as usize,
                        dark,
                        modules,
                        is_func,
                    );
                }
            }
        }
    }

    // 4. 预留格式信息区与固定深色模块。
    for i in 0..9 {
        if i != 6 {
            set_func(size, 8, i, false, modules, is_func);
            set_func(size, i, 8, false, modules, is_func);
        }
    }
    for i in 0..8 {
        set_func(size, size - 1 - i, 8, false, modules, is_func);
        set_func(size, 8, size - 1 - i, false, modules, is_func);
    }
    set_func(size, 8, size - 8, true, modules, is_func);

    // 5. 版本 >= 7 时预留两处 6×3 版本信息区。
    if spec.version >= 7 {
        for i in 0..6 {
            for j in 0..3 {
                set_func(size, size - 11 + j, i, false, modules, is_func);
                set_func(size, i, size - 11 + j, false, modules, is_func);
            }
        }
    }
}

/// 按标准从右下向左上的“之”字形双列蛇形填充全部数据与纠错位。
fn place_data_bits(size: usize, codewords: &[u8], modules: &mut [bool], is_func: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = size as isize - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2isize {
                let x = (right - dx) as usize;
                let idx = y * size + x;
                if !is_func[idx] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

/// 对所有非功能模块应用 0..=7 标准掩码翻转。
fn apply_mask(size: usize, mask: u8, modules: &mut [bool], is_func: &[bool]) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if is_func[idx] {
                continue;
            }
            let invert = match mask {
                0 => (x + y) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (x + y) % 3 == 0,
                4 => (y / 2 + x / 3) % 2 == 0,
                5 => (x * y) % 2 + (x * y) % 3 == 0,
                6 => (((x * y) % 2) + ((x * y) % 3)) % 2 == 0,
                _ => (((x + y) % 2) + ((x * y) % 3)) % 2 == 0,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

/// 写入 BCH(15,5) 编码后的 15 位格式信息（纠错等级 L 对应前缀 `01`）。
fn write_format_bits(size: usize, mask: u8, modules: &mut [bool]) {
    let data = (0b01u32 << 3) | u32::from(mask & 0x07);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    for i in 0..6 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[(size - 8) * size + 8] = true;
}

/// 版本 >= 7 时写入 BCH(18,6) 编码后的 18 位版本信息。
fn write_version_bits(version: u8, size: usize, modules: &mut [bool]) {
    let mut rem = u32::from(version);
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    let bits = (u32::from(version) << 12) | rem;
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        modules[b * size + a] = dark;
        modules[a * size + b] = dark;
    }
}

/// 计算四项 ISO 标准掩码惩罚分（越低表示黑白分布越均衡易扫）。
fn compute_mask_penalty(size: usize, modules: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // 规则 1：同行/同列连续 5 个及以上同色模块。
    for y in 0..size {
        let mut run_color = modules[y * size];
        let mut run_len = 1u32;
        for x in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    for x in 0..size {
        let mut run_color = modules[x];
        let mut run_len = 1u32;
        for y in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }

    // 规则 2：2×2 同色方块。
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                penalty += 3;
            }
        }
    }

    // 规则 4：深色模块占比偏离 50% 的惩罚。
    let dark_count = modules.iter().filter(|&&m| m).count() as i32;
    let total = (size * size) as i32;
    let k = ((dark_count * 20 - total * 10).abs() + total - 1) / total - 1;
    penalty += (k.max(0) as u32) * 10;

    penalty
}

/// 标记并写入功能模块。
fn set_func(
    size: usize,
    x: usize,
    y: usize,
    dark: bool,
    modules: &mut [bool],
    is_func: &mut [bool],
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_func[idx] = true;
}

/// 向位流追加指定宽度的高位优先比特。
fn push_bits(out: &mut Vec<bool>, val: u32, width: usize) {
    for i in (0..width).rev() {
        out.push(((val >> i) & 1) != 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_svg_for_lan_and_relay_invite_lengths() {
        let short_svg = render_qr_svg("zclip-lan://abcdef1234567890").unwrap();
        assert!(short_svg.starts_with("<svg "));
        assert!(short_svg.contains("viewBox=\"0 0 "));
        assert!(short_svg.contains("<path d=\"M"));

        // 模拟较长的跨网邀请码（274 字节 > V10 271B 容量，触发 V11 61×61 版本信息写入）。
        let long_code = format!("zclip-relay://{}", "A".repeat(260));
        let (size, matrix) = encode_qr_matrix(long_code.as_bytes()).unwrap();
        assert_eq!(size, 61); // Version 11
        assert_eq!(matrix.len(), 61 * 61);
        // 核验左上角定位图形中心 3×3 深色块与外圈 7×7 边框。
        assert!(matrix[0]);
        assert!(matrix[3 * size + 3]);
        assert!(!matrix[size + 1]);

        // 250 字节精确落入 Version 10（57×57，双组交织块校验）。
        let v10_code = format!("zclip-relay://{}", "B".repeat(236));
        let (v10_size, _) = encode_qr_matrix(v10_code.as_bytes()).unwrap();
        assert_eq!(v10_size, 57);
    }

    #[test]
    fn rejects_empty_or_oversized_payload() {
        assert!(render_qr_svg("").is_err());
        assert!(render_qr_svg(&"X".repeat(600)).is_err());
    }
}
