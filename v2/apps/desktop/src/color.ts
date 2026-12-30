/**
 * ZClip v2 纯前端轻量颜色识别工具（零外部依赖）。
 *
 * 严格只匹配“整段本身就是合法颜色值”的单行字符串，
 * 支持 `#RGB`、`#RGBA`、`#RRGGBB`、`#RRGGBBAA`、`rgb()`、`rgba()`、`hsl()`、`hsla()`，
 * 校验数值范围并统一换算为标准 `#RRGGBB` 与 `rgb(r, g, b)`，避免普通文本被误识别。
 */

/** 解析成功后的标准化颜色信息。 */
export interface ParsedClipboardColor {
  /** 可直接赋给 CSS `--swatch-color` 变量的合法颜色值（保留透明通道）。 */
  css: string;
  /** 标准 6 位大写十六进制表示（如 `#1D1D1F`）。 */
  hex: string;
  /** 标准 RGB 函数表示（如 `rgb(29, 29, 31)`）。 */
  rgb: string;
}

const HEX_COLOR_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const RGB_FUNC_RE = /^rgba?\(\s*([^)]+)\s*\)$/i;
const HSL_FUNC_RE = /^hsla?\(\s*([^)]+)\s*\)$/i;
const NUMBER_RE = /^\d+(?:\.\d+)?$/;
const PERCENT_RE = /^(\d+(?:\.\d+)?)%$/;
const HUE_RE = /^(\d+(?:\.\d+)?)(?:deg)?$/i;

/** 将单个 0..255 通道值格式化为两位大写十六进制字符。 */
function channelToHex(value: number): string {
  return Math.max(0, Math.min(255, Math.round(value)))
    .toString(16)
    .padStart(2, '0')
    .toUpperCase();
}

/** 构造标准化颜色输出对象。 */
function buildParsedColor(r: number, g: number, b: number, alpha: number): ParsedClipboardColor {
  const rr = Math.round(r);
  const gg = Math.round(g);
  const bb = Math.round(b);
  const hex = `#${channelToHex(rr)}${channelToHex(gg)}${channelToHex(bb)}`;
  const rgb = `rgb(${rr}, ${gg}, ${bb})`;
  const clampedAlpha = Math.max(0, Math.min(1, alpha));
  const css =
    clampedAlpha < 0.9995
      ? `rgba(${rr}, ${gg}, ${bb}, ${Number(clampedAlpha.toFixed(3))})`
      : hex;
  return { css, hex, rgb };
}

/** 解析单个透明度标记（支持 `0..1` 小数或 `0%..100%` 百分比）。 */
function parseAlphaToken(token: string): number | null {
  const trimmed = token.trim();
  const pctMatch = PERCENT_RE.exec(trimmed);
  if (pctMatch) {
    const pct = Number(pctMatch[1]);
    if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
      return null;
    }
    return pct / 100;
  }
  if (!NUMBER_RE.test(trimmed)) {
    return null;
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < 0 || num > 1) {
    return null;
  }
  return num;
}

/** 解析单个 RGB 通道值（支持 `0..255` 数值或 `0%..100%` 百分比）。 */
function parseRgbChannel(token: string): number | null {
  const trimmed = token.trim();
  const pctMatch = PERCENT_RE.exec(trimmed);
  if (pctMatch) {
    const pct = Number(pctMatch[1]);
    if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
      return null;
    }
    return Math.round((pct / 100) * 255);
  }
  if (!NUMBER_RE.test(trimmed)) {
    return null;
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < 0 || num > 255) {
    return null;
  }
  return Math.round(num);
}

/** 解析 `rgb(...)` / `rgba(...)` 或 `hsl(...)` / `hsla(...)` 的 3 通道 + 可选 alpha 参数列表。 */
function splitColorFunctionArgs(rawArgs: string): { channels: [string, string, string]; alpha: string | null } | null {
  if (rawArgs.includes(',')) {
    // 传统逗号语法不允许同时混用斜杠
    if (rawArgs.includes('/')) {
      return null;
    }
    const parts = rawArgs.split(',').map((p) => p.trim());
    if ((parts.length !== 3 && parts.length !== 4) || parts.some((p) => p.length === 0)) {
      return null;
    }
    return {
      channels: [parts[0], parts[1], parts[2]],
      alpha: parts.length === 4 ? parts[3] : null,
    };
  }

  // CSS Color 4 空格语法：`rgb(29 29 31)` 或 `rgb(29 29 31 / 0.8)`
  const slashParts = rawArgs.split('/');
  if (slashParts.length > 2) {
    return null;
  }
  const channelTokens = slashParts[0].trim().split(/\s+/).filter(Boolean);
  if (channelTokens.length !== 3) {
    return null;
  }
  const alphaToken = slashParts.length === 2 ? slashParts[1].trim() : null;
  if (slashParts.length === 2 && !alphaToken) {
    return null;
  }
  return {
    channels: [channelTokens[0], channelTokens[1], channelTokens[2]],
    alpha: alphaToken,
  };
}

/** 将合法 HSL 值（h: 0..360, s: 0..100, l: 0..100）换算为 0..255 RGB 通道。 */
function hslToRgb(h: number, sPct: number, lPct: number): [number, number, number] {
  const hue = ((h % 360) + 360) % 360;
  const s = sPct / 100;
  const l = lPct / 100;
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((hue / 60) % 2) - 1));
  const m = l - c / 2;

  let rPrime = 0;
  let gPrime = 0;
  let bPrime = 0;
  if (hue < 60) {
    [rPrime, gPrime, bPrime] = [c, x, 0];
  } else if (hue < 120) {
    [rPrime, gPrime, bPrime] = [x, c, 0];
  } else if (hue < 180) {
    [rPrime, gPrime, bPrime] = [0, c, x];
  } else if (hue < 240) {
    [rPrime, gPrime, bPrime] = [0, x, c];
  } else if (hue < 300) {
    [rPrime, gPrime, bPrime] = [x, 0, c];
  } else {
    [rPrime, gPrime, bPrime] = [c, 0, x];
  }

  return [
    Math.round((rPrime + m) * 255),
    Math.round((gPrime + m) * 255),
    Math.round((bPrime + m) * 255),
  ];
}

/**
 * 识别单行纯颜色文本并返回标准化颜色信息。
 *
 * 仅当整段文本去首尾空白后严格满足合法颜色语法时返回结果，否则返回 `null`。
 */
export function parseClipboardColor(text: string): ParsedClipboardColor | null {
  if (!text || text.includes('\n') || text.includes('\r')) {
    return null;
  }
  const trimmed = text.trim();
  if (trimmed.length < 4 || trimmed.length > 64) {
    return null;
  }

  // 1. 十六进制颜色：#RGB / #RGBA / #RRGGBB / #RRGGBBAA
  const hexMatch = HEX_COLOR_RE.exec(trimmed);
  if (hexMatch) {
    const body = hexMatch[1];
    if (body.length === 3 || body.length === 4) {
      const r = parseInt(body[0] + body[0], 16);
      const g = parseInt(body[1] + body[1], 16);
      const b = parseInt(body[2] + body[2], 16);
      const a = body.length === 4 ? parseInt(body[3] + body[3], 16) / 255 : 1;
      return buildParsedColor(r, g, b, a);
    }
    const r = parseInt(body.slice(0, 2), 16);
    const g = parseInt(body.slice(2, 4), 16);
    const b = parseInt(body.slice(4, 6), 16);
    const a = body.length === 8 ? parseInt(body.slice(6, 8), 16) / 255 : 1;
    return buildParsedColor(r, g, b, a);
  }

  // 2. rgb() / rgba()
  const rgbMatch = RGB_FUNC_RE.exec(trimmed);
  if (rgbMatch) {
    const parsed = splitColorFunctionArgs(rgbMatch[1]);
    if (!parsed) {
      return null;
    }
    const r = parseRgbChannel(parsed.channels[0]);
    const g = parseRgbChannel(parsed.channels[1]);
    const b = parseRgbChannel(parsed.channels[2]);
    if (r === null || g === null || b === null) {
      return null;
    }
    const alpha = parsed.alpha !== null ? parseAlphaToken(parsed.alpha) : 1;
    if (alpha === null) {
      return null;
    }
    return buildParsedColor(r, g, b, alpha);
  }

  // 3. hsl() / hsla()
  const hslMatch = HSL_FUNC_RE.exec(trimmed);
  if (hslMatch) {
    const parsed = splitColorFunctionArgs(hslMatch[1]);
    if (!parsed) {
      return null;
    }
    const hMatch = HUE_RE.exec(parsed.channels[0]);
    const sMatch = PERCENT_RE.exec(parsed.channels[1]);
    const lMatch = PERCENT_RE.exec(parsed.channels[2]);
    if (!hMatch || !sMatch || !lMatch) {
      return null;
    }
    const h = Number(hMatch[1]);
    const s = Number(sMatch[1]);
    const l = Number(lMatch[1]);
    if (
      !Number.isFinite(h) ||
      !Number.isFinite(s) ||
      !Number.isFinite(l) ||
      h < 0 ||
      h > 360 ||
      s < 0 ||
      s > 100 ||
      l < 0 ||
      l > 100
    ) {
      return null;
    }
    const alpha = parsed.alpha !== null ? parseAlphaToken(parsed.alpha) : 1;
    if (alpha === null) {
      return null;
    }
    const [r, g, b] = hslToRgb(h, s, l);
    return buildParsedColor(r, g, b, alpha);
  }

  return null;
}
