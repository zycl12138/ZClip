/**
 * ZClip v2 桌面端轻量化单色线性 SVG 图标库（零字体包、纯 DOM 节点创建、100% 符合严格 CSP）。
 *
 * 所有图标对齐原版 `doc/mocos/prototype.html` 的 1.6px 细腻线性 Apple 极简风格，
 * 并在 macOS 与 Windows 上保持完全一致的像素清晰度。
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

/** 可用图标名称枚举。 */
export type IconName =
  | 'brand-z'
  | 'clipboard'
  | 'devices'
  | 'settings'
  | 'quick-list'
  | 'search'
  | 'plus'
  | 'text'
  | 'link'
  | 'image'
  | 'file'
  | 'eye'
  | 'expand'
  | 'trash'
  | 'copy'
  | 'check'
  | 'pin'
  | 'pin-filled'
  | 'star'
  | 'star-filled'
  | 'close'
  | 'chevron-left'
  | 'sun'
  | 'moon'
  | 'monitor'
  | 'laptop'
  | 'sync'
  | 'download'
  | 'folder'
  | 'shield'
  | 'sliders'
  | 'globe'
  | 'minimize'
  | 'maximize'
  | 'restore'
  | 'keyboard'
  | 'dock-left'
  | 'dock-right'
  | 'scan-text'
  | 'layers'
  | 'clock'
  | 'tag'
  | 'sparkles'
  | 'arrow-up-circle';

/** 每个图标的路径、圆或矩形声明（统一在 `0 0 24 24` 视口绘制）。 */
interface SvgShape {
  tag: 'path' | 'rect' | 'circle' | 'line' | 'polyline';
  attrs: Record<string, string>;
}

const ICON_SHAPES: Record<IconName, SvgShape[]> = {
  'brand-z': [
    {
      tag: 'path',
      attrs: { d: 'M7 7.5h10L7 16.5h10', 'stroke-width': '2.1' },
    },
    {
      tag: 'line',
      attrs: { x1: '9', y1: '12', x2: '15', y2: '12', 'stroke-width': '1.6' },
    },
  ],
  clipboard: [
    {
      tag: 'rect',
      attrs: { x: '5', y: '4', width: '14', height: '17', rx: '2.5' },
    },
    {
      tag: 'path',
      attrs: { d: 'M9 4.5V3.5A1.5 1.5 0 0 1 10.5 2h3A1.5 1.5 0 0 1 15 3.5v1a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1z' },
    },
    { tag: 'line', attrs: { x1: '9', y1: '10.5', x2: '15', y2: '10.5' } },
    { tag: 'line', attrs: { x1: '9', y1: '14.5', x2: '13.5', y2: '14.5' } },
  ],
  devices: [
    {
      tag: 'rect',
      attrs: { x: '2.5', y: '4.5', width: '13.5', height: '10', rx: '1.8' },
    },
    { tag: 'path', attrs: { d: 'M5.5 18.5h7.5' } },
    { tag: 'line', attrs: { x1: '9.25', y1: '14.5', x2: '9.25', y2: '18.5' } },
    {
      tag: 'rect',
      attrs: { x: '15.5', y: '9.5', width: '6', height: '10', rx: '1.4', fill: 'var(--surface)' },
    },
    { tag: 'line', attrs: { x1: '18', y1: '17', x2: '19', y2: '17' } },
  ],
  settings: [
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '3' } },
    {
      tag: 'path',
      attrs: {
        d: 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z',
      },
    },
  ],
  'quick-list': [
    { tag: 'rect', attrs: { x: '4', y: '3.5', width: '16', height: '17', rx: '2.5' } },
    { tag: 'line', attrs: { x1: '8', y1: '8.5', x2: '16', y2: '8.5' } },
    { tag: 'line', attrs: { x1: '8', y1: '12', x2: '16', y2: '12' } },
    { tag: 'line', attrs: { x1: '8', y1: '15.5', x2: '13', y2: '15.5' } },
  ],
  search: [
    { tag: 'circle', attrs: { cx: '11', cy: '11', r: '6.5' } },
    { tag: 'line', attrs: { x1: '16', y1: '16', x2: '20.5', y2: '20.5' } },
  ],
  plus: [
    { tag: 'line', attrs: { x1: '12', y1: '5', x2: '12', y2: '19' } },
    { tag: 'line', attrs: { x1: '5', y1: '12', x2: '19', y2: '12' } },
  ],
  text: [
    { tag: 'line', attrs: { x1: '6', y1: '6.5', x2: '18', y2: '6.5' } },
    { tag: 'line', attrs: { x1: '12', y1: '6.5', x2: '12', y2: '18.5' } },
    { tag: 'line', attrs: { x1: '9', y1: '18.5', x2: '15', y2: '18.5' } },
  ],
  link: [
    { tag: 'path', attrs: { d: 'M10 13.5a4.5 4.5 0 0 0 6.36.32l2.2-2.2a4.5 4.5 0 0 0-6.36-6.36l-1.26 1.25' } },
    { tag: 'path', attrs: { d: 'M14 10.5a4.5 4.5 0 0 0-6.36-.32l-2.2 2.2a4.5 4.5 0 0 0 6.36 6.36l1.25-1.25' } },
  ],
  image: [
    { tag: 'rect', attrs: { x: '3.5', y: '4.5', width: '17', height: '15', rx: '2.5' } },
    { tag: 'circle', attrs: { cx: '9', cy: '9.5', r: '1.5' } },
    { tag: 'path', attrs: { d: 'M20.5 15.5l-4.5-4.5-6.5 6.5' } },
    { tag: 'path', attrs: { d: 'M12.5 14.5l-2.5-2.5-5.5 5.5' } },
  ],
  file: [
    { tag: 'path', attrs: { d: 'M14 3.5H7.5A2 2 0 0 0 5.5 5.5v13a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V9z' } },
    { tag: 'polyline', attrs: { points: '14 3.5 14 9 18.5 9' } },
  ],
  eye: [
    { tag: 'path', attrs: { d: 'M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z' } },
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '2.6' } },
  ],
  expand: [
    { tag: 'polyline', attrs: { points: '14.5 4.5 19.5 4.5 19.5 9.5' } },
    { tag: 'polyline', attrs: { points: '9.5 19.5 4.5 19.5 4.5 14.5' } },
    { tag: 'line', attrs: { x1: '19.5', y1: '4.5', x2: '13.5', y2: '10.5' } },
    { tag: 'line', attrs: { x1: '4.5', y1: '19.5', x2: '10.5', y2: '13.5' } },
  ],
  trash: [
    { tag: 'polyline', attrs: { points: '4 6.5 20 6.5' } },
    { tag: 'path', attrs: { d: 'M18 6.5l-.9 12.2a2 2 0 0 1-2 1.8H8.9a2 2 0 0 1-2-1.8L6 6.5' } },
    { tag: 'path', attrs: { d: 'M9.5 6.5V4.5a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v2' } },
  ],
  copy: [
    { tag: 'rect', attrs: { x: '9', y: '8.5', width: '11', height: '12', rx: '2' } },
    { tag: 'path', attrs: { d: 'M6.5 15.5H5.5a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1' } },
  ],
  check: [{ tag: 'polyline', attrs: { points: '5 12.5 9.8 17.3 19 7.5' } }],
  pin: [
    { tag: 'path', attrs: { d: 'M12 17v4.5' } },
    { tag: 'path', attrs: { d: 'M7 4.5h10l-1.5 5 2.5 2.5v2H6v-2l2.5-2.5z' } },
  ],
  'pin-filled': [
    { tag: 'path', attrs: { d: 'M12 17v4.5' } },
    { tag: 'path', attrs: { d: 'M7 4.5h10l-1.5 5 2.5 2.5v2H6v-2l2.5-2.5z', fill: 'currentColor' } },
  ],
  star: [
    {
      tag: 'path',
      attrs: { d: 'M12 3.6l2.55 5.16 5.7.83-4.12 4.02.97 5.68L12 16.6l-5.1 2.69.97-5.68-4.12-4.02 5.7-.83z' },
    },
  ],
  'star-filled': [
    {
      tag: 'path',
      attrs: {
        d: 'M12 3.6l2.55 5.16 5.7.83-4.12 4.02.97 5.68L12 16.6l-5.1 2.69.97-5.68-4.12-4.02 5.7-.83z',
        fill: 'currentColor',
      },
    },
  ],
  close: [
    { tag: 'line', attrs: { x1: '6.5', y1: '6.5', x2: '17.5', y2: '17.5' } },
    { tag: 'line', attrs: { x1: '17.5', y1: '6.5', x2: '6.5', y2: '17.5' } },
  ],
  'chevron-left': [{ tag: 'polyline', attrs: { points: '14.5 6.5 9 12 14.5 17.5' } }],
  sun: [
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '4' } },
    { tag: 'line', attrs: { x1: '12', y1: '2.5', x2: '12', y2: '5' } },
    { tag: 'line', attrs: { x1: '12', y1: '19', x2: '12', y2: '21.5' } },
    { tag: 'line', attrs: { x1: '4.9', y1: '4.9', x2: '6.7', y2: '6.7' } },
    { tag: 'line', attrs: { x1: '17.3', y1: '17.3', x2: '19.1', y2: '19.1' } },
    { tag: 'line', attrs: { x1: '2.5', y1: '12', x2: '5', y2: '12' } },
    { tag: 'line', attrs: { x1: '19', y1: '12', x2: '21.5', y2: '12' } },
    { tag: 'line', attrs: { x1: '4.9', y1: '19.1', x2: '6.7', y2: '17.3' } },
    { tag: 'line', attrs: { x1: '17.3', y1: '6.7', x2: '19.1', y2: '4.9' } },
  ],
  moon: [
    { tag: 'path', attrs: { d: 'M20 14.5A8.2 8.2 0 1 1 9.5 4a6.6 6.6 0 0 0 10.5 10.5z' } },
  ],
  monitor: [
    { tag: 'rect', attrs: { x: '3', y: '4.5', width: '18', height: '12', rx: '2' } },
    { tag: 'line', attrs: { x1: '8.5', y1: '20', x2: '15.5', y2: '20' } },
    { tag: 'line', attrs: { x1: '12', y1: '16.5', x2: '12', y2: '20' } },
  ],
  laptop: [
    { tag: 'rect', attrs: { x: '4', y: '5', width: '16', height: '11', rx: '1.8' } },
    { tag: 'path', attrs: { d: 'M2 18.5h20' } },
  ],
  sync: [
    { tag: 'path', attrs: { d: 'M20 11a8 8 0 0 0-14.4-4.8L4 8' } },
    { tag: 'polyline', attrs: { points: '4 3.5 4 8 8.5 8' } },
    { tag: 'path', attrs: { d: 'M4 13a8 8 0 0 0 14.4 4.8L20 16' } },
    { tag: 'polyline', attrs: { points: '20 20.5 20 16 15.5 16' } },
  ],
  download: [
    { tag: 'path', attrs: { d: 'M12 4v11' } },
    { tag: 'polyline', attrs: { points: '7.5 10.5 12 15 16.5 10.5' } },
    { tag: 'path', attrs: { d: 'M4.5 19h15' } },
  ],
  folder: [
    { tag: 'path', attrs: { d: 'M3.5 7a2 2 0 0 1 2-2h4.2l2 2h6.8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z' } },
  ],
  shield: [
    { tag: 'path', attrs: { d: 'M12 3.5l7 3v5.2c0 4.5-3 7.6-7 8.8-4-1.2-7-4.3-7-8.8V6.5z' } },
    { tag: 'polyline', attrs: { points: '9 12 11 14 15.5 9.5' } },
  ],
  sliders: [
    { tag: 'line', attrs: { x1: '4', y1: '7', x2: '20', y2: '7' } },
    { tag: 'circle', attrs: { cx: '9', cy: '7', r: '2', fill: 'var(--surface)' } },
    { tag: 'line', attrs: { x1: '4', y1: '12', x2: '20', y2: '12' } },
    { tag: 'circle', attrs: { cx: '15', cy: '12', r: '2', fill: 'var(--surface)' } },
    { tag: 'line', attrs: { x1: '4', y1: '17', x2: '20', y2: '17' } },
    { tag: 'circle', attrs: { cx: '10.5', cy: '17', r: '2', fill: 'var(--surface)' } },
  ],
  globe: [
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '8.5' } },
    { tag: 'line', attrs: { x1: '3.5', y1: '12', x2: '20.5', y2: '12' } },
    { tag: 'path', attrs: { d: 'M12 3.5a13 13 0 0 1 0 17 13 13 0 0 1 0-17z' } },
  ],
  minimize: [{ tag: 'line', attrs: { x1: '5.5', y1: '12', x2: '18.5', y2: '12' } }],
  maximize: [{ tag: 'rect', attrs: { x: '5.5', y: '5.5', width: '13', height: '13', rx: '1.5' } }],
  restore: [
    { tag: 'rect', attrs: { x: '5', y: '8', width: '11', height: '11', rx: '1.5' } },
    { tag: 'path', attrs: { d: 'M8 8V6.5A1.5 1.5 0 0 1 9.5 5h8A1.5 1.5 0 0 1 19 6.5v8a1.5 1.5 0 0 1-1.5 1.5H16' } },
  ],
  keyboard: [
    { tag: 'rect', attrs: { x: '3', y: '6', width: '18', height: '12', rx: '2.2' } },
    { tag: 'line', attrs: { x1: '7', y1: '10', x2: '7.01', y2: '10' } },
    { tag: 'line', attrs: { x1: '10.5', y1: '10', x2: '10.51', y2: '10' } },
    { tag: 'line', attrs: { x1: '14', y1: '10', x2: '14.01', y2: '10' } },
    { tag: 'line', attrs: { x1: '17', y1: '10', x2: '17.01', y2: '10' } },
    { tag: 'line', attrs: { x1: '8', y1: '14.5', x2: '16', y2: '14.5' } },
  ],
  'dock-left': [
    { tag: 'rect', attrs: { x: '3.5', y: '4.5', width: '17', height: '15', rx: '2.5' } },
    { tag: 'line', attrs: { x1: '9', y1: '4.5', x2: '9', y2: '19.5' } },
  ],
  'dock-right': [
    { tag: 'rect', attrs: { x: '3.5', y: '4.5', width: '17', height: '15', rx: '2.5' } },
    { tag: 'line', attrs: { x1: '15', y1: '4.5', x2: '15', y2: '19.5' } },
  ],
  'scan-text': [
    { tag: 'path', attrs: { d: 'M4 8V6a2 2 0 0 1 2-2h2' } },
    { tag: 'path', attrs: { d: 'M16 4h2a2 2 0 0 1 2 2v2' } },
    { tag: 'path', attrs: { d: 'M20 16v2a2 2 0 0 1-2 2h-2' } },
    { tag: 'path', attrs: { d: 'M8 20H6a2 2 0 0 1-2-2v-2' } },
    { tag: 'line', attrs: { x1: '7.5', y1: '9', x2: '16.5', y2: '9' } },
    { tag: 'line', attrs: { x1: '7.5', y1: '12', x2: '16.5', y2: '12' } },
    { tag: 'line', attrs: { x1: '7.5', y1: '15', x2: '13.5', y2: '15' } },
  ],
  layers: [
    { tag: 'path', attrs: { d: 'M12 3.5L3.5 8 12 12.5 20.5 8z' } },
    { tag: 'path', attrs: { d: 'M3.5 12.5L12 17l8.5-4.5' } },
    { tag: 'path', attrs: { d: 'M3.5 16.5L12 21l8.5-4.5' } },
  ],
  clock: [
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '8.5' } },
    { tag: 'polyline', attrs: { points: '12 7.5 12 12 15 13.8' } },
  ],
  tag: [
    {
      tag: 'path',
      attrs: { d: 'M11.6 3.8H6a2.2 2.2 0 0 0-2.2 2.2v5.6a2 2 0 0 0 .58 1.42l6.8 6.8a2 2 0 0 0 2.83 0l5.8-5.8a2 2 0 0 0 0-2.83l-6.8-6.8a2 2 0 0 0-1.41-.59z' },
    },
    { tag: 'circle', attrs: { cx: '8.2', cy: '8.2', r: '1.1', fill: 'currentColor' } },
  ],
  sparkles: [
    {
      tag: 'path',
      attrs: { d: 'M12 3.5l1.9 5.1 5.1 1.9-5.1 1.9L12 17.5l-1.9-5.1-5.1-1.9 5.1-1.9z' },
    },
    { tag: 'line', attrs: { x1: '18.5', y1: '4.5', x2: '18.5', y2: '7.5' } },
    { tag: 'line', attrs: { x1: '17', y1: '6', x2: '20', y2: '6' } },
  ],
  'arrow-up-circle': [
    { tag: 'circle', attrs: { cx: '12', cy: '12', r: '8.5' } },
    { tag: 'polyline', attrs: { points: '8.5 11.5 12 8 15.5 11.5' } },
    { tag: 'line', attrs: { x1: '12', y1: '16', x2: '12', y2: '8' } },
  ],
};

/** 创建指定名称与尺寸的安全单色线性 SVG 图标节点。 */
export function createIcon(name: IconName, size = 18, extraClass = ''): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', extraClass ? `icon ${extraClass}` : 'icon');

  const shapes = ICON_SHAPES[name] ?? ICON_SHAPES.clipboard;
  for (const shape of shapes) {
    const node = document.createElementNS(SVG_NS, shape.tag);
    for (const [k, v] of Object.entries(shape.attrs)) {
      node.setAttribute(k, v);
    }
    svg.append(node);
  }
  return svg;
}
