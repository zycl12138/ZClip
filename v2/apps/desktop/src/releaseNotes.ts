/**
 * 零依赖更新日志 Markdown 结构化解析、升级后「更新亮点」触发判断与纯 DOM 渲染工具。
 *
 * 安全约束：
 * - 严禁使用 `innerHTML`，全部节点通过 `document.createElement` 与 `textContent` 安全构造；
 * - 原始 Markdown 中的 HTML 标签仅按纯文本字面量展示，彻底免疫 XSS 注入。
 */

/** 内置打包的单版本更新日志条目。 */
export interface BundledReleaseNote {
  version: string;
  date: string | null;
  body: string;
}

/** 行内富文本令牌（纯文本 / 加粗 / 行内代码键帽）。 */
export type ReleaseNoteInlineSpan =
  | { kind: 'text'; text: string }
  | { kind: 'bold'; text: string }
  | { kind: 'code'; text: string };

/** 结构化更新说明分组卡片。 */
export interface ReleaseNoteSection {
  icon: string | null;
  title: string;
  bullets: ReleaseNoteInlineSpan[][];
  paragraphs: ReleaseNoteInlineSpan[][];
}

/** 去除版本号空白与前导 `v` 字符。 */
export function normalizeReleaseVersion(raw: string | null | undefined): string {
  if (!raw) {
    return '';
  }
  return raw.trim().replace(/^v/i, '');
}

/** 拆分标题前导表情符号（例如 `"⚡ 极速搜索"` -> `{ icon: "⚡", title: "极速搜索" }`）。 */
export function splitLeadingIcon(rawTitle: string): { icon: string | null; title: string } {
  const trimmed = rawTitle.trim();
  if (!trimmed) {
    return { icon: null, title: '' };
  }
  const match =
    /^([\p{Extended_Pictographic}\u2600-\u27BF][\uFE0F\u200D\p{Extended_Pictographic}]*)\s+(.+)$/u.exec(
      trimmed,
    );
  if (match) {
    return {
      icon: match[1].trim(),
      title: match[2].trim(),
    };
  }
  return { icon: null, title: trimmed };
}

/** 解析单行文本中的 `**加粗**` 与 `` `行内代码` `` 令牌。 */
export function parseInlineSpans(raw: string): ReleaseNoteInlineSpan[] {
  const text = raw.trim();
  if (!text) {
    return [];
  }

  const spans: ReleaseNoteInlineSpan[] = [];
  const tokenRe = /`([^`\n]+)`|\*\*([^*\n]+)\*\*/g;
  let cursor = 0;
  let match: RegExpExecArray | null;

  const pushText = (chunk: string): void => {
    if (!chunk) {
      return;
    }
    const prev = spans[spans.length - 1];
    if (prev && prev.kind === 'text') {
      prev.text += chunk;
    } else {
      spans.push({ kind: 'text', text: chunk });
    }
  };

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > cursor) {
      pushText(text.slice(cursor, match.index));
    }
    if (match[1] !== undefined) {
      const code = match[1].trim();
      if (code) {
        spans.push({ kind: 'code', text: code });
      }
    } else if (match[2] !== undefined) {
      const bold = match[2].trim();
      if (bold) {
        spans.push({ kind: 'bold', text: bold });
      }
    }
    cursor = match.index + match[0].length;
  }

  if (cursor < text.length) {
    pushText(text.slice(cursor));
  }

  return spans;
}

/** 判断标题行是否属于可省略的冗余顶部总标题（如 `## ZClip v0.0.3 更新内容`）。 */
function isTopBannerHeading(title: string): boolean {
  return /^ZClip\s+v?\d+\.\d+/i.test(title) && /更新内容|Release|Changelog/i.test(title);
}

/** 将面向用户的 Markdown 更新说明解析为分组卡片数组。 */
export function parseReleaseNotesMarkdown(raw: string | null | undefined): ReleaseNoteSection[] {
  if (!raw || !raw.trim()) {
    return [];
  }
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');

  const sections: ReleaseNoteSection[] = [];
  let current: ReleaseNoteSection | null = null;
  let lastBulletRaw: string | null = null;

  const flushBullet = (): void => {
    if (lastBulletRaw === null) {
      return;
    }
    if (!current) {
      current = { icon: '✨', title: '本次更新亮点', bullets: [], paragraphs: [] };
      sections.push(current);
    }
    const parsed = parseInlineSpans(lastBulletRaw);
    if (parsed.length > 0) {
      current.bullets.push(parsed);
    }
    lastBulletRaw = null;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      flushBullet();
      continue;
    }

    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      flushBullet();
      const level = headingMatch[1].length;
      const headingText = headingMatch[2].trim();
      if (level <= 2 && isTopBannerHeading(headingText)) {
        continue;
      }
      const { icon, title } = splitLeadingIcon(headingText);
      if (!title) {
        continue;
      }
      current = { icon, title, bullets: [], paragraphs: [] };
      sections.push(current);
      continue;
    }

    const bulletMatch = /^[-*•]\s+(.+)$/.exec(trimmed);
    if (bulletMatch) {
      flushBullet();
      lastBulletRaw = bulletMatch[1].trim();
      continue;
    }

    if (lastBulletRaw !== null && /^\s{2,}/.test(rawLine)) {
      lastBulletRaw = `${lastBulletRaw} ${trimmed}`;
      continue;
    }

    flushBullet();
    if (!current) {
      current = { icon: '✨', title: '本次更新亮点', bullets: [], paragraphs: [] };
      sections.push(current);
    }
    const spans = parseInlineSpans(trimmed);
    if (spans.length > 0) {
      current.paragraphs.push(spans);
    }
  }

  flushBullet();
  return sections.filter((s) => s.bullets.length > 0 || s.paragraphs.length > 0);
}

/** 在编译期内置日志列表中按规范版本号查找对应版本说明。 */
export function findReleaseNoteForVersion(
  bundledNotes: readonly BundledReleaseNote[],
  version: string | null | undefined,
): BundledReleaseNote | null {
  const target = normalizeReleaseVersion(version);
  if (!target) {
    return null;
  }
  for (const note of bundledNotes) {
    if (normalizeReleaseVersion(note.version) === target) {
      return note;
    }
  }
  return null;
}

/** 判断升级后是否需要自动弹出一次「更新亮点」弹窗的入参。 */
export interface WhatsNewCheckParams {
  currentVersion: string | null | undefined;
  lastSeenVersion: string | null | undefined;
  bundledNotes: readonly BundledReleaseNote[];
}

/**
 * 判断当前启动是否应当自动展示一次「已升级到 vX.Y.Z」更新亮点卡片：
 * - 同一版本号仅自动展示一次（直到 `lastSeenVersion === currentVersion`）；
 * - 若为首次安装（`lastSeenVersion` 为空），仅静默登记当前版本，不打断初次体验；
 * - 仅当 `currentVersion` 存在可解析的结构化日志内容时返回对应条目。
 */
export function resolveWhatsNewToShow(params: WhatsNewCheckParams): BundledReleaseNote | null {
  const current = normalizeReleaseVersion(params.currentVersion);
  if (!current) {
    return null;
  }
  const seen = normalizeReleaseVersion(params.lastSeenVersion);
  if (!seen || seen === current) {
    return null;
  }
  const entry = findReleaseNoteForVersion(params.bundledNotes, current);
  if (!entry) {
    return null;
  }
  if (parseReleaseNotesMarkdown(entry.body).length === 0) {
    return null;
  }
  return entry;
}

/** 将行内令牌数组安全追加到目标 DOM 节点（零 `innerHTML`）。 */
function appendInlineSpans(target: HTMLElement, spans: readonly ReleaseNoteInlineSpan[]): void {
  for (const span of spans) {
    if (span.kind === 'bold') {
      const strong = document.createElement('strong');
      strong.className = 'rn-bold';
      strong.textContent = span.text;
      target.append(strong);
    } else if (span.kind === 'code') {
      const kbd = document.createElement('kbd');
      kbd.className = 'rn-chip';
      kbd.textContent = span.text;
      target.append(kbd);
    } else {
      target.append(document.createTextNode(span.text));
    }
  }
}

/** 将 Markdown 更新说明渲染为纯 DOM 卡片列表（适配设置页更新区、发现新版弹窗与更新亮点弹窗）。 */
export function renderReleaseNotesDom(
  markdown: string | null | undefined,
  options?: { compact?: boolean; emptyText?: string },
): HTMLElement {
  const compact = options?.compact ?? false;
  const emptyText = options?.emptyText ?? '本次为常规体验优化与稳定性提升。';
  const sections = parseReleaseNotesMarkdown(markdown);

  if (sections.length === 0) {
    const empty = document.createElement('p');
    empty.className = compact ? 'rn-empty is-compact' : 'rn-empty';
    empty.textContent = emptyText;
    return empty;
  }

  const list = document.createElement('div');
  list.className = compact ? 'rn-list is-compact' : 'rn-list';

  for (const sec of sections) {
    const card = document.createElement('section');
    card.className = 'rn-card';

    const head = document.createElement('div');
    head.className = 'rn-card-head';
    if (sec.icon) {
      const iconEl = document.createElement('span');
      iconEl.className = 'rn-card-icon';
      iconEl.setAttribute('aria-hidden', 'true');
      iconEl.textContent = sec.icon;
      head.append(iconEl);
    }
    const titleEl = document.createElement('h4');
    titleEl.className = 'rn-card-title';
    titleEl.textContent = sec.title;
    head.append(titleEl);
    card.append(head);

    if (sec.paragraphs.length > 0) {
      const paras = document.createElement('div');
      paras.className = 'rn-paras';
      for (const para of sec.paragraphs) {
        const p = document.createElement('p');
        p.className = 'rn-para';
        appendInlineSpans(p, para);
        paras.append(p);
      }
      card.append(paras);
    }

    if (sec.bullets.length > 0) {
      const ul = document.createElement('ul');
      ul.className = 'rn-bullets';
      for (const bullet of sec.bullets) {
        const li = document.createElement('li');
        li.className = 'rn-bullet';
        const dot = document.createElement('span');
        dot.className = 'rn-dot';
        dot.setAttribute('aria-hidden', 'true');
        const textSpan = document.createElement('span');
        textSpan.className = 'rn-bullet-text';
        appendInlineSpans(textSpan, bullet);
        li.append(dot, textSpan);
        ul.append(li);
      }
      card.append(ul);
    }

    list.append(card);
  }

  return list;
}
