#!/usr/bin/env node
/**
 * 从仓库根目录 CHANGELOG.md 中提取指定版本的面向用户更新说明；
 * 若当前版本章节尚未编写，则自动回退按上一 v* 标签以来的 Git 提交分类汇总。
 * 兼容 macOS、Linux 与 Windows，用于 GitHub Release 与 Tauri updater latest.json。
 */

import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, '../..');

/** 解析命令行参数（支持 `--version`、`--github-output`、`--raw`）。 */
function parseArgs(argv) {
  let version = '';
  let writeGithubOutput = false;
  let rawSectionOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--version' && argv[i + 1]) {
      version = argv[++i];
    } else if (arg === '--github-output') {
      writeGithubOutput = true;
    } else if (arg === '--raw') {
      rawSectionOnly = true;
    }
  }
  return { version, writeGithubOutput, rawSectionOnly };
}

/** 读取桌面端 package.json 中的当前版本号。 */
function readPackageVersion() {
  const pkg = JSON.parse(
    readFileSync(resolve(repoRoot, 'v2/apps/desktop/package.json'), 'utf8'),
  );
  return String(pkg.version || '').trim();
}

/** 去除 `refs/tags/` 或前导 `v` 字符，得到纯净语义化版本号。 */
function normalizeVersion(raw) {
  return String(raw || '')
    .trim()
    .replace(/^refs\/tags\//, '')
    .replace(/^v/i, '');
}

/** 从 CHANGELOG.md 提取指定版本章节正文。 */
function extractFromChangelog(version) {
  let text = '';
  try {
    const changelogPath = resolve(process.env.CHANGELOG_PATH || resolve(repoRoot, 'CHANGELOG.md'));
    text = readFileSync(changelogPath, 'utf8').replace(/\r\n?/g, '\n');
  } catch {
    return null;
  }

  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const headerRe = new RegExp(`^##\\s+\\[${escaped}\\](?:\\s+-\\s+.*)?[ \\t]*$`, 'm');
  const match = headerRe.exec(text);
  if (!match) return null;

  const afterHeader = text.slice(match.index + match[0].length);
  const nextSection = /^##\s+\[/m.exec(afterHeader);
  const section = (nextSection ? afterHeader.slice(0, nextSection.index) : afterHeader).trim();
  return section.length > 0 ? section : null;
}

/** 安全执行只读 git 命令获取标签或提交主题。 */
function runGit(args) {
  try {
    return execFileSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}

/** 定位当前版本之前的最近一个 `v*` 标签。 */
function resolvePrevTag(currentTag) {
  const described = runGit(['describe', '--tags', '--abbrev=0', '--match', 'v*', 'HEAD^']);
  if (described && described !== currentTag) {
    return described;
  }

  const headTagsRaw = runGit(['tag', '--points-at', 'HEAD', '--list', 'v*']);
  const excluded = new Set(
    headTagsRaw
      ? headTagsRaw
          .split(/\r?\n/)
          .map((t) => t.trim())
          .filter(Boolean)
      : [],
  );
  excluded.add(currentTag);

  const tagsRaw = runGit(['tag', '--merged', 'HEAD', '--list', 'v*', '--sort=-version:refname']);
  const tags = tagsRaw
    ? tagsRaw
        .split(/\r?\n/)
        .map((t) => t.trim())
        .filter(Boolean)
    : [];
  return tags.find((t) => !excluded.has(t)) || '';
}

/** 当 CHANGELOG 缺少版本条目时，根据 Git 提交历史构建简洁中文更新摘要。 */
function buildFallbackNotes(version) {
  const currentTag = `v${version}`;
  const prevTag = resolvePrevTag(currentTag);

  const range = prevTag ? `${prevTag}..HEAD` : 'HEAD';
  const subjectsRaw = runGit(['log', '--no-merges', '--pretty=format:%s', range]);
  const subjects = subjectsRaw
    ? subjectsRaw
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s && !/^chore:\s*release\s+v/i.test(s))
    : [];

  const features = [];
  const fixes = [];
  const others = [];

  for (const line of subjects) {
    if (/^feat(\([^)]+\))?:/i.test(line)) {
      features.push(line.replace(/^feat(\([^)]+\))?:\s*/i, ''));
    } else if (/^(fix|perf|refactor)(\([^)]+\))?:/i.test(line)) {
      fixes.push(line.replace(/^(fix|perf|refactor)(\([^)]+\))?:\s*/i, ''));
    } else {
      others.push(line);
    }
  }

  const parts = [];
  if (features.length > 0) {
    parts.push('### ✨ 新增功能\n' + features.map((x) => `- ${x}`).join('\n'));
  }
  if (fixes.length > 0) {
    parts.push('### 🛠 优化与修复\n' + fixes.map((x) => `- ${x}`).join('\n'));
  }
  if (others.length > 0 && features.length + fixes.length === 0) {
    parts.push('### 📦 变更清单\n' + others.map((x) => `- ${x}`).join('\n'));
  }

  if (parts.length === 0) {
    return `### ✨ ZClip v${version}\n- 例行维护与稳定性优化`;
  }
  return parts.join('\n\n');
}

const { version: cliVersion, writeGithubOutput, rawSectionOnly } = parseArgs(process.argv.slice(2));
const version = normalizeVersion(cliVersion || process.env.RELEASE_VERSION || readPackageVersion());

if (!version) {
  console.error('无法解析目标发布版本号');
  process.exit(1);
}

const changelogSection = extractFromChangelog(version);
const section = changelogSection || buildFallbackNotes(version);
const body = rawSectionOnly ? section : `## ZClip v${version} 更新内容\n\n${section}`;

if (writeGithubOutput && process.env.GITHUB_OUTPUT) {
  const delimiter = `EOF_${randomBytes(8).toString('hex')}`;
  appendFileSync(process.env.GITHUB_OUTPUT, `body<<${delimiter}\n${body}\n${delimiter}\n`, 'utf8');
  appendFileSync(
    process.env.GITHUB_OUTPUT,
    `source=${changelogSection ? 'changelog' : 'git-log'}\n`,
    'utf8',
  );
} else {
  process.stdout.write(`${body}\n`);
}
