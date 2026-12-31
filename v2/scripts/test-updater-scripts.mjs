#!/usr/bin/env node
/**
 * 自动更新脚本与前端纯逻辑单元回归测试：
 * 1. 验证 extract-release-notes.mjs 提取 CHANGELOG.md 版本章节与未知版本回退；
 * 2. 验证 generate-latest-json.mjs 生成官方 Tauri v2 多平台清单与缺文件拦截；
 * 3. 验证 releaseNotes / updateGuard 核心边界（XSS 防护、首次安装静默、升级单次弹窗、传输暂缓）。
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, '../..');
const extractScript = resolve(scriptDir, 'extract-release-notes.mjs');
const generateScript = resolve(scriptDir, 'generate-latest-json.mjs');

// ==================== 1. extract-release-notes.mjs 回归测试 ====================
{
  const out002 = execFileSync('node', [extractScript, '--version', '0.0.2'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  assert.match(out002, /^## ZClip v0\.0\.2 更新内容/m);
  assert.match(out002, /一键直贴与纯文本粘贴/);

  const out001 = execFileSync('node', [extractScript, '--version', 'v0.0.1'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  assert.match(out001, /^## ZClip v0\.0\.1 更新内容/m);
  assert.match(out001, /全新 Rust \+ Tauri 2/);

  // 缺失版本号应优雅回退 Git 日志或默认维护说明，不崩溃。
  const outMissing = execFileSync('node', [extractScript, '--version', '9.9.9'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  assert.match(outMissing, /^## ZClip v9\.9\.9 更新内容/m);
  assert.ok(outMissing.trim().length > 20);
}

// ==================== 2. generate-latest-json.mjs 回归测试 ====================
{
  const tempDir = mkdtempSync(join(tmpdir(), 'zclip-latest-json-test-'));
  try {
    const version = '0.0.3';
    const files = [
      `ZClip-${version}-macos-arm64.app.tar.gz`,
      `ZClip-${version}-macos-x64.app.tar.gz`,
      `ZClip-${version}-windows-x64-setup.exe`,
      `ZClip-${version}-windows-x64.msi`,
    ];
    for (const f of files) {
      writeFileSync(join(tempDir, f), `fake-binary-${f}`, 'utf8');
      writeFileSync(join(tempDir, `${f}.sig`), `FAKE_SIG_FOR_${f}\n`, 'utf8');
    }
    const notesPath = join(tempDir, 'notes.md');
    writeFileSync(notesPath, '## ZClip v0.0.3 更新内容\n\n### ✨ 自动更新\n- 支持官方签名更新', 'utf8');

    const outputPath = join(tempDir, 'latest.json');
    execFileSync(
      'node',
      [
        generateScript,
        '--version',
        version,
        '--assets-dir',
        tempDir,
        '--notes-file',
        notesPath,
        '--output',
        outputPath,
        '--pub-date',
        '2026-12-30T10:00:00.000Z',
      ],
      { cwd: repoRoot, encoding: 'utf8' },
    );

    const manifest = JSON.parse(readFileSync(outputPath, 'utf8'));
    assert.equal(manifest.version, '0.0.3');
    assert.equal(manifest.pub_date, '2026-12-30T10:00:00.000Z');
    assert.match(manifest.notes, /支持官方签名更新/);
    assert.equal(
      manifest.platforms['darwin-aarch64'].url,
      'https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-macos-arm64.app.tar.gz',
    );
    assert.equal(
      manifest.platforms['darwin-aarch64'].signature,
      'FAKE_SIG_FOR_ZClip-0.0.3-macos-arm64.app.tar.gz',
    );
    assert.equal(
      manifest.platforms['darwin-x86_64'].url,
      'https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-macos-x64.app.tar.gz',
    );
    assert.equal(
      manifest.platforms['windows-x86_64'].url,
      'https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-windows-x64-setup.exe',
    );
    assert.equal(
      manifest.platforms['windows-x86_64-nsis'].url,
      manifest.platforms['windows-x86_64'].url,
    );
    assert.equal(
      manifest.platforms['windows-x86_64-msi'].url,
      'https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-windows-x64.msi',
    );

    // 删除必需签名文件时必须明确报错拦截，绝不生成残缺 latest.json。
    rmSync(join(tempDir, `ZClip-${version}-macos-x64.app.tar.gz.sig`));
    let failedAsExpected = false;
    try {
      execFileSync(
        'node',
        [generateScript, '--version', version, '--assets-dir', tempDir, '--output', outputPath],
        { cwd: repoRoot, stdio: 'pipe' },
      );
    } catch {
      failedAsExpected = true;
    }
    assert.equal(failedAsExpected, true, '缺少必需平台签名文件时必须拒绝生成 latest.json');
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

// ==================== 3. 前端 releaseNotes 与 updateGuard 逻辑校验 ====================
{
  const { parseReleaseNotesMarkdown, resolveWhatsNewToShow } = await import(
    resolve(repoRoot, 'v2/apps/desktop/src/releaseNotes.ts')
  );
  const { evaluateMainWindowUpdateSafety, isUpdateDeferredError, formatUpdateDeferredMessage } =
    await import(resolve(repoRoot, 'v2/apps/desktop/src/updateGuard.ts'));

  const sections = parseReleaseNotesMarkdown(
    '## ZClip v0.0.3 更新内容\n\n### ✨ 轻量更新\n- 支持 **Ed25519** 验签与 `latest.json` <script>alert(1)</script>\n  续行自动合并',
  );
  assert.equal(sections.length, 1);
  assert.equal(sections[0].icon, '✨');
  assert.equal(sections[0].title, '轻量更新');
  assert.equal(sections[0].bullets.length, 1);
  const spans = sections[0].bullets[0];
  assert.ok(spans.some((s) => s.kind === 'bold' && s.text === 'Ed25519'));
  assert.ok(spans.some((s) => s.kind === 'code' && s.text === 'latest.json'));
  assert.ok(
    spans.some((s) => s.kind === 'text' && s.text.includes('<script>alert(1)</script>') && s.text.includes('续行自动合并')),
  );

  const notes = [{ version: '0.0.3', date: '2026-12-30', body: '### ✨ 更新\n- 优化体验' }];
  // 首次安装（lastSeenVersion 为空）不自动弹窗打断。
  assert.equal(
    resolveWhatsNewToShow({ currentVersion: '0.0.3', lastSeenVersion: null, bundledNotes: notes }),
    null,
  );
  // 升级自旧版本（0.0.2 -> 0.0.3）首次自动弹出。
  assert.equal(
    resolveWhatsNewToShow({ currentVersion: '0.0.3', lastSeenVersion: '0.0.2', bundledNotes: notes })?.version,
    '0.0.3',
  );
  // 已读同一版本后不再重复弹出。
  assert.equal(
    resolveWhatsNewToShow({ currentVersion: '0.0.3', lastSeenVersion: 'v0.0.3', bundledNotes: notes }),
    null,
  );

  assert.equal(
    evaluateMainWindowUpdateSafety({
      hasActiveTransfers: false,
      hasPairingConfirmModal: false,
      hasActivePairingInvite: false,
      hasInteractiveModal: false,
      isEditingInput: false,
    }).safe,
    true,
  );
  assert.equal(
    evaluateMainWindowUpdateSafety({
      hasActiveTransfers: true,
      hasPairingConfirmModal: false,
      hasActivePairingInvite: false,
      hasInteractiveModal: false,
      isEditingInput: false,
    }).safe,
    false,
  );
  assert.equal(
    evaluateMainWindowUpdateSafety({
      hasActiveTransfers: false,
      hasPairingConfirmModal: true,
      hasActivePairingInvite: false,
      hasInteractiveModal: false,
      isEditingInput: false,
    }).safe,
    false,
  );
  assert.equal(isUpdateDeferredError('UPDATE_DEFERRED: 正在传输文件'), true);
  assert.equal(formatUpdateDeferredMessage('UPDATE_DEFERRED: 正在传输文件'), '正在传输文件');
}

console.log('✅ 自动更新脚本与前端逻辑回归测试全部通过！');
