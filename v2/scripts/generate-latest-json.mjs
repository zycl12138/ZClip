#!/usr/bin/env node
/**
 * 汇总 macOS (arm64 / x64) 与 Windows (x64 NSIS / 可选 MSI) 的 Tauri v2 签名文件（.sig），
 * 生成符合官方 `tauri-plugin-updater` 静态清单规范的 `latest.json`。
 *
 * 严格校验：
 * - 所有必需平台的安装包本体与对应 `.sig` 签名文件均须存在且非空；
 * - 生成的下载地址固定指向 `https://github.com/<owner>/<repo>/releases/download/v<version>/<file>`。
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** 解析命令行参数。 */
function parseArgs(argv) {
  let version = '';
  let assetsDir = 'release-assets';
  let outputPath = '';
  let notesFile = '';
  let notesText = '';
  let repo = 'zycl12138/ZClip';
  let pubDate = new Date().toISOString();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--version' && argv[i + 1]) {
      version = argv[++i];
    } else if (arg === '--assets-dir' && argv[i + 1]) {
      assetsDir = argv[++i];
    } else if (arg === '--output' && argv[i + 1]) {
      outputPath = argv[++i];
    } else if (arg === '--notes-file' && argv[i + 1]) {
      notesFile = argv[++i];
    } else if (arg === '--notes' && argv[i + 1]) {
      notesText = argv[++i];
    } else if (arg === '--repo' && argv[i + 1]) {
      repo = argv[++i];
    } else if (arg === '--pub-date' && argv[i + 1]) {
      pubDate = argv[++i];
    }
  }
  return { version, assetsDir, outputPath, notesFile, notesText, repo, pubDate };
}

/** 规范化语义化版本号（去除前导 v）。 */
function normalizeVersion(raw) {
  return String(raw || '')
    .trim()
    .replace(/^v/i, '');
}

/** 读取并校验指定资产及其 `.sig` 签名文件。 */
function readSignedAsset(assetsDir, fileName, baseDownloadUrl, required) {
  const binPath = resolve(assetsDir, fileName);
  const sigPath = resolve(assetsDir, `${fileName}.sig`);
  const hasBin = existsSync(binPath);
  const hasSig = existsSync(sigPath);

  if (!hasBin || !hasSig) {
    if (required) {
      throw new Error(
        `缺少必需的自动更新资产或签名文件: ${fileName} (bin=${hasBin}, sig=${hasSig})`,
      );
    }
    return null;
  }

  const signature = readFileSync(sigPath, 'utf8').trim();
  if (!signature) {
    throw new Error(`签名文件为空: ${fileName}.sig`);
  }

  return {
    signature,
    url: `${baseDownloadUrl}/${fileName}`,
  };
}

const args = parseArgs(process.argv.slice(2));
const version = normalizeVersion(args.version || process.env.RELEASE_VERSION);

if (!version) {
  console.error('错误：必须通过 --version 或 RELEASE_VERSION 指定版本号');
  process.exit(1);
}

const assetsDir = resolve(args.assetsDir);
const outputPath = resolve(args.outputPath || resolve(assetsDir, 'latest.json'));
const tag = `v${version}`;
const baseDownloadUrl = `https://github.com/${args.repo}/releases/download/${tag}`;

let notes = args.notesText;
if (!notes && args.notesFile) {
  notes = readFileSync(resolve(args.notesFile), 'utf8').trim();
}
if (!notes) {
  notes = `## ZClip v${version} 更新内容\n\n- 常规体验优化与稳定性提升`;
}

const darwinArm64 = readSignedAsset(
  assetsDir,
  `ZClip-${version}-macos-arm64.app.tar.gz`,
  baseDownloadUrl,
  true,
);
const darwinX64 = readSignedAsset(
  assetsDir,
  `ZClip-${version}-macos-x64.app.tar.gz`,
  baseDownloadUrl,
  true,
);
const windowsNsis = readSignedAsset(
  assetsDir,
  `ZClip-${version}-windows-x64-setup.exe`,
  baseDownloadUrl,
  true,
);
const windowsMsi = readSignedAsset(
  assetsDir,
  `ZClip-${version}-windows-x64.msi`,
  baseDownloadUrl,
  false,
);

const platforms = {
  'darwin-aarch64': darwinArm64,
  'darwin-x86_64': darwinX64,
  'windows-x86_64': windowsNsis,
  'windows-x86_64-nsis': windowsNsis,
};

if (windowsMsi) {
  platforms['windows-x86_64-msi'] = windowsMsi;
}

const manifest = {
  version,
  notes,
  pub_date: args.pubDate,
  platforms,
};

writeFileSync(outputPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(
  `已生成自动更新清单: ${outputPath} (version=${version}, platforms=${Object.keys(platforms).join(', ')})`,
);
