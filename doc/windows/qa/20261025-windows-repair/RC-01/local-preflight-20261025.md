# Windows 本地预检（macOS 宿主，2026-10-25）

目的：按“先本地确认，再上 Actions”的要求，在任何 CI 轮次之前拦截 PowerShell 绑定、PE 解析与 Windows C++ 编译错误。本节命令均在仓库根目录执行，输出为实际结果。

```text
PowerShell 静态检查通过：11 个脚本
ok    pe-machine
ok    assert-architecture-pass
ok    assert-architecture-rejects-mismatch
ok    import-names-nonempty
ok    import-kernel32
ok    debug-runtime-detected
ok    release-runtime-not-flagged
ok    assert-no-debug-runtime-pass
ok    rejects-non-pe
{
  "schema_version": 1,
  "fixture": "zclip_pe_fixture.exe",
  "total": 9,
  "failed": 0
}
ok    app_host.cpp
ok    desktop_service.cpp
ok    flutter_window.cpp
ok    main.cpp
ok    native_bridge.cpp
ok    utils.cpp
ok    win32_window.cpp
ok    generated_plugin_registrant.cc
ok    native/clipboard_service.cpp
ok    native/copy_feedback_state.cpp
ok    native/crypto_service.cpp
ok    native/encrypted_store.cpp
ok    native/floating_state.cpp
ok    native/frame_decoder.cpp
ok    native/json_util.cpp
ok    native/liquid_shell.cpp
ok    native/network_service.cpp
ok    native/network_wait.cpp
ok    native/platform_identity.cpp
ok    native/platform_util.cpp
ok    native/secret_vault.cpp
ok    native/translucency_preview.cpp
ok    native/copy_feedback_test.cpp
ok    native/crypto_service_test.cpp
ok    native/floating_state_test.cpp
ok    native/frame_decoder_test.cpp
ok    native/liquid_shell_test.cpp
ok    native/network_idle_probe.cpp
ok    native/network_wait_test.cpp
ok    native/secret_vault_test.cpp
ok    native/translucency_preview_test.cpp
ok    native/mdns.c
预检完成：32 个编译单元，失败 0 个（架构 x64，范围 all）。
```

## 追加：候选包桌面冒烟步骤接入前本地预检（2026-10-25）

新增 `scripts/smoke-windows-release.ps1` 与 workflow「候选包桌面冒烟」步骤。Mac 宿主无法执行 Win32 取窗与 GDI+ 位图，因此本地只验证脚本结构、可执行的非 UI 分支，以及步骤在失败时不阻断流水线。

```text
PowerShell 静态检查通过：12 个脚本
ok    pe-machine
ok    assert-architecture-pass
ok    assert-architecture-rejects-mismatch
ok    import-names-nonempty
ok    import-kernel32
ok    debug-runtime-detected
ok    debug-runtime-assert-throws
ok    release-runtime-assert-passes
ok    assert-architecture-reads-arm64-header
预检完成：32 个编译单元，失败 0 个（架构 x64，范围 all）。
Windows 本地预检通过。
```

冒烟脚本自身在非 Windows 宿主的早退分支（真实执行）：

```text
$ pwsh -NoProfile -File scripts/smoke-windows-release.ps1 -Architecture x64
不支持的宿主架构：            # PROCESSOR_ARCHITECTURE 缺失即拒绝，不会误采集
$ PROCESSOR_ARCHITECTURE=AMD64 TEMP=/tmp pwsh -NoProfile -File scripts/smoke-windows-release.ps1 -Architecture x64
缺少 release JSON，无法定位候选包。
```

采样统计用等价模型位图验证（100×100，x≥50 变色）：`ratio=0.4667 colors=2 total=225`，与手算 105/225 一致；`GetPixel(0,0)` 作为基线，位图小于 8×8 直接判失败。

workflow 步骤块用同名 stub 真实执行两轮（脚本 `throw` + `finally` 写 JSON）：

```text
STEP_EXIT=0                    # 冒烟失败不把 job 变成 red，符合 continue-on-error 定位
--- captured log lines ---
progress line for x64
smoke status=fail
ZIP 不存在：fake
```

证据分支 `发布 CI 证据分支` 的 `$patterns` 已含 `smoke-$arch.json`、`smoke-$arch.png`、`smoke-$arch.log`；YAML 用 ruby 解析确认步骤存在且 `continue-on-error=true`。

结论：冒烟步骤的采集与失败留证逻辑在本地已验证；Win32 取窗、PrintWindow 与真实渲染只能由 Actions Windows 宿主给出第一轮结果，因此记入 round 10，且不等同于用户实机桌面验收。
