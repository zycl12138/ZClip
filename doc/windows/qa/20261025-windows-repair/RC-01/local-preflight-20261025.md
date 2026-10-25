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
