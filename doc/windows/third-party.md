# Windows 第三方依赖与许可证

Windows 原生依赖通过 `clients/windows/vcpkg.json` 固定 vcpkg 基线 `817892b0ecbc6af994dd6df999c73faf795adbf2`，使用 `windows-static-md`（静态库、动态 CRT，与 Flutter 的 `/MD` 一致）。构建脚本会在发布 ZIP 中附带可直接使用的 MSVC 运行库。

| 依赖 | 固定版本/来源 | 许可 | 用途 |
|---|---|---|---|
| OpenSSL | 3.5.9（vcpkg overrides） | Apache-2.0 | Ed25519、X25519、HKDF-SHA256、ChaCha20-Poly1305、P-256 证书、TLS 1.3 |
| SQLite | vcpkg 基线 | Public Domain | 单表加密记录存储与 WAL |
| nlohmann/json | vcpkg 基线 | MIT | 协议和本机对象编码 |
| GoogleTest | vcpkg 基线 | BSD-3-Clause | 仅原生单元测试 |
| mjansson/mdns | commit `a569c4759bd47e0f2a7bfc4d4c19620445782806` | Public Domain | 嵌入 DNS-SD 浏览与发布，不依赖系统 Bonjour |
| Flutter Windows embedding | 随 Flutter 3.47.7 SDK | BSD-3-Clause | 双引擎和渲染 |

mdns 文件摘要和依赖锁记录见 `clients/windows/native/dependencies.lock.json`。发布脚本会把 mdns 许可证复制到 `licenses/mdns-LICENSE.txt`；vcpkg 依赖的许可证文本应从对应 `share/<port>/copyright` 一并收集，未收集时不得把该 ZIP 视为最终法务清单。

本文件只记录技术依赖，不改变仓库根目录的安全与隐私约束。
