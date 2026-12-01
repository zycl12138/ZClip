# OpenSSL 3.5.9 LTS overlay port

该 overlay port 固定在 OpenSSL 3.5.9 LTS，用于满足 Windows 交付要求。基础 port 文件取自 vcpkg 基线 `817892b0ecbc6af994dd6df999c73faf795adbf2` 的 `ports/openssl`（当时上游版本为 3.6.5），并只修改版本和源码摘要；全部 vcpkg 补丁已在 3.5.9 源码上逐一 dry-run 验证可应用。

- 源码：`https://github.com/openssl/openssl`，tag `openssl-3.5.9`
- vcpkg 下载归档：`https://codeload.github.com/openssl/openssl/tar.gz/refs/tags/openssl-3.5.9`
- SHA512：`ab29a6ed40dd8c74420b9bd19c5ac119b0f191aee72d555ba5a0601456155d39c809c77300d98c7e0bce607f32c1f7a83fc7f69f86b9909fe557bba3aa2e468f`
- 许可：Apache-2.0，见源码 `LICENSE.txt`

`clients/windows/vcpkg-configuration.json` 将该目录声明为 overlay port。若上游 OpenSSL 发布安全修复，必须重新冻结摘要、验证补丁和许可证，不能静默改为浮动 tag。
