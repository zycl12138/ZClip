#ifndef ZCLIP_TLS_H
#define ZCLIP_TLS_H
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecProtocolMetadata.h>

/// 使用系统 API 复制当前 TLS 会话导出的配对秘密，调用方按 Core Foundation 所有权管理。
CFDataRef _Nullable ZClipCopyTLSExporter(sec_protocol_metadata_t _Nonnull metadata) CF_RETURNS_RETAINED;
#endif
