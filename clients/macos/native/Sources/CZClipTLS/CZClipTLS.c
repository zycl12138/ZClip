#include "CZClipTLS.h"
#include <dispatch/dispatch.h>
#include <string.h>

/// 在 C 边界映射 dispatch_data，避免依赖 Swift 私有桥接布局。
CFDataRef ZClipCopyTLSExporter(sec_protocol_metadata_t metadata) {
    const char *label = "EXPORTER-ZClip-pairing-v1";
    dispatch_data_t secret = sec_protocol_metadata_create_secret(metadata, strlen(label), label, 32);
    if (!secret) return NULL;
    const void *bytes = NULL;
    size_t count = 0;
    dispatch_data_t mapped = dispatch_data_create_map(secret, &bytes, &count);
    CFDataRef result = NULL;
    if (mapped && bytes && count == 32) {
        result = CFDataCreate(kCFAllocatorDefault, bytes, (CFIndex)count);
    }
    if (mapped) dispatch_release(mapped);
    dispatch_release(secret);
    return result;
}
