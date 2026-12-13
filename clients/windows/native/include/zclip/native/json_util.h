#ifndef ZCLIP_NATIVE_JSON_UTIL_H_
#define ZCLIP_NATIVE_JSON_UTIL_H_

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace zclip::native {

/// 跨通道和协议共享的 JSON 对象类型。
using Json = nlohmann::json;

/// 不可变二进制数据。
using Bytes = std::vector<std::uint8_t>;

/// 解析 JSON 对象；格式错误统一返回受控错误。
Json ParseJsonObject(const std::string& text);

/// 解析任意合法 JSON；格式错误统一返回受控错误。
Json ParseJson(const std::string& text);

/// 生成键按 UTF-8 字节字典序稳定排列、不含浮点数的 UTF-8 JSON 文本。
std::string StableJson(const Json& value);

/// 将 JSON 对象编码为协议签名使用的统一规范字节。
Bytes CanonicalBytes(const Json& value);

/// 为旧版 macOS `JSONSerialization.sortedKeys` 签发的多目标信封生成精确验签字节；
/// 仅接受严格五字段内容信封结构，其余对象返回空。
std::optional<Bytes> LegacyAppleEnvelopeBytes(const Json& signed_envelope);

/// 标准 Base64 编码，不带换行。
std::string Base64Encode(const Bytes& bytes);

/// 严格 Base64 解码，拒绝非法字符和错误长度。
Bytes Base64Decode(const std::string& text);

/// 小写十六进制编码。
std::string HexEncode(const Bytes& bytes);

/// 将 UTF-8 字符串转换为字节。
Bytes StringBytes(const std::string& text);

/// 将字节按 UTF-8 还原为字符串。
std::string BytesString(const Bytes& bytes);

/// 读取必需字符串字段。
std::string RequiredString(const Json& object, const std::string& key);

/// 读取可选字符串字段，缺失或类型不符时返回空。
std::string OptionalString(const Json& object, const std::string& key);

/// 读取必需整数，拒绝浮点数。
std::int64_t RequiredInteger(const Json& object, const std::string& key);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_JSON_UTIL_H_
