#include "zclip/native/json_util.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cmath>

#include "zclip/native/error.h"

namespace zclip::native {
namespace {

/// 递归拒绝协议不接受的浮点数和非有限值。
void ValidateJsonValue(const Json& value) {
  if (value.is_number_float()) {
    Fail(ErrorCode::kInvalid, "协议不接受浮点数");
  }
  if (value.is_array()) {
    for (const auto& item : value) ValidateJsonValue(item);
  } else if (value.is_object()) {
    for (const auto& item : value.items()) ValidateJsonValue(item.value());
  }
}

/// 校验 Base64 字符集合，避免宽松解码掩盖损坏输入。
bool ValidBase64Text(const std::string& text) {
  if (text.size() % 4 != 0) return false;
  for (size_t index = 0; index < text.size(); ++index) {
    const unsigned char value = static_cast<unsigned char>(text[index]);
    const bool valid = std::isalnum(value) != 0 || value == '+' || value == '/' ||
                       value == '=';
    if (!valid) return false;
    if (value == '=' && index + 2 < text.size()) return false;
  }
  return true;
}

/// 精确复现旧版 Apple Foundation 数字键比较规则，仅用于验证历史多目标信封签名。
bool AppleNumericLess(const std::string& lhs, const std::string& rhs) {
  std::size_t i = 0;
  std::size_t j = 0;
  while (i < lhs.size() && j < rhs.size()) {
    const unsigned char ca = static_cast<unsigned char>(lhs[i]);
    const unsigned char cb = static_cast<unsigned char>(rhs[j]);
    const bool da = ca >= '0' && ca <= '9';
    const bool db = cb >= '0' && cb <= '9';
    if (da && db) {
      std::uint64_t va = 0;
      while (i < lhs.size() && lhs[i] >= '0' && lhs[i] <= '9') {
        va = va * 10ULL + static_cast<std::uint64_t>(lhs[i] - '0');
        ++i;
      }
      std::uint64_t vb = 0;
      while (j < rhs.size() && rhs[j] >= '0' && rhs[j] <= '9') {
        vb = vb * 10ULL + static_cast<std::uint64_t>(rhs[j] - '0');
        ++j;
      }
      if (va != vb) return va < vb;
      continue;
    }
    if (ca != cb) return ca < cb;
    ++i;
    ++j;
  }
  if (i != lhs.size() || j != rhs.size()) return i == lhs.size();
  return lhs < rhs;
}

}  // namespace

Json ParseJson(const std::string& text) {
  Json value = Json::parse(text, nullptr, false);
  if (value.is_discarded()) {
    Fail(ErrorCode::kInvalid, "数据不是合法 JSON");
  }
  return value;
}

Json ParseJsonObject(const std::string& text) {
  Json value = ParseJson(text);
  if (!value.is_object()) {
    Fail(ErrorCode::kInvalid, "数据不是 JSON 对象");
  }
  return value;
}

std::string StableJson(const Json& value) {
  ValidateJsonValue(value);
  return value.dump(-1, ' ', false, Json::error_handler_t::strict);
}

Bytes CanonicalBytes(const Json& value) {
  const std::string text = StableJson(value);
  return Bytes(text.begin(), text.end());
}

std::optional<Bytes> LegacyAppleEnvelopeBytes(const Json& signed_envelope) {
  if (!signed_envelope.is_object() || signed_envelope.size() != 5) {
    return std::nullopt;
  }
  const auto body = signed_envelope.find("body");
  const auto ephemeral = signed_envelope.find("ephemeral");
  const auto header = signed_envelope.find("header");
  const auto header_bytes = signed_envelope.find("headerBytes");
  const auto keys = signed_envelope.find("keys");
  if (body == signed_envelope.end() || !body->is_string() ||
      ephemeral == signed_envelope.end() || !ephemeral->is_string() ||
      header == signed_envelope.end() || !header->is_object() ||
      header_bytes == signed_envelope.end() || !header_bytes->is_string() ||
      keys == signed_envelope.end() || !keys->is_object()) {
    return std::nullopt;
  }
  ValidateJsonValue(*header);
  std::vector<std::string> key_names;
  key_names.reserve(keys->size());
  for (const auto& item : keys->items()) {
    if (!item.value().is_string()) return std::nullopt;
    key_names.push_back(item.key());
  }
  std::sort(key_names.begin(), key_names.end(), AppleNumericLess);

  std::string encoded = "{\"body\":";
  encoded += StableJson(*body);
  encoded += ",\"ephemeral\":";
  encoded += StableJson(*ephemeral);
  encoded += ",\"header\":";
  encoded += StableJson(*header);
  encoded += ",\"headerBytes\":";
  encoded += StableJson(*header_bytes);
  encoded += ",\"keys\":{";
  for (std::size_t index = 0; index < key_names.size(); ++index) {
    if (index > 0) encoded.push_back(',');
    const std::string& key_name = key_names[index];
    encoded += StableJson(Json(key_name));
    encoded.push_back(':');
    encoded += StableJson((*keys)[key_name]);
  }
  encoded += "}}";
  return Bytes(encoded.begin(), encoded.end());
}

std::string Base64Encode(const Bytes& bytes) {
  if (bytes.empty()) return {};
  std::string output(4 * ((bytes.size() + 2) / 3) + 1, '\0');
  const int length = EVP_EncodeBlock(
      reinterpret_cast<unsigned char*>(output.data()), bytes.data(),
      static_cast<int>(bytes.size()));
  if (length < 0) Fail(ErrorCode::kSecurity, "Base64 编码失败");
  output.resize(static_cast<size_t>(length));
  return output;
}

Bytes Base64Decode(const std::string& text) {
  if (text.empty()) return {};
  if (!ValidBase64Text(text)) Fail(ErrorCode::kInvalid, "Base64 格式无效");
  Bytes output(3 * (text.size() / 4));
  const int length = EVP_DecodeBlock(
      output.data(), reinterpret_cast<const unsigned char*>(text.data()),
      static_cast<int>(text.size()));
  if (length < 0) Fail(ErrorCode::kInvalid, "Base64 解码失败");
  size_t size = static_cast<size_t>(length);
  if (!text.empty() && text.back() == '=') {
    size -= text.size() >= 2 && text[text.size() - 2] == '=' ? 2 : 1;
  }
  output.resize(size);
  return output;
}

std::string HexEncode(const Bytes& bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string output;
  output.reserve(bytes.size() * 2);
  for (const std::uint8_t byte : bytes) {
    output.push_back(kHex[byte >> 4]);
    output.push_back(kHex[byte & 0x0F]);
  }
  return output;
}

Bytes StringBytes(const std::string& text) {
  return Bytes(text.begin(), text.end());
}

std::string BytesString(const Bytes& bytes) {
  return std::string(bytes.begin(), bytes.end());
}

std::string RequiredString(const Json& object, const std::string& key) {
  const auto item = object.find(key);
  if (item == object.end() || !item->is_string() || item->get<std::string>().empty()) {
    Fail(ErrorCode::kInvalid, "缺少必要字符串字段");
  }
  return item->get<std::string>();
}

std::string OptionalString(const Json& object, const std::string& key) {
  const auto item = object.find(key);
  return item != object.end() && item->is_string() ? item->get<std::string>() : "";
}

std::int64_t RequiredInteger(const Json& object, const std::string& key) {
  const auto item = object.find(key);
  if (item == object.end() || !item->is_number_integer() ||
      item->is_number_float()) {
    Fail(ErrorCode::kInvalid, "缺少必要整数字段");
  }
  return item->get<std::int64_t>();
}

/// 精确复现旧版 Apple Foundation 数字键比较规则，仅用于验证历史多目标信封签名。
bool AppleNumericLess(const std::string& lhs, const std::string& rhs) {
  std::size_t i = 0;
  std::size_t j = 0;
  while (i < lhs.size() && j < rhs.size()) {
    const unsigned char ca = static_cast<unsigned char>(lhs[i]);
    const unsigned char cb = static_cast<unsigned char>(rhs[j]);
    const bool da = ca >= '0' && ca <= '9';
    const bool db = cb >= '0' && cb <= '9';
    if (da && db) {
      std::uint64_t va = 0;
      while (i < lhs.size() && lhs[i] >= '0' && lhs[i] <= '9') {
        va = va * 10ULL + static_cast<std::uint64_t>(lhs[i] - '0');
        ++i;
      }
      std::uint64_t vb = 0;
      while (j < rhs.size() && rhs[j] >= '0' && rhs[j] <= '9') {
        vb = vb * 10ULL + static_cast<std::uint64_t>(rhs[j] - '0');
        ++j;
      }
      if (va != vb) return va < vb;
      continue;
    }
    if (ca != cb) return ca < cb;
    ++i;
    ++j;
  }
  if (i != lhs.size() || j != rhs.size()) return i == lhs.size();
  return lhs < rhs;
}

}  // namespace zclip::native
