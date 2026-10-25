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

}  // namespace zclip::native
