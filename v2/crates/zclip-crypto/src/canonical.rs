//! 确定性 CBOR 编解码模块（遵循 RFC 8949 §4.2.1 core deterministic）。
//!
//! 约束：
//! - Map 键按规范编码后的字节字典序升序排列，禁止重复键；
//! - 禁止浮点数、CBOR 标签与不定长编码；
//! - 业务整数限制在 `0..=i64::MAX`，拒绝负值或超界无符号整数；
//! - 限制嵌套深度（≤ 8）、容器元素数（≤ 1024）与单对象大小（≤ 64 KiB）；
//! - 反序列化前执行规范重编码并逐字节比对，杜绝非规范字节绕过验签。

use ciborium::Value;
use serde::{de::DeserializeOwned, Serialize};

use crate::{CryptoError, CryptoResult};

/// 单个规范 CBOR 控制对象最大字节数（64 KiB，密文大载荷不走 CBOR 嵌套）。
pub const MAX_CANONICAL_CBOR_BYTES: usize = 64 * 1024;

/// 规范 CBOR 允许的最大嵌套深度。
pub const MAX_CBOR_DEPTH: usize = 8;

/// 规范 CBOR 单个容器（数组或映射）允许的最大元素数。
pub const MAX_CBOR_CONTAINER_LEN: usize = 1024;

/// 将可序列化对象编码为确定性规范 CBOR 字节。
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> CryptoResult<Vec<u8>> {
    let raw = Value::serialized(value)
        .map_err(|e| CryptoError::InvalidCanonicalCbor(format!("序列化为中间值失败: {e}")))?;
    let normalized = normalize_value(raw, 0)?;
    let bytes = encode_value(&normalized)?;
    if bytes.len() > MAX_CANONICAL_CBOR_BYTES {
        return Err(CryptoError::InvalidCanonicalCbor(format!(
            "编码体积 {} 字节超出上限 {} 字节",
            bytes.len(),
            MAX_CANONICAL_CBOR_BYTES
        )));
    }
    Ok(bytes)
}

/// 严格校验并反序列化确定性规范 CBOR 字节。
///
/// 解码前会重编码规范值并与输入逐字节比对，凡存在键序不对、重复键、
/// 非最短编码、不定长编码或尾部垃圾字节，一律拒绝。
pub fn from_canonical_cbor<T: DeserializeOwned>(bytes: &[u8]) -> CryptoResult<T> {
    if bytes.is_empty() || bytes.len() > MAX_CANONICAL_CBOR_BYTES {
        return Err(CryptoError::InvalidCanonicalCbor(format!(
            "输入长度 {} 非法（允许 1..={}）",
            bytes.len(),
            MAX_CANONICAL_CBOR_BYTES
        )));
    }

    let mut cursor = std::io::Cursor::new(bytes);
    let parsed: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| CryptoError::InvalidCanonicalCbor(format!("CBOR 解码失败: {e}")))?;

    // 禁止解码后存在未消费的尾部字节。
    if cursor.position() as usize != bytes.len() {
        return Err(CryptoError::InvalidCanonicalCbor(
            "检测到尾部多余字节".to_string(),
        ));
    }

    let normalized = normalize_value(parsed, 0)?;
    let reencoded = encode_value(&normalized)?;

    // 逐字节比对重编码结果，杜绝非规范编码绕过一致性校验。
    if reencoded != bytes {
        return Err(CryptoError::InvalidCanonicalCbor(
            "输入字节不符合确定性规范编码".to_string(),
        ));
    }

    normalized
        .deserialized()
        .map_err(|e| CryptoError::InvalidCanonicalCbor(format!("反序列化目标结构失败: {e}")))
}

/// 将对象编码为规范 CBOR 后直接计算 SHA-256 摘要。
pub fn canonical_digest<T: Serialize>(value: &T) -> CryptoResult<[u8; 32]> {
    let bytes = to_canonical_cbor(value)?;
    Ok(crate::sha256(&bytes))
}

/// 递归校验并标准化 `ciborium::Value`。
fn normalize_value(value: Value, depth: usize) -> CryptoResult<Value> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CryptoError::InvalidCanonicalCbor(format!(
            "嵌套深度超过上限 {MAX_CBOR_DEPTH}"
        )));
    }

    match value {
        Value::Integer(int) => {
            let n = i128::from(int);
            if !(0..=i64::MAX as i128).contains(&n) {
                return Err(CryptoError::InvalidCanonicalCbor(format!(
                    "整数值 {n} 超出允许范围 0..=2^63-1"
                )));
            }
            Ok(Value::Integer(int))
        }
        Value::Bytes(b) => Ok(Value::Bytes(b)),
        Value::Text(s) => Ok(Value::Text(s)),
        Value::Bool(b) => Ok(Value::Bool(b)),
        Value::Null => Ok(Value::Null),
        Value::Float(_) => Err(CryptoError::InvalidCanonicalCbor(
            "协议禁止使用浮点数".to_string(),
        )),
        Value::Tag(_, _) => Err(CryptoError::InvalidCanonicalCbor(
            "协议禁止使用 CBOR 标签".to_string(),
        )),
        Value::Array(items) => {
            if items.len() > MAX_CBOR_CONTAINER_LEN {
                return Err(CryptoError::InvalidCanonicalCbor(format!(
                    "数组长度 {} 超出上限 {MAX_CBOR_CONTAINER_LEN}",
                    items.len()
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            if entries.len() > MAX_CBOR_CONTAINER_LEN {
                return Err(CryptoError::InvalidCanonicalCbor(format!(
                    "映射元素数 {} 超出上限 {MAX_CBOR_CONTAINER_LEN}",
                    entries.len()
                )));
            }
            let mut keyed: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let norm_k = normalize_value(k, depth + 1)?;
                let norm_v = normalize_value(v, depth + 1)?;
                let key_bytes = encode_value(&norm_k)?;
                keyed.push((key_bytes, norm_k, norm_v));
            }
            // 按 RFC 8949 §4.2.1 规范键字节字典序排序。
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in keyed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CryptoError::InvalidCanonicalCbor(
                        "映射包含重复键".to_string(),
                    ));
                }
            }
            let out = keyed.into_iter().map(|(_, k, v)| (k, v)).collect();
            Ok(Value::Map(out))
        }
        _ => Err(CryptoError::InvalidCanonicalCbor(
            "不支持的 CBOR 值类型".to_string(),
        )),
    }
}

/// 将已规范化的 `Value` 写入连续字节缓冲区。
fn encode_value(value: &Value) -> CryptoResult<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|e| CryptoError::InvalidCanonicalCbor(format!("CBOR 编码失败: {e}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        zeta: u64,
        alpha: String,
    }

    #[test]
    fn canonical_cbor_roundtrip_and_key_order() {
        let obj = Sample {
            zeta: 42,
            alpha: "hello".to_string(),
        };
        let bytes = to_canonical_cbor(&obj).expect("应成功编码");
        let decoded: Sample = from_canonical_cbor(&bytes).expect("应成功解码");
        assert_eq!(decoded, obj);

        // 按 RFC 8949 §4.2.1 字节字典序：长度 4 的 "zeta"(0x64..) 排在长度 5 的 "alpha"(0x65..) 之前。
        // 故意将 "alpha" 放在 "zeta" 前面构造乱序键，必须被确定性校验拒绝。
        let unordered = Value::Map(vec![
            (Value::Text("alpha".into()), Value::Text("hello".into())),
            (Value::Text("zeta".into()), Value::Integer(42.into())),
        ]);
        let mut raw = Vec::new();
        ciborium::into_writer(&unordered, &mut raw).unwrap();
        let err = from_canonical_cbor::<Sample>(&raw).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidCanonicalCbor(_)));
    }

    #[test]
    fn reject_negative_and_overflow_integers() {
        // 负整数 -1 的 CBOR 编码为 0x20。
        assert!(from_canonical_cbor::<u64>(&[0x20]).is_err());

        // uint64::MAX 的 CBOR 编码 1b ffffffffffffffff 超过 2^63-1，应拒绝。
        let max_u64 = hex::decode("1bffffffffffffffff").unwrap();
        assert!(from_canonical_cbor::<u64>(&max_u64).is_err());

        // 2^63 - 1 边界应允许。
        let boundary = to_canonical_cbor(&(i64::MAX as u64)).unwrap();
        assert_eq!(
            from_canonical_cbor::<u64>(&boundary).unwrap(),
            i64::MAX as u64
        );
    }

    #[test]
    fn reject_trailing_bytes_and_floats() {
        let mut bytes = to_canonical_cbor(&123u64).unwrap();
        bytes.push(0x00);
        assert!(from_canonical_cbor::<u64>(&bytes).is_err());

        assert!(to_canonical_cbor(&1.5f64).is_err());
    }
}
