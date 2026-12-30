//! 敏感凭据与一次性验证码（OTP）纯 Rust 确定性守卫模块。
//!
//! 设计要点：
//! - 零外部正则 crate 依赖，纯切片单次线性扫描，恒定低 CPU 与零额外堆分配开销；
//! - 高危凭据优先于一次性验证码判定，避免同时含密钥与数字码的文本被降级为 OTP；
//! - 严格校验词边界与分隔符上下文，避免误杀普通手机号、日期、版本号与常规 URL；
//! - 严禁将待检明文写入任何日志或错误描述。

use zclip_storage::__serde::{Deserialize, Serialize};

/// 敏感凭据守卫处置策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(crate = "zclip_storage::__serde", rename_all = "snake_case")]
pub enum SecretGuardPolicy {
    /// 关闭敏感凭据守卫（按常规记录入库并同步）。
    Off,
    /// 默认推荐策略：命中高危凭据仅存本机加密历史，绝不生成跨设备出站同步任务。
    #[default]
    LocalOnly,
    /// 严格忽略策略：命中高危凭据直接跳过，不入本地历史也不同步。
    Ignore,
}

/// 敏感内容命中类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(crate = "zclip_storage::__serde", rename_all = "snake_case")]
pub enum SensitiveMatchKind {
    /// AWS 访问密钥 ID（`AKIA`/`ASIA` + 16 位大写字母数字）。
    AwsAccessKey,
    /// GitHub 访问令牌（`ghp_`/`gho_`/`ghu_`/`ghs_`/`github_pat_`）。
    GitHubToken,
    /// 常见 API 或 Bearer 认证令牌（`sk-` 长度>=24、`sk-ant-`、`xoxb-`、`xoxp-`、`Bearer <long-token>`）。
    ApiBearerKey,
    /// PEM 格式私钥块（`-----BEGIN ... PRIVATE KEY-----`）。
    PrivateKeyPem,
    /// 标准三段 Base64URL JWT 令牌（`eyJ...`，总长度 >= 60）。
    JwtToken,
    /// 一次性验证码（独立 6 位数字或含验证码上下文的 4~8 位数字码）。
    OneTimeCode,
}

/// 判断命中的敏感类型是否属于高危凭据（需受 `SecretGuardPolicy` 阻断或限本机）。
pub fn is_high_risk_secret(kind: SensitiveMatchKind) -> bool {
    !matches!(kind, SensitiveMatchKind::OneTimeCode)
}

/// 判断命中的敏感类型是否属于一次性验证码（OTP，可启用阅后即焚自动销毁）。
pub fn is_otp(kind: SensitiveMatchKind) -> bool {
    matches!(kind, SensitiveMatchKind::OneTimeCode)
}

/// 扫描文本内容并返回命中的最高优先级敏感类别（未命中返回 `None`）。
///
/// 判定优先级：PEM 私钥 > AWS 密钥 > GitHub 令牌 > API/Bearer 令牌 > JWT > 一次性验证码。
pub fn inspect_text_sensitivity(text: &str) -> Option<SensitiveMatchKind> {
    if text.trim().is_empty() {
        return None;
    }

    if contains_private_key_pem(text) {
        return Some(SensitiveMatchKind::PrivateKeyPem);
    }
    if contains_aws_access_key(text) {
        return Some(SensitiveMatchKind::AwsAccessKey);
    }
    if contains_github_token(text) {
        return Some(SensitiveMatchKind::GitHubToken);
    }
    if contains_api_or_bearer_key(text) {
        return Some(SensitiveMatchKind::ApiBearerKey);
    }
    if contains_jwt_token(text) {
        return Some(SensitiveMatchKind::JwtToken);
    }
    if contains_one_time_code(text) {
        return Some(SensitiveMatchKind::OneTimeCode);
    }

    None
}

/// 检测 PEM 私钥头（如 `-----BEGIN RSA PRIVATE KEY-----`、`-----BEGIN OPENSSH PRIVATE KEY-----`）。
fn contains_private_key_pem(text: &str) -> bool {
    const PREFIX: &str = "-----BEGIN ";
    let mut rest = text;
    while let Some(pos) = rest.find(PREFIX) {
        let after = &rest[pos + PREFIX.len()..];
        let search_limit = after.len().min(64);
        if let Some(end_idx) = after[..search_limit].find("-----") {
            let label = &after[..end_idx];
            if !label.contains('\n') && !label.contains('\r') && label.contains("PRIVATE KEY") {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// 检测 AWS 访问密钥 ID（词边界处的 `AKIA`/`ASIA` + 16 位大写 ASCII 字母或数字）。
fn contains_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let prefix = &bytes[i..i + 4];
        if prefix != b"AKIA" && prefix != b"ASIA" {
            continue;
        }
        if i > 0 && is_ident_byte(bytes[i - 1]) {
            continue;
        }
        let body = &bytes[i + 4..i + 20];
        if !body
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        if i + 20 < bytes.len() && is_ident_byte(bytes[i + 20]) {
            continue;
        }
        return true;
    }
    false
}

/// 检测 GitHub 访问令牌（`ghp_`/`gho_`/`ghu_`/`ghs_` 及 `github_pat_`）。
fn contains_github_token(text: &str) -> bool {
    const PATTERNS: &[(&[u8], usize)] = &[
        (b"github_pat_", 20),
        (b"ghp_", 16),
        (b"gho_", 16),
        (b"ghu_", 16),
        (b"ghs_", 16),
    ];
    let bytes = text.as_bytes();
    for &(prefix, min_suffix_len) in PATTERNS {
        if bytes.len() < prefix.len() + min_suffix_len {
            continue;
        }
        let mut i = 0;
        while i + prefix.len() <= bytes.len() {
            if &bytes[i..i + prefix.len()] == prefix {
                if i == 0 || !is_ident_byte(bytes[i - 1]) {
                    let start = i + prefix.len();
                    let end = scan_while(bytes, start, is_ident_byte);
                    if end - start >= min_suffix_len {
                        return true;
                    }
                }
                i += prefix.len();
            } else {
                i += 1;
            }
        }
    }
    false
}

/// 检测常见 API 密钥（`sk-` / `sk-ant-` / `xoxb-` / `xoxp-`）与 `Bearer <long-token>`。
fn contains_api_or_bearer_key(text: &str) -> bool {
    let bytes = text.as_bytes();

    // 1. 检测带固定前缀的 API 密钥。
    const PREFIX_RULES: &[(&[u8], usize)] = &[
        (b"sk-ant-", 24),
        (b"sk-", 24),
        (b"xoxb-", 20),
        (b"xoxp-", 20),
    ];
    for &(prefix, min_total_len) in PREFIX_RULES {
        if bytes.len() < min_total_len {
            continue;
        }
        let mut i = 0;
        while i + prefix.len() <= bytes.len() {
            if &bytes[i..i + prefix.len()] == prefix {
                // 排除标识符内部与普通 URL 路径段（`/` 开头）导致的误报。
                let prev_ok = i == 0
                    || (!is_ident_byte(bytes[i - 1])
                        && bytes[i - 1] != b'-'
                        && bytes[i - 1] != b'/');
                if prev_ok {
                    let end =
                        scan_while(bytes, i + prefix.len(), |b| is_ident_byte(b) || b == b'-');
                    if end - i >= min_total_len {
                        return true;
                    }
                }
                i += prefix.len();
            } else {
                i += 1;
            }
        }
    }

    // 2. 检测 HTTP 认证头形式的 `Bearer <long-token>`（大小写不敏感）。
    let mut i = 0;
    while i + 7 < bytes.len() {
        if bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && (bytes[i + 6] == b' ' || bytes[i + 6] == b'\t')
        {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            if prev_ok {
                let mut token_start = i + 7;
                while token_start < bytes.len()
                    && (bytes[token_start] == b' ' || bytes[token_start] == b'\t')
                {
                    token_start += 1;
                }
                let token_end = scan_while(bytes, token_start, is_bearer_token_byte);
                let token = &bytes[token_start..token_end];
                let is_url = token.len() >= 7
                    && (token[..7].eq_ignore_ascii_case(b"http://")
                        || (token.len() >= 8 && token[..8].eq_ignore_ascii_case(b"https://")));
                if !is_url && token.len() >= 24 {
                    return true;
                }
            }
            i += 6;
        } else {
            i += 1;
        }
    }

    false
}

/// 检测标准三段 Base64URL JWT 令牌（以 `eyJ` 开头、总长度 >= 60 且三段长度合法）。
fn contains_jwt_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 60 {
        return false;
    }
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" {
            let prev_ok = i == 0 || !is_base64url_byte(bytes[i - 1]);
            if prev_ok {
                let end = scan_while(bytes, i, |b| is_base64url_byte(b) || b == b'.');
                let candidate = &bytes[i..end];
                if candidate.len() >= 60 && is_valid_jwt_three_parts(candidate) {
                    return true;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// 校验字节切片是否为严格三段 Base64URL 结构（header>=10, payload>=10, signature>=16）。
fn is_valid_jwt_three_parts(candidate: &[u8]) -> bool {
    let mut parts = candidate.split(|&b| b == b'.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    header.len() >= 10
        && payload.len() >= 10
        && signature.len() >= 16
        && header.iter().all(|&b| is_base64url_byte(b))
        && payload.iter().all(|&b| is_base64url_byte(b))
        && signature.iter().all(|&b| is_base64url_byte(b))
}

/// 检测一次性验证码（独立 6 位数字码，或短消息中带验证码上下文的 4~8 位数字码）。
fn contains_one_time_code(text: &str) -> bool {
    let trimmed = text.trim();
    // 1. 独立 6 位纯数字（如用户直接复制短信中的 6 位动态码）。
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }

    // 2. 长文不做上下文 OTP 推断，防止技术文档中出现 "OTP" 与年份误判。
    if trimmed.chars().count() > 512 || !has_otp_context(trimmed) {
        return false;
    }

    // 3. 扫描独立 4~8 位数字码，自动跳过 URL 片段、日期、版本号、小数与手机号。
    contains_contextual_otp_digits(trimmed)
}

/// 判断文本是否包含一次性验证码上下文关键词（英文短词做词边界约束，防误杀 `desktop`/`laptop`）。
fn has_otp_context(text: &str) -> bool {
    const CN_KEYWORDS: &[&str] = &[
        "验证码",
        "动态码",
        "校验码",
        "安全码",
        "口令码",
        "一次性密码",
    ];
    if CN_KEYWORDS.iter().any(|kw| text.contains(kw)) {
        return true;
    }

    const EN_KEYWORDS: &[&str] = &[
        "verification code",
        "verify code",
        "security code",
        "one-time code",
        "one-time password",
        "passcode",
        "auth code",
        "2fa code",
        "login code",
        "otp",
    ];
    EN_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_phrase_word_bounded(text.as_bytes(), kw.as_bytes()))
}

/// 在字节切片中执行不区分大小写且带 ASCII 词边界检查的子串查找。
fn contains_ascii_phrase_word_bounded(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    for i in 0..=haystack.len() - needle.len() {
        if haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let left_ok = i == 0 || !haystack[i - 1].is_ascii_alphanumeric();
            let right_ok = i + needle.len() == haystack.len()
                || !haystack[i + needle.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// 在确认存在验证码上下文的短文本中查找独立 4~8 位数字验证码，自动跳过 URL 与日期/版本/小数。
fn contains_contextual_otp_digits(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // 跳过 http:// 或 https:// 整段 URL，防止 URL 路径中的数字被当成验证码。
        if starts_with_url_scheme(bytes, i) {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }

        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            if (4..=8).contains(&len) {
                let prev_invalid = start > 0 && is_invalid_otp_left_neighbor(bytes[start - 1]);
                let next_invalid = i < bytes.len()
                    && (is_invalid_otp_right_neighbor(bytes[i])
                        || (bytes[i] == b'.'
                            && i + 1 < bytes.len()
                            && bytes[i + 1].is_ascii_digit()));
                if !prev_invalid && !next_invalid {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

/// 判断字节切片指定位置是否为 `http://` 或 `https://` URL 起始。
fn starts_with_url_scheme(bytes: &[u8], pos: usize) -> bool {
    (pos + 7 <= bytes.len() && bytes[pos..pos + 7].eq_ignore_ascii_case(b"http://"))
        || (pos + 8 <= bytes.len() && bytes[pos..pos + 8].eq_ignore_ascii_case(b"https://"))
}

/// 判定验证码数字左侧不允许紧邻的字符（排除版本号、日期段、路径、国际区号、色值与小数）。
fn is_invalid_otp_left_neighbor(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'/' | b'+' | b'#' | b'.' | b'_')
}

/// 判定验证码数字右侧不允许紧邻的字符（排除日期段、路径、百分比、时间与标识符）。
fn is_invalid_otp_right_neighbor(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'/' | b'%' | b':' | b'_')
}

/// 判断字节是否属于 ASCII 标识符字符 `[A-Za-z0-9_]`。
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 判断字节是否属于 Base64URL 字符 `[A-Za-z0-9_-]`。
fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// 判断字节是否属于 RFC 6750 Bearer Token 合法字符集。
fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// 从 `start` 起向后连续扫描满足谓词的字节，返回终止偏移。
fn scan_while<F: Fn(u8) -> bool>(bytes: &[u8], start: usize, pred: F) -> usize {
    let mut i = start;
    while i < bytes.len() && pred(bytes[i]) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_high_risk_secrets() {
        // 运行期拼接合成测试凭据，避免静态代码库中残留触发代码扫描误报的令牌字面量。
        let aws_sample = format!("export AWS_ACCESS_KEY_ID={}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let asia_sample = format!("{}{}", "ASIA", "1234567890ABCDEF");
        let ghp_sample = format!(
            "token: {}{}",
            "ghp_", "1234567890abcdef1234567890abcdef1234"
        );
        let ghpat_sample = format!("{}{}", "github_pat_", "11AAAAAA0123456789_abcdefghijklmnop");
        let openai_sample = format!(
            "OPENAI_API_KEY={}{}",
            "sk-proj-", "1234567890abcdefghijklmnop"
        );
        let ant_sample = format!("{}{}", "sk-ant-", "api03-1234567890abcdefghijklmno");
        let slack_sample = ["xoxb", "123456789012", "123456789012", "abcdefghijklmnop"].join("-");
        let bearer_sample = format!(
            "Authorization: {} {}",
            "Bearer", "abcdef1234567890abcdef1234567890"
        );
        let pem_sample = format!(
            "{} RSA PRIVATE KEY{}\nMIIEowIBAAKCAQEAn...\n{} RSA PRIVATE KEY{}",
            "-----BEGIN", "-----", "-----END", "-----"
        );
        let jwt_sample = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join(".");

        assert_eq!(
            inspect_text_sensitivity(&aws_sample),
            Some(SensitiveMatchKind::AwsAccessKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&asia_sample),
            Some(SensitiveMatchKind::AwsAccessKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&ghp_sample),
            Some(SensitiveMatchKind::GitHubToken)
        );
        assert_eq!(
            inspect_text_sensitivity(&ghpat_sample),
            Some(SensitiveMatchKind::GitHubToken)
        );
        assert_eq!(
            inspect_text_sensitivity(&openai_sample),
            Some(SensitiveMatchKind::ApiBearerKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&ant_sample),
            Some(SensitiveMatchKind::ApiBearerKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&slack_sample),
            Some(SensitiveMatchKind::ApiBearerKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&bearer_sample),
            Some(SensitiveMatchKind::ApiBearerKey)
        );
        assert_eq!(
            inspect_text_sensitivity(&pem_sample),
            Some(SensitiveMatchKind::PrivateKeyPem)
        );
        assert_eq!(
            inspect_text_sensitivity(&jwt_sample),
            Some(SensitiveMatchKind::JwtToken)
        );
        assert!(is_high_risk_secret(SensitiveMatchKind::AwsAccessKey));
        assert!(!is_otp(SensitiveMatchKind::AwsAccessKey));
    }

    #[test]
    fn detects_otp_and_avoids_false_positives() {
        // 独立 6 位验证码与中英文上下文 4~8 位验证码。
        assert_eq!(
            inspect_text_sensitivity("  482910 \n"),
            Some(SensitiveMatchKind::OneTimeCode)
        );
        assert_eq!(
            inspect_text_sensitivity("【ZClip】您的验证码为 839201，5分钟内有效。"),
            Some(SensitiveMatchKind::OneTimeCode)
        );
        assert_eq!(
            inspect_text_sensitivity("Your verification code is 4829."),
            Some(SensitiveMatchKind::OneTimeCode)
        );
        assert_eq!(
            inspect_text_sensitivity("登录动态码：73910428，请勿泄露"),
            Some(SensitiveMatchKind::OneTimeCode)
        );
        assert_eq!(
            inspect_text_sensitivity("OTP: 918273"),
            Some(SensitiveMatchKind::OneTimeCode)
        );
        assert!(is_otp(SensitiveMatchKind::OneTimeCode));
        assert!(!is_high_risk_secret(SensitiveMatchKind::OneTimeCode));

        // 零误杀：手机号、日期、版本号、普通 URL、公钥、包含 otp 字母的普通英文词。
        for safe_text in [
            "13800138000",
            "+86 138-0013-8000",
            "021-62345678",
            "2026-12-30",
            "2026/12/30 14:30:00",
            "v1.20.3000",
            "release 2026.01.02",
            "https://example.com/orders/123456",
            "https://example.com/sk-very-long-article-slug-name-2026",
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...\n-----END PUBLIC KEY-----",
            "desktop 2026 laptop 123456",
            "您的验证码通知页面：https://example.com/verify/123456",
            "日期 2026-12-30 验证码说明（无数字码）",
            "12345",
            "12345678",
        ] {
            assert_eq!(
                inspect_text_sensitivity(safe_text),
                None,
                "不应误杀普通文本: {safe_text}"
            );
        }
    }
}
