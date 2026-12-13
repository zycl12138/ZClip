import Foundation
import Crypto
import Security
import X509

/// 原生受控错误，仅输出固定说明。
public enum NativeFailure: Error {
    /// 参数或协议格式不正确。
    case invalid
    /// 无法取得稳定的剪贴板操作代次。
    case captureIdentity
    /// 密钥不可用或密码校验失败。
    case security
    /// 无法可靠保存本机数据。
    case storage
    /// 当前网络状态不支持操作。
    case network
}

/// 私密材料的受控持久化边界。
public protocol SecretVault {
    /// 读取已有材料，不存在时返回空。
    func read(_ name: String) throws -> Data?
    /// 仅在材料不存在时保存，不能覆盖已有身份。
    func insert(_ name: String, data: Data) throws
}

/// 成熟密码库的薄封装，设备私钥从不返回给 Dart。
public final class CryptoService {
    private let vault: SecretVault

    /// 注入应用私有文件保管器或测试内存替身。
    public init(vault: SecretVault) {
        self.vault = vault
    }

    /// 读取或首次生成材料，调用方保证数据库存在时不会误建本地密钥。
    public func material(_ name: String, create: Bool = true, count: Int = 32) throws -> Data {
        if let existing = try vault.read(name) { return existing }
        guard create else { throw NativeFailure.security }
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw NativeFailure.security }
        try vault.insert(name, data: bytes)
        return bytes
    }

    /// 对协议对象使用统一规范编码（键按 UTF-8 字节字典序、无空白、不转义斜杠、拒绝浮点数）。
    public static func encode(_ object: Any) throws -> Data {
        guard object is [String: Any] || object is [Any] else { throw NativeFailure.invalid }
        var output: [UInt8] = []
        try appendCanonicalValue(object, to: &output)
        return Data(output)
    }

    /// 生成旧版 macOS `JSONSerialization.sortedKeys` 对应的精确五字段内容信封字节，
    /// 仅用于 `open` 验签历史队列或旧端发来的多目标信封，绝不放宽结构或绕过签名校验。
    static func legacyAppleEnvelopeData(_ signed: [String: Any]) throws -> Data? {
        guard signed.count == 5,
              let body = signed["body"] as? String,
              let ephemeral = signed["ephemeral"] as? String,
              let header = signed["header"] as? [String: Any],
              let headerBytes = signed["headerBytes"] as? String,
              let keys = signed["keys"] as? [String: String] else {
            return nil
        }
        var output: [UInt8] = []
        output.append(0x7B) // {
        appendCanonicalString("body", to: &output)
        output.append(0x3A) // :
        appendCanonicalString(body, to: &output)
        output.append(0x2C) // ,
        appendCanonicalString("ephemeral", to: &output)
        output.append(0x3A)
        appendCanonicalString(ephemeral, to: &output)
        output.append(0x2C)
        appendCanonicalString("header", to: &output)
        output.append(0x3A)
        try appendCanonicalValue(header, to: &output)
        output.append(0x2C)
        appendCanonicalString("headerBytes", to: &output)
        output.append(0x3A)
        appendCanonicalString(headerBytes, to: &output)
        output.append(0x2C)
        appendCanonicalString("keys", to: &output)
        output.append(0x3A)
        output.append(0x7B) // {
        let sortedKeys = keys.keys.sorted(by: appleNumericLess)
        for (index, key) in sortedKeys.enumerated() {
            if index > 0 { output.append(0x2C) }
            appendCanonicalString(key, to: &output)
            output.append(0x3A)
            appendCanonicalString(keys[key]!, to: &output)
        }
        output.append(0x7D) // }
        output.append(0x7D) // }
        return Data(output)
    }

    /// 递归按统一规范序列化任意合法 JSON 值，明确区分布尔与整数并拒绝浮点数。
    private static func appendCanonicalValue(_ value: Any, to output: inout [UInt8]) throws {
        if value is NSNull {
            output.append(contentsOf: "null".utf8)
            return
        }
        if let string = value as? String {
            appendCanonicalString(string, to: &output)
            return
        }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                output.append(contentsOf: (number.boolValue ? "true" : "false").utf8)
                return
            }
            if value is NSDecimalNumber || CFNumberIsFloatType(number) {
                throw NativeFailure.invalid
            }
            if strcmp(number.objCType, "Q") == 0 {
                output.append(contentsOf: String(number.uint64Value).utf8)
            } else {
                output.append(contentsOf: String(number.int64Value).utf8)
            }
            return
        }
        if let dictionary = value as? [String: Any] {
            output.append(0x7B) // {
            let keys = dictionary.keys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
            for (index, key) in keys.enumerated() {
                if index > 0 { output.append(0x2C) } // ,
                appendCanonicalString(key, to: &output)
                output.append(0x3A) // :
                try appendCanonicalValue(dictionary[key]!, to: &output)
            }
            output.append(0x7D) // }
            return
        }
        if let array = value as? [Any] {
            output.append(0x5B) // [
            for (index, item) in array.enumerated() {
                if index > 0 { output.append(0x2C) }
                try appendCanonicalValue(item, to: &output)
            }
            output.append(0x5D) // ]
            return
        }
        throw NativeFailure.invalid
    }

    /// 按 RFC 8259 编码 JSON 字符串：保留原始 UTF-8 与未转义斜杠，控制字符按规范转义。
    private static func appendCanonicalString(_ string: String, to output: inout [UInt8]) {
        let hex: [UInt8] = Array("0123456789abcdef".utf8)
        output.append(0x22) // "
        for scalar in string.unicodeScalars {
            switch scalar.value {
            case 0x22: output.append(contentsOf: [0x5C, 0x22]) // \"
            case 0x5C: output.append(contentsOf: [0x5C, 0x5C]) // \\
            case 0x08: output.append(contentsOf: [0x5C, 0x62]) // \b
            case 0x0C: output.append(contentsOf: [0x5C, 0x66]) // \f
            case 0x0A: output.append(contentsOf: [0x5C, 0x6E]) // \n
            case 0x0D: output.append(contentsOf: [0x5C, 0x72]) // \r
            case 0x09: output.append(contentsOf: [0x5C, 0x74]) // \t
            case 0x00..<0x20:
                let v = Int(scalar.value)
                output.append(contentsOf: [0x5C, 0x75, 0x30, 0x30, hex[(v >> 4) & 0x0F], hex[v & 0x0F]])
            default:
                output.append(contentsOf: scalar.utf8)
            }
        }
        output.append(0x22) // "
    }

    /// 精确复现旧版 Apple Foundation 数字键比较规则，供历史多目标信封验签使用。
    private static func appleNumericLess(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        var i = 0
        var j = 0
        while i < a.count && j < b.count {
            let ca = a[i]
            let cb = b[j]
            let da = ca >= 0x30 && ca <= 0x39
            let db = cb >= 0x30 && cb <= 0x39
            if da && db {
                var va: UInt64 = 0
                while i < a.count && a[i] >= 0x30 && a[i] <= 0x39 {
                    va = va &* 10 &+ UInt64(a[i] - 0x30)
                    i += 1
                }
                var vb: UInt64 = 0
                while j < b.count && b[j] >= 0x30 && b[j] <= 0x39 {
                    vb = vb &* 10 &+ UInt64(b[j] - 0x30)
                    j += 1
                }
                if va != vb { return va < vb }
                continue
            }
            if ca != cb { return ca < cb }
            i += 1
            j += 1
        }
        if i != a.count || j != b.count { return i == a.count }
        return lhs.utf8.lexicographicallyPrecedes(rhs.utf8)
    }

    /// 解码 JSON 对象。
    public static func object(_ data: Data) throws -> [String: Any] {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NativeFailure.invalid
        }
        return object
    }

    /// 获取固定设备公钥及证书指纹。
    public func identity() throws -> [String: Any] {
        let signing = try Curve25519.Signing.PrivateKey(rawRepresentation: material("device.sign"))
        let exchange = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: material("device.exchange"))
        let id = Self.digest(signing.publicKey.rawRepresentation).prefix(32)
        let cert = try certificate()
        return ["id": String(id), "signingKey": signing.publicKey.rawRepresentation.base64EncodedString(),
                "exchangeKey": exchange.publicKey.rawRepresentation.base64EncodedString(),
                "tlsPin": Self.digest(cert)]
    }

    /// 建立与设备身份分离的管理身份。
    public func adminKey(_ group: String) throws -> String {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: material("admin." + group))
        return key.publicKey.rawRepresentation.base64EncodedString()
    }

    /// 使用对应设备或已有管理私钥签名。
    public func sign(_ data: Data, group: String? = nil) throws -> String {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation:
            material(group.map { "admin." + $0 } ?? "device.sign", create: false))
        return try key.signature(for: data).base64EncodedString()
    }

    /// 验证来源签名，格式错误同样返回失败。
    public func verify(_ data: Data, signature: String, publicKey: String) -> Bool {
        guard let keyData = Data(base64Encoded: publicKey), let signature = Data(base64Encoded: signature),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else { return false }
        return key.isValidSignature(signature, for: data)
    }

    /// 单次加密共享载荷，分别封装各目标内容密钥并签名整个信封。
    public func seal(header: [String: Any], headerBytes: Data, plaintext: Data,
                     recipients: [[String: Any]]) throws -> [String: Any] {
        guard !recipients.isEmpty, try Self.encode(header) == headerBytes else {
            throw NativeFailure.invalid
        }
        let key = SymmetricKey(size: .bits256)
        let contentKey = key.withUnsafeBytes { Data($0) }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let body = try ChaChaPoly.seal(plaintext, using: key, authenticating: headerBytes).combined
        var wrapped: [String: String] = [:]
        for recipient in recipients {
            guard let id = recipient["id"] as? String,
                  let encoded = recipient["exchangeKey"] as? String,
                  let raw = Data(base64Encoded: encoded) else { throw NativeFailure.invalid }
            let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
            let shared = try ephemeral.sharedSecretFromKeyAgreement(with: publicKey)
            let context = headerBytes + Data(id.utf8)
            let wrapping = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: headerBytes,
                sharedInfo: Data(("zclip.wrap.v1." + id).utf8), outputByteCount: 32)
            wrapped[id] = try ChaChaPoly.seal(contentKey, using: wrapping, authenticating: context)
                .combined.base64EncodedString()
        }
        var envelope: [String: Any] = [
            "header": header, "headerBytes": headerBytes.base64EncodedString(),
            "body": body.base64EncodedString(),
            "ephemeral": ephemeral.publicKey.rawRepresentation.base64EncodedString(), "keys": wrapped,
        ]
        envelope["signature"] = try sign(Self.encode(envelope))
        return envelope
    }

    /// 先验证完整信封及目标绑定，再解封密钥和载荷。
    public func open(_ envelope: [String: Any], sourceKey: String, ownId: String) throws -> Data {
        var signed = envelope
        guard let signature = signed.removeValue(forKey: "signature") as? String else {
            throw NativeFailure.security
        }
        let canonical: Data
        do {
            canonical = try Self.encode(signed)
        } catch {
            throw NativeFailure.security
        }
        var verified = verify(canonical, signature: signature, publicKey: sourceKey)
        if !verified,
           let legacy = try? Self.legacyAppleEnvelopeData(signed),
           legacy != canonical {
            // 兼容升级前旧版 macOS 数字键顺序签发的历史队列/在途信封，仍严格执行 Ed25519 验签。
            verified = verify(legacy, signature: signature, publicKey: sourceKey)
        }
        guard verified,
              let header = envelope["header"] as? [String: Any],
              let headerText = envelope["headerBytes"] as? String,
              let headerBytes = Data(base64Encoded: headerText),
              (try? Self.encode(header)) == headerBytes,
              let targets = header["targets"] as? [String], targets.contains(ownId),
              let keys = envelope["keys"] as? [String: String], let wrappedText = keys[ownId],
              let wrapped = Data(base64Encoded: wrappedText),
              let ephemeralText = envelope["ephemeral"] as? String,
              let ephemeralBytes = Data(base64Encoded: ephemeralText),
              let bodyText = envelope["body"] as? String,
              let body = Data(base64Encoded: bodyText) else { throw NativeFailure.security }
        let own = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: material("device.exchange", create: false))
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralBytes)
        let shared = try own.sharedSecretFromKeyAgreement(with: peer)
        let wrapping = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: headerBytes,
            sharedInfo: Data(("zclip.wrap.v1." + ownId).utf8), outputByteCount: 32)
        let keyBytes = try ChaChaPoly.open(.init(combined: wrapped), using: wrapping,
            authenticating: headerBytes + Data(ownId.utf8))
        guard keyBytes.count == 32 else { throw NativeFailure.security }
        return try ChaChaPoly.open(.init(combined: body), using: SymmetricKey(data: keyBytes),
            authenticating: headerBytes)
    }

    /// 计算不含业务内容的安全摘要。
    public static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// 创建或读取长寿命本机 TLS 证书，证书公钥由成员授权绑定。
    public func certificate() throws -> Data {
        if let existing = try vault.read("tls.certificate") { return existing }
        let privateKey = try P256.Signing.PrivateKey(rawRepresentation: material("tls.key"))
        let name = try DistinguishedName { CommonName("ZClip local device") }
        let key = Certificate.PrivateKey(privateKey)
        let certificate = try Certificate(
            version: .v3, serialNumber: Certificate.SerialNumber(),
            publicKey: key.publicKey, notValidBefore: Date(timeIntervalSinceNow: -86400),
            notValidAfter: Date(timeIntervalSinceNow: 10 * 365 * 86400),
            issuer: name, subject: name, signatureAlgorithm: .ecdsaWithSHA256,
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(KeyUsage(digitalSignature: true))
                try ExtendedKeyUsage([.serverAuth, .clientAuth])
            }, issuerPrivateKey: key)
        let data = Data(try certificate.serializeAsPEM().derBytes)
        try vault.insert("tls.certificate", data: data)
        return data
    }

    /// 从应用密钥在内存中组装 TLS 身份，不写入系统钥匙串。
    public func tlsIdentity() throws -> SecIdentity {
        let raw = try material("tls.key", create: false)
        let privateKey = try P256.Signing.PrivateKey(rawRepresentation: raw)
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(privateKey.x963Representation as CFData,
            attributes as CFDictionary, &error),
              let cert = SecCertificateCreateWithData(nil, try certificate() as CFData) else {
            throw NativeFailure.security
        }
        guard let identity = SecIdentityCreate(nil, cert, key) else { throw NativeFailure.security }
        return identity
    }
}
