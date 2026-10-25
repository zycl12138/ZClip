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

    /// 对协议对象使用稳定排序编码，不接受无效 JSON。
    public static func encode(_ object: Any) throws -> Data {
        guard JSONSerialization.isValidJSONObject(object) else { throw NativeFailure.invalid }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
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
        guard let signature = signed.removeValue(forKey: "signature") as? String,
              verify(try Self.encode(signed), signature: signature, publicKey: sourceKey),
              let header = envelope["header"] as? [String: Any],
              let headerText = envelope["headerBytes"] as? String,
              let headerBytes = Data(base64Encoded: headerText),
              NSDictionary(dictionary: try Self.object(headerBytes)).isEqual(to: header),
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
