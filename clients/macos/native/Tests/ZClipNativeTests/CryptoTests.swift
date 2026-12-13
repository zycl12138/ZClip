import Foundation
import Crypto
import XCTest
@testable import ZClipNative

/// 完全内存的密钥替身，不访问 Keychain 或数据库。
final class MemoryVault: SecretVault {
    var values: [String: Data] = [:]

    /// 读取测试预置材料。
    func read(_ name: String) throws -> Data? { values[name] }

    /// 模拟只允许首次保存的安全存储。
    func insert(_ name: String, data: Data) throws {
        guard values[name] == nil else { throw NativeFailure.security }
        values[name] = data
    }
}

/// 使用公开标准向量和内存身份验证真实密码实现。
final class CryptoTests: XCTestCase {
    /// 验证 RFC 8032 第一组 Ed25519 标准向量。
    func testRFC8032Signature() throws {
        let vault = MemoryVault()
        vault.values["device.sign"] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        let crypto = CryptoService(vault: vault)
        let signature = try crypto.sign(Data())
        let reference = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f" +
            "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").base64EncodedString()
        let publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").base64EncodedString()
        XCTAssertEqual(try crypto.identity()["signingKey"] as? String, publicKey)
        // CryptoKit 签名采用随机化抗旁路实现；标准向量用于验证而非要求输出逐字节相同。
        XCTAssertTrue(crypto.verify(Data(), signature: reference, publicKey: publicKey))
        XCTAssertFalse(crypto.verify(Data([1]), signature: reference, publicKey: publicKey))
        XCTAssertTrue(crypto.verify(Data(), signature: signature, publicKey: publicKey))
        XCTAssertFalse(crypto.verify(Data([1]), signature: signature, publicKey: publicKey))
    }

    /// 验证目标封装、身份绑定和密文篡改的失败阻断。
    func testEnvelopeRecipientAndTampering() throws {
        let sender = CryptoService(vault: MemoryVault())
        let receiver = CryptoService(vault: MemoryVault())
        let stranger = CryptoService(vault: MemoryVault())
        let source = try sender.identity()
        let target = try receiver.identity()
        let other = try stranger.identity()
        let header: [String: Any] = ["id": "mock-event", "targets": [target["id"] as! String],
            "source": source["id"]!, "groupId": "mock-group", "sequence": 1]
        let plaintext = Data("单元测试模拟内容".utf8)
        var envelope = try sender.seal(header: header, headerBytes: CryptoService.encode(header),
            plaintext: plaintext, recipients: [target])
        XCTAssertEqual(try receiver.open(envelope, sourceKey: source["signingKey"] as! String,
            ownId: target["id"] as! String), plaintext)
        XCTAssertThrowsError(try stranger.open(envelope, sourceKey: source["signingKey"] as! String,
            ownId: other["id"] as! String))
        envelope["body"] = Data("被篡改的测试密文".utf8).base64EncodedString()
        XCTAssertThrowsError(try receiver.open(envelope, sourceKey: source["signingKey"] as! String,
            ownId: target["id"] as! String))
    }

    /// 已存在数据缺少密钥时不得自动生成替代密钥。
    func testMissingMaterialFailsClosed() throws {
        let vault = MemoryVault()
        let crypto = CryptoService(vault: vault)
        XCTAssertThrowsError(try crypto.material("local.database", create: false))
        XCTAssertTrue(vault.values.isEmpty)
    }

    /// 同一设备多次初始化必须复用同一个 TLS 证书。
    func testCertificateStableAcrossInstances() throws {
        let vault = MemoryVault()
        let first = CryptoService(vault: vault)
        let certificate = try first.certificate()
        XCTAssertEqual(try CryptoService(vault: vault).certificate(), certificate)
    }

    /// 验证统一规范编码对真实长度十六进制 ID 按 UTF-8 字典序排序，并正确区分布尔、整数与浮点拒绝。
    func testCanonicalEncodeUsesUtf8LexicographicOrderAndRejectsFloats() throws {
        let id02 = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let id10 = "10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let id2 = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let object: [String: Any] = [
            "keys": [id2: "v2", id10: "v10", id02: "v02"],
            "flagTrue": true,
            "flagFalse": false,
            "zero": 0,
            "one": 1,
            "empty": NSNull(),
            "text": "\u{08}\u{0C}\n\r\t\u{00}\u{1F}/\"\\中文😀",
        ]
        let encoded = try CryptoService.canonicalEncode(object)
        let text = String(data: encoded, encoding: .utf8)
        XCTAssertEqual(
            text,
            "{\"empty\":null,\"flagFalse\":false,\"flagTrue\":true," +
            "\"keys\":{\"\(id02)\":\"v02\",\"\(id10)\":\"v10\",\"\(id2)\":\"v2\"}," +
            "\"one\":1,\"text\":\"\\b\\f\\n\\r\\t\\u0000\\u001f/\\\"\\\\中文😀\",\"zero\":0}"
        )
        // 从 JSONSerialization 解析出的 NSNumber 布尔与整数也必须稳定区分。
        let parsed = try CryptoService.object(encoded)
        XCTAssertEqual(try CryptoService.canonicalEncode(parsed), encoded)
        XCTAssertThrowsError(try CryptoService.canonicalEncode(["bad": 1.5]))
        XCTAssertThrowsError(try CryptoService.canonicalEncode(["bad": Double(1.0)]))
    }

    /// 验证包含 02aaa/10aaa/2aaa 与超 UInt64 长数字串设备键的跨端多目标交叉向量、旧签名兼容及篡改阻断。
    func testCrossPlatformMultiTargetVectorAndLegacySignatureCompatibility() throws {
        let id02 = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let id10 = "10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let id2 = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let sourceId = "21fe31dfa154a261626bf854046fd227"
        let sourceKey = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
        let headerBytesB64 =
            "eyJjcmVhdGVkIjoxNzAwMDAwMDAwMDAwLCJleHBpcmVzIjoxNzAwNjA0ODAwMDAwLCJncm91cElkIjoiZ3JvdXAtY3Jvc3MtdjEiLCJpZCI6ImV2dC1jcm9zcy0xIiwic2VxdWVuY2UiOjcsInNvdXJjZSI6IjIxZmUzMWRmYTE1NGEyNjE2MjZiZjg1NDA0NmZkMjI3IiwidGFyZ2V0cyI6WyIwMmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsIjEwYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiMmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiXSwidGljayI6NDIwMDAsInZlcnNpb24iOjF9"
        let expectedPlaintext = Data("{\"kind\":\"text\",\"text\":\"跨端中文/😀\"}".utf8)
        let header: [String: Any] = [
            "version": 1,
            "id": "evt-cross-1",
            "groupId": "group-cross-v1",
            "source": sourceId,
            "sequence": 7,
            "created": 1700000000000,
            "expires": 1700604800000,
            "tick": 42000,
            "targets": [id02, id10, id2],
        ]
        XCTAssertEqual(try CryptoService.canonicalEncode(header).base64EncodedString(), headerBytesB64)

        let baseEnvelope: [String: Any] = [
            "header": header,
            "headerBytes": headerBytesB64,
            "body": "ERERERERERERERERPysJCvtX5qJcdQy/gMP+X6UMdlxaO0ow0vcO+7bTrHxyxHBH/nM6bZjczpqCAGDVqgsFagw0nfHaNg==",
            "ephemeral": "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ+xnTzf3/pe20=",
            "keys": [
                id2: "IyMjIyMjIyMjIyMjkCWAl+gMpKTxVQbjVwYzcvrTmTlp0CtEu7zur78wgYz2Q+LKJbrvgggcuS0LwH2p",
                id10: "IiIiIiIiIiIiIiIi2QFtufVguRSMvsYGZVLaep3wboJJuPBEMi6rLc5YzqoOePvcYMX0D8KE6PCpKkwQ",
                id02: "ISEhISEhISEhISEhEkSkXft9GxIYF8uYAz2ukxIFfYMfv/RdSdgrofoEqwT3FWvMY+1X/fAt/rKaeY43",
            ],
        ]

        // 1. 统一规范签名与旧版 Foundation 数字排序签名均由各自精确签名字节产生且互不相同。
        let canonicalBytes = try CryptoService.canonicalEncode(baseEnvelope)
        let legacyBytes = try XCTUnwrap(CryptoService.legacyAppleEnvelopeData(baseEnvelope))
        let foundationLegacy = try JSONSerialization.data(
            withJSONObject: baseEnvelope,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        XCTAssertEqual(legacyBytes, foundationLegacy)
        XCTAssertNotEqual(canonicalBytes, legacyBytes)

        // 校验超 UInt64 长数字串设备键在真实 Foundation 中的旧排序（18446744073709551616 排在 18446744073709551615 前）。
        let u64MaxKey = "18446744073709551615aaaaaaaaaaaa"
        let u64WrapKey = "18446744073709551616aaaaaaaaaaaa"
        let longDigitEnvelope: [String: Any] = [
            "header": header,
            "headerBytes": headerBytesB64,
            "body": "AQ==",
            "ephemeral": "AQ==",
            "keys": [u64MaxKey: "m", u64WrapKey: "w"],
        ]
        let longDigitCanonical = String(data: try CryptoService.canonicalEncode(longDigitEnvelope), encoding: .utf8)!
        let longDigitLegacy = String(data: try XCTUnwrap(CryptoService.legacyAppleEnvelopeData(longDigitEnvelope)), encoding: .utf8)!
        XCTAssertLessThan(
            longDigitCanonical.range(of: "\"\(u64MaxKey)\":")!.lowerBound,
            longDigitCanonical.range(of: "\"\(u64WrapKey)\":")!.lowerBound
        )
        XCTAssertLessThan(
            longDigitLegacy.range(of: "\"\(u64WrapKey)\":")!.lowerBound,
            longDigitLegacy.range(of: "\"\(u64MaxKey)\":")!.lowerBound
        )

        var canonicalEnvelope = baseEnvelope
        canonicalEnvelope["signature"] =
            "2qc3RDAxM32FqZ2t7d8akW72bjvwLpD6dw73hOStu0VYzBYN3bNof1341aRJOSqyuymbTEHG9XSR9L0TpaVWBA=="
        var legacyEnvelope = baseEnvelope
        legacyEnvelope["signature"] =
            "SwsVxzpos8hmee0N4gX+rAgJiX3lT7bNo7KSmsn4ztdZcKulbwkBgBByl0boUaztYJCwq1NjJTyu65mMff0VDA=="

        let targets: [(String, UInt8)] = [(id2, 0x01), (id10, 0x02), (id02, 0x03)]
        for (targetId, fillByte) in targets {
            let vault = MemoryVault()
            vault.values["device.exchange"] = Data(repeating: fillByte, count: 32)
            let receiver = CryptoService(vault: vault)
            XCTAssertEqual(
                try receiver.open(canonicalEnvelope, sourceKey: sourceKey, ownId: targetId),
                expectedPlaintext
            )
            XCTAssertEqual(
                try receiver.open(legacyEnvelope, sourceKey: sourceKey, ownId: targetId),
                expectedPlaintext
            )
        }

        // 2. 新端 seal 必须生成统一规范签名，且对旧版签名输入篡改或注入额外字段必须严格阻断。
        let senderVault = MemoryVault()
        senderVault.values["device.sign"] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        let sender = CryptoService(vault: senderVault)
        let rec1Vault = MemoryVault()
        let rec2Vault = MemoryVault()
        let rec1 = CryptoService(vault: rec1Vault)
        let rec2 = CryptoService(vault: rec2Vault)
        let sealedHeader: [String: Any] = [
            "version": 1,
            "id": "evt-new-seal",
            "groupId": "group-cross-v1",
            "source": sourceId,
            "sequence": 8,
            "created": 1700000001000,
            "expires": 1700604801000,
            "tick": 43000,
            "targets": [id10, id2],
        ]
        let sealed = try sender.seal(
            header: sealedHeader,
            headerBytes: CryptoService.canonicalEncode(sealedHeader),
            plaintext: expectedPlaintext,
            recipients: [
                ["id": id2, "exchangeKey": try rec1.identity()["exchangeKey"]!],
                ["id": id10, "exchangeKey": try rec2.identity()["exchangeKey"]!],
            ]
        )
        var signedOnly = sealed
        let sealedSig = try XCTUnwrap(signedOnly.removeValue(forKey: "signature") as? String)
        XCTAssertTrue(sender.verify(try CryptoService.canonicalEncode(signedOnly), signature: sealedSig, publicKey: sourceKey))
        XCTAssertFalse(
            sender.verify(try XCTUnwrap(CryptoService.legacyAppleEnvelopeData(signedOnly)),
                          signature: sealedSig, publicKey: sourceKey)
        )
        XCTAssertEqual(try rec1.open(sealed, sourceKey: sourceKey, ownId: id2), expectedPlaintext)
        XCTAssertEqual(try rec2.open(sealed, sourceKey: sourceKey, ownId: id10), expectedPlaintext)

        let receiverVault = MemoryVault()
        receiverVault.values["device.exchange"] = Data(repeating: 0x01, count: 32)
        let receiver2 = CryptoService(vault: receiverVault)
        var tamperedLegacy = legacyEnvelope
        tamperedLegacy["body"] = Data("tampered".utf8).base64EncodedString()
        XCTAssertThrowsError(try receiver2.open(tamperedLegacy, sourceKey: sourceKey, ownId: id2))
        var injectedLegacy = legacyEnvelope
        injectedLegacy["extra"] = "unexpected"
        XCTAssertThrowsError(try receiver2.open(injectedLegacy, sourceKey: sourceKey, ownId: id2))
    }

    /// 模拟未升级的旧版 macOS `open` 路径（仅用 JSONSerialization.sortedKeys 验签），
    /// 验证多目标共享信封按单目标键投影重签后可被真实旧端完整解封，且篡改或越权目标仍被阻断。
    func testLegacyMacOSOpenDecryptsSingleKeyProjectedMultiTargetEnvelope() throws {
        let id2 = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let id10 = "10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let sender = CryptoService(vault: MemoryVault())
        let rec2 = CryptoService(vault: MemoryVault())
        let rec10 = CryptoService(vault: MemoryVault())
        let stranger = CryptoService(vault: MemoryVault())
        let source = try sender.identity()
        let sourceKey = source["signingKey"] as! String
        let plaintext = Data("{\"kind\":\"text\",\"text\":\"多目标共享载荷旧端投影验证\"}".utf8)
        let header: [String: Any] = [
            "version": 1,
            "id": "evt-legacy-project",
            "groupId": "group-legacy-v1",
            "source": source["id"]!,
            "sequence": 1,
            "created": 1700000002000,
            "expires": 1700604802000,
            "tick": 50000,
            "targets": [id10, id2],
        ]
        let shared = try sender.seal(
            header: header,
            headerBytes: CryptoService.canonicalEncode(header),
            plaintext: plaintext,
            recipients: [
                ["id": id2, "exchangeKey": try rec2.identity()["exchangeKey"]!],
                ["id": id10, "exchangeKey": try rec10.identity()["exchangeKey"]!],
            ]
        )

        /// 精确复现 main 上旧版 macOS CryptoService.open 的验签与解密逻辑。
        func oldMacOSOpen(_ envelope: [String: Any], receiver: CryptoService, ownId: String) throws -> Data {
            var signed = envelope
            guard let signature = signed.removeValue(forKey: "signature") as? String else {
                throw NativeFailure.security
            }
            let legacyEncoded = try JSONSerialization.data(
                withJSONObject: signed,
                options: [.sortedKeys, .withoutEscapingSlashes]
            )
            guard receiver.verify(legacyEncoded, signature: signature, publicKey: sourceKey),
                  let envHeader = envelope["header"] as? [String: Any],
                  let headerText = envelope["headerBytes"] as? String,
                  let headerBytes = Data(base64Encoded: headerText),
                  NSDictionary(dictionary: try CryptoService.object(headerBytes)).isEqual(to: envHeader),
                  let targets = envHeader["targets"] as? [String], targets.contains(ownId),
                  let keys = envelope["keys"] as? [String: String], let wrappedText = keys[ownId],
                  let wrapped = Data(base64Encoded: wrappedText),
                  let ephemeralText = envelope["ephemeral"] as? String,
                  let ephemeralBytes = Data(base64Encoded: ephemeralText),
                  let bodyText = envelope["body"] as? String,
                  let body = Data(base64Encoded: bodyText) else {
                throw NativeFailure.security
            }
            let own = try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: receiver.material("device.exchange", create: false)
            )
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralBytes)
            let sharedSecret = try own.sharedSecretFromKeyAgreement(with: peer)
            let wrapping = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: headerBytes,
                sharedInfo: Data(("zclip.wrap.v1." + ownId).utf8),
                outputByteCount: 32
            )
            let keyBytes = try ChaChaPoly.open(
                .init(combined: wrapped),
                using: wrapping,
                authenticating: headerBytes + Data(ownId.utf8)
            )
            guard keyBytes.count == 32 else { throw NativeFailure.security }
            return try ChaChaPoly.open(
                .init(combined: body),
                using: SymmetricKey(data: keyBytes),
                authenticating: headerBytes
            )
        }

        // 未投影的新版多目标规范信封在旧版 macOS 上因 2aaa/10aaa 排序差异确实无法通过旧验签。
        XCTAssertThrowsError(try oldMacOSOpen(shared, receiver: rec2, ownId: id2))

        // 保留原 header/headerBytes/body/ephemeral，仅投影目标自身 keys 条目并用本机私钥签名。
        let sharedKeys = shared["keys"] as! [String: String]
        for (targetId, receiver) in [(id2, rec2), (id10, rec10)] {
            var projected: [String: Any] = [
                "header": shared["header"]!,
                "headerBytes": shared["headerBytes"]!,
                "body": shared["body"]!,
                "ephemeral": shared["ephemeral"]!,
                "keys": [targetId: sharedKeys[targetId]!],
            ]
            projected["signature"] = try sender.sign(CryptoService.canonicalEncode(projected))
            XCTAssertEqual(try oldMacOSOpen(projected, receiver: receiver, ownId: targetId), plaintext)
            XCTAssertEqual(try receiver.open(projected, sourceKey: sourceKey, ownId: targetId), plaintext)

            // 非目标设备或篡改内容在旧端与新端均必须严格阻断。
            XCTAssertThrowsError(
                try oldMacOSOpen(projected, receiver: stranger, ownId: try stranger.identity()["id"] as! String)
            )
            var tampered = projected
            tampered["body"] = Data("tampered".utf8).base64EncodedString()
            XCTAssertThrowsError(try oldMacOSOpen(tampered, receiver: receiver, ownId: targetId))
        }
    }

    /// 将公开向量中的十六进制文本转换为字节。
    private func hex(_ string: String) -> Data {
        let chars = Array(string)
        return Data(stride(from: 0, to: chars.count, by: 2).map {
            UInt8(String(chars[$0...($0 + 1)]), radix: 16)!
        })
    }
}
