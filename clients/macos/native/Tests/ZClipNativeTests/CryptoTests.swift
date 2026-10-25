import Foundation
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

    /// 将公开向量中的十六进制文本转换为字节。
    private func hex(_ string: String) -> Data {
        let chars = Array(string)
        return Data(stride(from: 0, to: chars.count, by: 2).map {
            UInt8(String(chars[$0...($0 + 1)]), radix: 16)!
        })
    }
}
