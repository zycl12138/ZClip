import Foundation
import XCTest
import Security
@testable import ZClipNative

/// 全内存模拟文件，禁止测试访问本机密钥或数据库。
final class MemorySecretFiles: SecretFileAccess {
    var values: [String: Data] = [:]

    /// 返回模拟文件字节。
    func read(_ name: String) throws -> Data? { values[name] }

    /// 模拟不覆盖的原子创建。
    func create(_ name: String, data: Data) throws {
        guard values[name] == nil else { throw NativeFailure.security }
        values[name] = data
    }
}

/// 覆盖应用密钥文件的版本、用途和不可覆盖边界。
final class FileVaultTests: XCTestCase {
    /// 重新装配保管器后仍读取相同设备身份。
    func testOwnVaultSurvivesReassembly() throws {
        let files = MemorySecretFiles()
        let first = CryptoService(vault: FileSecretVault(files: files))
        let identity = try first.identity()
        let second = CryptoService(vault: FileSecretVault(files: files))
        XCTAssertEqual(try second.identity()["id"] as? String, identity["id"] as? String)
        XCTAssertEqual(try second.identity()["tlsPin"] as? String, identity["tlsPin"] as? String)
        XCTAssertThrowsError(try FileSecretVault(files: files).insert("device.sign", data: Data([1])))
    }

    /// 调换文件或破坏版本时阻断，不生成替代密钥。
    func testWrongPurposeOrVersionFailsClosed() throws {
        let files = MemorySecretFiles()
        let vault = FileSecretVault(files: files)
        try vault.insert("device.sign", data: Data(repeating: 7, count: 32))
        let name = CryptoService.digest(Data("device.sign".utf8))
        files.values[name] = try CryptoService.encode(["version": 2, "name": "device.sign", "bytes": "AQ=="])
        XCTAssertThrowsError(try vault.read("device.sign"))
        files.values[name] = try CryptoService.encode(["version": 1, "name": "another.key", "bytes": "AQ=="])
        XCTAssertThrowsError(try vault.read("device.sign"))
        XCTAssertEqual(files.values.count, 1)
    }

    /// TLS 身份仅由内存证书与私钥组装，保管器外没有持久化操作。
    func testTLSIdentityWorksWithoutSystemKeyStorage() throws {
        let files = MemorySecretFiles()
        let crypto = CryptoService(vault: FileSecretVault(files: files))
        let expected = try crypto.certificate()
        let identity = try crypto.tlsIdentity()
        var certificate: SecCertificate?
        XCTAssertEqual(SecIdentityCopyCertificate(identity, &certificate), errSecSuccess)
        XCTAssertEqual(SecCertificateCopyData(certificate!) as Data, expected)
    }
}
