import Foundation
import Darwin

/// 可替换的私有文件边界，单元测试使用内存替身。
public protocol SecretFileAccess {
    /// 读取受权限保护的文件，缺失时返回空。
    func read(_ name: String) throws -> Data?
    /// 原子创建文件，已有文件必须拒绝覆盖。
    func create(_ name: String, data: Data) throws
}

/// 应用自行管理的密钥文件，不依赖系统密钥存储或启动密码。
public final class FileSecretVault: SecretVault {
    private let files: SecretFileAccess

    /// 使用应用专属目录，目录和文件分别限定为 0700、0600。
    public init(directory: URL) {
        files = PrivateSecretFiles(directory: directory)
    }

    /// 注入内存文件替身验证格式和身份保护规则。
    public init(files: SecretFileAccess) {
        self.files = files
    }

    /// 校验文件版本和用途绑定；损坏时禁止重新生成身份。
    public func read(_ name: String) throws -> Data? {
        guard let encoded = try files.read(CryptoService.digest(Data(name.utf8))) else { return nil }
        let value = try CryptoService.object(encoded)
        guard value["version"] as? Int == 1, value["name"] as? String == name,
              let text = value["bytes"] as? String, let bytes = Data(base64Encoded: text),
              !bytes.isEmpty, bytes.count <= 32768 else { throw NativeFailure.security }
        return bytes
    }

    /// 创建独立版本化密钥文件，绝不覆盖已有设备或管理身份。
    public func insert(_ name: String, data: Data) throws {
        guard !name.isEmpty, name.utf8.count <= 128,
              !data.isEmpty, data.count <= 32768 else { throw NativeFailure.invalid }
        let encoded = try CryptoService.encode([
            "version": 1, "name": name, "bytes": data.base64EncodedString(),
        ])
        try files.create(CryptoService.digest(Data(name.utf8)), data: encoded)
    }
}

/// 使用描述符和禁止符号链接的文件操作保护本机材料。
private final class PrivateSecretFiles: SecretFileAccess {
    private let directory: URL

    /// 仅记录目录位置，初始化过程不读取任何密钥。
    init(directory: URL) { self.directory = directory }

    /// 打开并核对本机所有者和私有目录权限。
    private func openDirectory() throws -> Int32 {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw NativeFailure.storage }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0 else {
            Darwin.close(fd)
            throw NativeFailure.security
        }
        return fd
    }

    /// 只读取同所有者的常规私有文件，拒绝链接、超限和短读。
    func read(_ name: String) throws -> Data? {
        let folder = try openDirectory()
        defer { Darwin.close(folder) }
        let fd = openat(folder, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw NativeFailure.storage }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(),
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o077 == 0,
              info.st_nlink == 1, info.st_size > 0, info.st_size <= 65536 else {
            throw NativeFailure.security
        }
        var bytes = Data(count: Int(info.st_size))
        try bytes.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.read(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw NativeFailure.storage }
                offset += count
            }
        }
        return bytes
    }

    /// 完整落盘后以不覆盖链接提交，再同步目录，避免暴露半写入的密钥。
    func create(_ name: String, data: Data) throws {
        let folder = try openDirectory()
        defer { Darwin.close(folder) }
        let temporary = "." + UUID().uuidString
        let fd = openat(folder, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw NativeFailure.storage }
        defer {
            Darwin.close(fd)
            unlinkat(folder, temporary, 0)
        }
        try data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw NativeFailure.storage }
                offset += count
            }
        }
        guard fsync(fd) == 0 else { throw NativeFailure.storage }
        guard linkat(folder, temporary, folder, name, 0) == 0 else { throw NativeFailure.security }
        guard unlinkat(folder, temporary, 0) == 0, fsync(folder) == 0 else { throw NativeFailure.storage }
    }
}
