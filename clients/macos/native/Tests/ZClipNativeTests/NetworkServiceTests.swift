import Foundation
import Network
import XCTest
@testable import ZClipNative

/// 纯内存监听句柄替身，不创建真实套接字或触发本地网络权限。
private final class FakeListenerHandle: NetworkListenerHandle {
    var onNewConnection: ((NWConnection) -> Void)?
    var onStateUpdate: ((NWListener.State) -> Void)?
    var service: NWListener.Service?
    var startedQueue: DispatchQueue?
    var cancelled = false

    /// 记录模拟 Bonjour 服务声明。
    func setService(_ service: NWListener.Service?) { self.service = service }

    /// 记录启动队列，不访问真实网络。
    func start(queue: DispatchQueue) { startedQueue = queue }

    /// 标记监听已取消。
    func cancel() { cancelled = true }

    /// 在监听工作队列上模拟异步状态变更。
    func transition(to state: NWListener.State) {
        guard let queue = startedQueue else { return }
        queue.async { [weak self] in
            self?.onStateUpdate?(state)
        }
    }
}

/// 纯内存浏览句柄替身，不访问真实 Bonjour 服务。
private final class FakeBrowserHandle: NetworkBrowserHandle {
    var onBrowseResults: ((Set<NWBrowser.Result>) -> Void)?
    var onStateUpdate: ((NWBrowser.State) -> Void)?
    var startedQueue: DispatchQueue?
    var cancelled = false

    /// 记录启动队列，不访问真实网络。
    func start(queue: DispatchQueue) { startedQueue = queue }

    /// 标记浏览已取消。
    func cancel() { cancelled = true }

    /// 在浏览工作队列上模拟异步状态变更。
    func transition(to state: NWBrowser.State) {
        guard let queue = startedQueue else { return }
        queue.async { [weak self] in
            self?.onStateUpdate?(state)
        }
    }
}

/// 验证 macOS NetworkService 监听错误映射、安全错误阻断及异步失败恢复（全程无网络）。
final class NetworkServiceTests: XCTestCase {
    /// 构建可正常生成内存 TLS 身份的密码服务。
    private func makeReadyCrypto() throws -> CryptoService {
        let crypto = CryptoService(vault: MemoryVault())
        _ = try crypto.identity()
        return crypto
    }

    /// 监听创建遇到非 TLS 网络错误时必须映射为 NativeFailure.network，恢复后可重配成功。
    func testListenerPosixErrorMapsToNetworkFailureAndRecoversOnReconfigure() throws {
        let crypto = try makeReadyCrypto()
        let identity = try crypto.identity()
        var shouldFail = true
        var createdListeners: [FakeListenerHandle] = []
        var createdBrowsers: [FakeBrowserHandle] = []
        let service = NetworkService(
            crypto: crypto,
            emit: { _ in },
            makeListener: { _ in
                if shouldFail { throw NWError.posix(.EPERM) }
                let handle = FakeListenerHandle()
                createdListeners.append(handle)
                return handle
            },
            makeBrowser: {
                let handle = FakeBrowserHandle()
                createdBrowsers.append(handle)
                return handle
            },
            retryDelay: { _ in 0.02 }
        )
        defer { service.stop() }

        let config: [String: Any] = ["discover": true, "enabled": true, "identity": identity]
        XCTAssertThrowsError(try service.configure(config)) { error in
            guard case NativeFailure.network = error else {
                XCTFail("期望 NativeFailure.network，实际收到：\(error)")
                return
            }
        }
        XCTAssertTrue(createdListeners.isEmpty)
        XCTAssertTrue(createdBrowsers.isEmpty)

        // 网络恢复后再次 configure 应立即成功启动监听与浏览。
        shouldFail = false
        XCTAssertNoThrow(try service.configure(config))
        XCTAssertEqual(createdListeners.count, 1)
        XCTAssertEqual(createdBrowsers.count, 1)
    }

    /// 监听 TLS 错误或本机 TLS 密钥缺失必须保持 NativeFailure.security 严格阻断。
    func testTlsIdentityAndTlsListenerErrorsRemainSecurityFailures() throws {
        // 1. 缺失本机 tls.key 时，crypto.tlsIdentity() 必须抛出 NativeFailure.security。
        let brokenCrypto = CryptoService(vault: MemoryVault())
        let brokenService = NetworkService(
            crypto: brokenCrypto,
            emit: { _ in },
            makeListener: { _ in FakeListenerHandle() },
            makeBrowser: { FakeBrowserHandle() },
            retryDelay: { _ in 0.02 }
        )
        defer { brokenService.stop() }
        XCTAssertThrowsError(try brokenService.configure(["discover": true, "enabled": true])) { error in
            guard case NativeFailure.security = error else {
                XCTFail("期望 NativeFailure.security，实际收到：\(error)")
                return
            }
        }

        // 2. 监听创建抛出 NWError.tls 时不得降级为 network。
        let readyCrypto = try makeReadyCrypto()
        let tlsFailService = NetworkService(
            crypto: readyCrypto,
            emit: { _ in },
            makeListener: { _ in throw NWError.tls(errSecAuthFailed) },
            makeBrowser: { FakeBrowserHandle() },
            retryDelay: { _ in 0.02 }
        )
        defer { tlsFailService.stop() }
        XCTAssertThrowsError(try tlsFailService.configure(["discover": true, "enabled": true])) { error in
            guard case NativeFailure.security = error else {
                XCTFail("期望 NativeFailure.security，实际收到：\(error)")
                return
            }
        }
    }

    /// 异步监听与浏览进入 .failed 后清理失效句柄并自动恢复，停用时取消挂起恢复任务。
    func testAsyncFailedListenerAndBrowserRecoverAutomaticallyAndStopCancelsRetries() throws {
        let crypto = try makeReadyCrypto()
        let identity = try crypto.identity()
        let lock = NSLock()
        var events: [[String: Any]] = []
        var listeners: [FakeListenerHandle] = []
        var browsers: [FakeBrowserHandle] = []
        let recoveredListener = expectation(description: "监听异步失败后自动重建")
        let recoveredBrowser = expectation(description: "浏览异步失败后自动重建")
        let service = NetworkService(
            crypto: crypto,
            emit: { event in
                lock.lock()
                events.append(event)
                lock.unlock()
            },
            makeListener: { _ in
                let handle = FakeListenerHandle()
                lock.lock()
                listeners.append(handle)
                let count = listeners.count
                lock.unlock()
                if count == 2 { recoveredListener.fulfill() }
                return handle
            },
            makeBrowser: {
                let handle = FakeBrowserHandle()
                lock.lock()
                browsers.append(handle)
                let count = browsers.count
                lock.unlock()
                if count == 2 { recoveredBrowser.fulfill() }
                return handle
            },
            retryDelay: { _ in 0.02 }
        )

        try service.configure(["discover": true, "enabled": true, "identity": identity])
        XCTAssertEqual(listeners.count, 1)
        XCTAssertEqual(browsers.count, 1)

        // 触发监听与浏览异步 .failed，旧句柄取消并自动重建新句柄。
        let firstListener = listeners[0]
        let firstBrowser = browsers[0]
        firstListener.transition(to: .failed(.posix(.ENETDOWN)))
        firstBrowser.transition(to: .failed(.posix(.ENETDOWN)))
        wait(for: [recoveredListener, recoveredBrowser], timeout: 1.0)

        XCTAssertTrue(firstListener.cancelled)
        XCTAssertTrue(firstBrowser.cancelled)
        XCTAssertEqual(listeners.count, 2)
        XCTAssertEqual(browsers.count, 2)

        // 旧监听的迟到回调不能覆盖已恢复的新监听。
        firstListener.transition(to: .failed(.posix(.ENETDOWN)))
        let secondListener = listeners[1]
        secondListener.transition(to: .ready)

        // 关闭发现或停止服务后取消全部句柄与待触发恢复，不再创建额外监听。
        try service.configure(["discover": false, "enabled": true, "identity": identity])
        XCTAssertTrue(secondListener.cancelled)
        service.stop()
        lock.lock()
        let finalListenerCount = listeners.count
        let errorEvents = events.filter { $0["type"] as? String == "error" }
        lock.unlock()
        XCTAssertEqual(finalListenerCount, 2)
        XCTAssertGreaterThanOrEqual(errorEvents.count, 2)
    }
}
