import Foundation
import Network
import Security
import Crypto
import CZClipTLS

/// 有界的长度前缀解码器，支持任意 TCP 分片。
public struct FrameDecoder {
    /// 图片经 JSON 和密文编码后的最大帧大小。
    public static let maximum = 48 * 1024 * 1024
    private var buffer = Data()

    /// 创建空解码器。
    public init() {}

    /// 追加最多一个接收块，提取完整帧并拒绝超限长度。
    public mutating func append(_ data: Data) throws -> [Data] {
        guard data.count <= 65536, buffer.count + data.count <= Self.maximum + 65540 else {
            throw NativeFailure.invalid
        }
        buffer.append(data)
        var frames: [Data] = []
        while buffer.count >= 4 {
            let length = buffer.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            guard length > 0, length <= Self.maximum else { throw NativeFailure.invalid }
            if buffer.count < length + 4 { break }
            frames.append(Data(buffer.dropFirst(4).prefix(length)))
            buffer.removeFirst(length + 4)
        }
        return frames
    }

    /// 为有效消息添加网络字节序长度前缀。
    public static func encode(_ data: Data) throws -> Data {
        guard !data.isEmpty, data.count <= maximum else { throw NativeFailure.invalid }
        var length = UInt32(data.count).bigEndian
        return withUnsafeBytes(of: &length) { Data($0) } + data
    }
}

/// 单个连接的受控接收状态。
private final class NetworkSession {
    let connection: NWConnection
    let candidate: String?
    var decoder = FrameDecoder()
    var ready = false
    var pin = ""

    /// 创建连接状态，候选仅用于网络失败重试。
    init(_ connection: NWConnection, candidate: String?) {
        self.connection = connection
        self.candidate = candidate
    }
}

/// 可替换的监听句柄边界，生产包装 NWListener，单元测试使用纯内存替身。
protocol NetworkListenerHandle: AnyObject {
    /// 新连接到达回调。
    var onNewConnection: ((NWConnection) -> Void)? { get set }
    /// 监听状态变更回调。
    var onStateUpdate: ((NWListener.State) -> Void)? { get set }
    /// 更新 Bonjour 发现服务声明。
    func setService(_ service: NWListener.Service?)
    /// 在指定串行队列启动监听。
    func start(queue: DispatchQueue)
    /// 停止监听并释放底层句柄。
    func cancel()
}

/// 真实 NWListener 的薄封装。
private final class SystemNetworkListener: NetworkListenerHandle {
    private let raw: NWListener

    /// 使用给定参数创建系统监听句柄。
    init(parameters: NWParameters) throws {
        self.raw = try NWListener(using: parameters)
    }

    /// 新连接到达回调。
    var onNewConnection: ((NWConnection) -> Void)? {
        get { raw.newConnectionHandler }
        set { raw.newConnectionHandler = newValue }
    }

    /// 监听状态变更回调。
    var onStateUpdate: ((NWListener.State) -> Void)? {
        get { raw.stateUpdateHandler }
        set { raw.stateUpdateHandler = newValue }
    }

    /// 更新 Bonjour 发现服务声明。
    func setService(_ service: NWListener.Service?) { raw.service = service }

    /// 在指定串行队列启动监听。
    func start(queue: DispatchQueue) { raw.start(queue: queue) }

    /// 停止监听并释放底层句柄。
    func cancel() { raw.cancel() }
}

/// 可替换的浏览句柄边界，生产包装 NWBrowser，单元测试使用纯内存替身。
protocol NetworkBrowserHandle: AnyObject {
    /// 发现候选集合变化回调。
    var onBrowseResults: ((Set<NWBrowser.Result>) -> Void)? { get set }
    /// 浏览状态变更回调。
    var onStateUpdate: ((NWBrowser.State) -> Void)? { get set }
    /// 在指定串行队列启动浏览。
    func start(queue: DispatchQueue)
    /// 停止浏览并释放底层句柄。
    func cancel()
}

/// 真实 NWBrowser 的薄封装。
private final class SystemNetworkBrowser: NetworkBrowserHandle {
    private let raw: NWBrowser

    /// 创建 `_zclip._tcp` Bonjour 浏览器。
    init() {
        self.raw = NWBrowser(for: .bonjourWithTXTRecord(type: "_zclip._tcp", domain: nil), using: .tcp)
    }

    /// 发现候选集合变化回调。
    var onBrowseResults: ((Set<NWBrowser.Result>) -> Void)? {
        get {
            guard let handler = raw.browseResultsChangedHandler else { return nil }
            return { results in handler(results, []) }
        }
        set {
            if let newValue {
                raw.browseResultsChangedHandler = { results, _ in newValue(results) }
            } else {
                raw.browseResultsChangedHandler = nil
            }
        }
    }

    /// 浏览状态变更回调。
    var onStateUpdate: ((NWBrowser.State) -> Void)? {
        get { raw.stateUpdateHandler }
        set { raw.stateUpdateHandler = newValue }
    }

    /// 在指定串行队列启动浏览。
    func start(queue: DispatchQueue) { raw.start(queue: queue) }

    /// 停止浏览并释放底层句柄。
    func cancel() { raw.cancel() }
}

/// Bonjour 发现、严格身份绑定 TLS 和有限退避连接。
public final class NetworkService {
    private let queue = DispatchQueue(label: "com.zclip.network")
    private let crypto: CryptoService
    private let emit: ([String: Any]) -> Void
    private let makeListener: (NWParameters) throws -> NetworkListenerHandle
    private let makeBrowser: () -> NetworkBrowserHandle
    private let retryDelay: (Int) -> TimeInterval
    private var configuration: [String: Any] = [:]
    private var listener: NetworkListenerHandle?
    private var browser: NetworkBrowserHandle?
    private var listenerRetryWork: DispatchWorkItem?
    private var browserRetryWork: DispatchWorkItem?
    private var listenerRetryAttempt = 0
    private var browserRetryAttempt = 0
    private var candidates: [String: NWBrowser.Result] = [:]
    private var sessions: [String: NetworkSession] = [:]
    private var pending: Set<String> = []
    private var blocked: Set<String> = []
    private var attempts: [String: Int] = [:]
    private var identity: SecIdentity?

    /// 注入本机密码能力及不含业务明文的事件出口。
    public convenience init(crypto: CryptoService, emit: @escaping ([String: Any]) -> Void) {
        self.init(
            crypto: crypto,
            emit: emit,
            makeListener: { try SystemNetworkListener(parameters: $0) },
            makeBrowser: { SystemNetworkBrowser() },
            retryDelay: { attempt in min(pow(2.0, Double(min(attempt, 4))) * 2.0, 30.0) }
        )
    }

    /// 内部指定构造，允许无网络单元测试注入纯内存监听与浏览替身。
    init(
        crypto: CryptoService,
        emit: @escaping ([String: Any]) -> Void,
        makeListener: @escaping (NWParameters) throws -> NetworkListenerHandle,
        makeBrowser: @escaping () -> NetworkBrowserHandle,
        retryDelay: @escaping (Int) -> TimeInterval
    ) {
        self.crypto = crypto
        self.emit = emit
        self.makeListener = makeListener
        self.makeBrowser = makeBrowser
        self.retryDelay = retryDelay
    }

    /// 更新可信成员及限时配对状态；已建立连接不因普通设置更新被重建。
    public func configure(_ value: [String: Any]) throws {
        try queue.sync {
            configuration = value
            // 本机独立使用不启动网络，避免首次启动就触发局域网权限。
            if value["discover"] as? Bool != true {
                cancelRecoveryTimers()
                browser?.cancel()
                listener?.cancel()
                browser = nil
                listener = nil
                return
            }
            if identity == nil { identity = try crypto.tlsIdentity() }
            if listener == nil { try startListener() }
            if browser == nil { startBrowser() }
            updateAdvertisement()
            let allowed = allowedPins
            for (id, session) in sessions where session.ready && !allowed.contains(session.pin) {
                if !pairingAllowed && configuration["groupId"] is String { close(id, retry: false) }
            }
        }
    }

    /// 为指定候选启动连接，配对信任只限制在本次操作。
    public func connect(_ candidate: String, pairing: Bool) throws {
        try queue.sync { try connectLocked(candidate, pairing: pairing) }
    }

    /// 按消息边界顺序发送，底层分成有界块交给系统背压处理。
    public func send(_ id: String, message: [String: Any]) throws {
        try queue.sync {
            guard let session = sessions[id], session.ready else { throw NativeFailure.network }
            let frame = try FrameDecoder.encode(CryptoService.encode(message))
            for start in stride(from: 0, to: frame.count, by: 65536) {
                let chunk = frame.subdata(in: start..<min(start + 65536, frame.count))
                session.connection.send(content: chunk, completion: .contentProcessed { [weak self] error in
                    if error != nil { self?.queue.async { self?.close(id, retry: true) } }
                })
            }
        }
    }

    /// 从实际 TLS 会话导出秘密并绑定双方已签名握手资料。
    public func pairingCode(_ id: String, transcript: Data) throws -> String {
        try queue.sync {
            guard let session = sessions[id], session.ready,
                  let metadata = session.connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
                throw NativeFailure.security
            }
            guard let secret = ZClipCopyTLSExporter(metadata.securityProtocolMetadata) else {
                throw NativeFailure.security
            }
            let digest = CryptoService.digest((secret as Data) + transcript).prefix(12).uppercased()
            let chars = Array(digest)
            return stride(from: 0, to: chars.count, by: 4).map {
                String(chars[$0..<min($0 + 4, chars.count)])
            }.joined(separator: " ")
        }
    }

    /// 显式关闭指定连接，不触发安全失败的自动重试。
    public func disconnect(_ id: String) {
        queue.sync { close(id, retry: false) }
    }

    /// 关闭网络服务，不改动本机历史和有效授权。
    public func stop() {
        queue.sync {
            configuration = [:]
            cancelRecoveryTimers()
            browser?.cancel()
            listener?.cancel()
            browser = nil
            listener = nil
            for id in Array(sessions.keys) { close(id, retry: false) }
            pending.removeAll()
        }
    }

    /// 取消未触发的异步监听与浏览恢复任务并重置退避计数，防止停用后残留定时回调。
    private func cancelRecoveryTimers() {
        listenerRetryWork?.cancel()
        listenerRetryWork = nil
        browserRetryWork?.cancel()
        browserRetryWork = nil
        listenerRetryAttempt = 0
        browserRetryAttempt = 0
    }

    /// 当前管理批准的证书绑定集合。
    private var allowedPins: Set<String> {
        let denied = Set(configuration["blocked"] as? [String] ?? [])
        return Set((configuration["members"] as? [[String: Any]] ?? [])
            .filter { !denied.contains($0["id"] as? String ?? "") }
            .compactMap { $0["tlsPin"] as? String })
    }

    /// 当前显式配对窗口是否有效。
    private var pairingAllowed: Bool {
        let until = (configuration["pairUntil"] as? NSNumber)?.doubleValue ?? 0
        return until > Date().timeIntervalSince1970 * 1000
    }

    /// 创建 TLS 1.3 参数；常规连接只接受已授权证书。
    private func parameters(pairing: Bool, listener: Bool = false) throws -> NWParameters {
        guard let identity, let local = sec_identity_create(identity) else { throw NativeFailure.security }
        let options = NWProtocolTLS.Options()
        let security = options.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(security, .TLSv13)
        sec_protocol_options_set_local_identity(security, local)
        sec_protocol_options_set_peer_authentication_required(security, true)
        sec_protocol_options_set_verify_block(security, { [weak self] _, trust, complete in
            guard let self else { complete(false); return }
            let reference = sec_trust_copy_ref(trust).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(reference) as? [SecCertificate],
                  let certificate = chain.first else { complete(false); return }
            let pin = CryptoService.digest(SecCertificateCopyData(certificate) as Data)
            // 未知证书只能进入显式限时配对；业务层仍拒绝所有未授权内容。
            let allowUnknown = listener ? self.pairingAllowed : pairing
            complete(self.allowedPins.contains(pin) || allowUnknown)
        }, queue)
        let parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        parameters.includePeerToPeer = false
        return parameters
    }

    /// 发布本机可发现服务，入组前也允许作为配对发起方浏览。
    private func startListener() throws {
        listenerRetryWork?.cancel()
        listenerRetryWork = nil
        // 先构建 TLS 参数，密钥与身份错误仍抛出 NativeFailure.security 严格阻断。
        let params = try parameters(pairing: false, listener: true)
        let server: NetworkListenerHandle
        do {
            server = try makeListener(params)
        } catch let failure as NativeFailure {
            throw failure
        } catch let error as NWError {
            // 仅将非 TLS 的底层监听失败映射为 NativeFailure.network，避免误归类为安全阻断。
            if case .tls = error { throw NativeFailure.security }
            throw NativeFailure.network
        } catch {
            throw NativeFailure.network
        }
        server.onNewConnection = { [weak self] connection in
            guard let self, self.sessions.count < 16 else { connection.cancel(); return }
            self.accept(connection, candidate: nil)
        }
        server.onStateUpdate = { [weak self, weak server] state in
            guard let self, let server, self.listener === server else { return }
            switch state {
            case .ready:
                self.listenerRetryAttempt = 0
                self.listenerRetryWork?.cancel()
                self.listenerRetryWork = nil
            case .waiting:
                self.emit(["type": "error", "message": "局域网监听等待权限或网络"])
            case .failed(let error):
                server.cancel()
                self.listener = nil
                if case .tls = error {
                    self.emit(["type": "error", "message": "局域网安全监听失败，请检查本机证书"])
                } else {
                    self.emit(["type": "error", "message": "局域网监听失败，请检查网络与权限"])
                    self.scheduleListenerRecovery()
                }
            case .cancelled:
                self.listener = nil
            default:
                break
            }
        }
        listener = server
        updateAdvertisement()
        server.start(queue: queue)
    }

    /// 在监听异步失败后按有界退避重新尝试启动监听，确保网络恢复后无需重启应用。
    private func scheduleListenerRecovery() {
        guard configuration["discover"] as? Bool == true,
              listener == nil,
              listenerRetryWork == nil else { return }
        let delay = retryDelay(listenerRetryAttempt)
        listenerRetryAttempt = min(listenerRetryAttempt + 1, 5)
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.listenerRetryWork = nil
            guard self.configuration["discover"] as? Bool == true,
                  self.listener == nil else { return }
            do {
                try self.startListener()
            } catch NativeFailure.network {
                self.scheduleListenerRecovery()
            } catch {
                self.emit(["type": "error", "message": "局域网安全监听不可用，请检查本机密钥"])
            }
        }
        listenerRetryWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    /// 只发布必要发现资料，不包含内容、密钥或配对秘密。
    private func updateAdvertisement() {
        let own = configuration["identity"] as? [String: Any] ?? [:]
        guard let id = own["id"] as? String else { return }
        let text = NWTXTRecord(["id": id, "name": own["name"] as? String ?? "Mac",
            "pair": pairingAllowed ? "1" : "0", "version": "1"])
        listener?.setService(NWListener.Service(name: id, type: "_zclip._tcp", txtRecord: text))
    }

    /// 浏览 Bonjour，发现数据只作为连接候选。
    private func startBrowser() {
        browserRetryWork?.cancel()
        browserRetryWork = nil
        let browser = makeBrowser()
        browser.onBrowseResults = { [weak self, weak browser] results in
            guard let self, let browser, self.browser === browser else { return }
            let own = (self.configuration["identity"] as? [String: Any])?["id"] as? String
            var next: [String: NWBrowser.Result] = [:]
            for result in results {
                guard case let .service(name, _, _, _) = result.endpoint, name != own else { continue }
                let candidate = name
                next[candidate] = result
                var values: [String: Any] = ["type": "candidate", "id": candidate, "deviceId": name,
                    "name": "局域网 Mac", "pairing": false]
                if case let .bonjour(record) = result.metadata {
                    values["name"] = record["name"] ?? "局域网 Mac"
                    values["pairing"] = record["pair"] == "1"
                }
                self.emit(values)
            }
            for id in self.candidates.keys where next[id] == nil {
                self.emit(["type": "candidateRemoved", "id": id])
            }
            self.candidates = next
        }
        browser.onStateUpdate = { [weak self, weak browser] state in
            guard let self, let browser, self.browser === browser else { return }
            switch state {
            case .ready:
                self.browserRetryAttempt = 0
                self.browserRetryWork?.cancel()
                self.browserRetryWork = nil
            case .waiting:
                self.emit(["type": "error", "message": "局域网发现等待权限，请在系统设置中允许"])
            case .failed:
                browser.cancel()
                self.browser = nil
                for id in self.candidates.keys {
                    self.emit(["type": "candidateRemoved", "id": id])
                }
                self.candidates.removeAll()
                self.emit(["type": "error", "message": "无法发现局域网设备，请检查网络与权限"])
                self.scheduleBrowserRecovery()
            case .cancelled:
                self.browser = nil
            default:
                break
            }
        }
        self.browser = browser
        browser.start(queue: queue)
    }

    /// 在 Bonjour 浏览异步失败后按有界退避重建浏览器，支持网络恢复后重新发现设备。
    private func scheduleBrowserRecovery() {
        guard configuration["discover"] as? Bool == true,
              browser == nil,
              browserRetryWork == nil else { return }
        let delay = retryDelay(browserRetryAttempt)
        browserRetryAttempt = min(browserRetryAttempt + 1, 5)
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.browserRetryWork = nil
            guard self.configuration["discover"] as? Bool == true,
                  self.browser == nil else { return }
            self.startBrowser()
        }
        browserRetryWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    /// 在串行队列启动候选连接，避免重复连接尝试。
    private func connectLocked(_ candidate: String, pairing: Bool) throws {
        guard !blocked.contains(candidate), !pending.contains(candidate),
              !sessions.values.contains(where: { $0.candidate == candidate }),
              let result = candidates[candidate] else { return }
        pending.insert(candidate)
        let connection = NWConnection(to: result.endpoint, using: try parameters(pairing: pairing))
        accept(connection, candidate: candidate)
    }

    /// 管理连接准备、超时及有界接收。
    private func accept(_ connection: NWConnection, candidate: String?) {
        let id = UUID().uuidString
        let session = NetworkSession(connection, candidate: candidate)
        sessions[id] = session
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, self.sessions[id] != nil else { return }
            switch state {
            case .ready:
                guard let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
                    self.close(id, retry: false); return
                }
                sec_protocol_metadata_access_peer_certificate_chain(metadata.securityProtocolMetadata) { certificate in
                    if session.pin.isEmpty {
                        let reference = sec_certificate_copy_ref(certificate).takeRetainedValue()
                        session.pin = CryptoService.digest(SecCertificateCopyData(reference) as Data)
                    }
                }
                guard !session.pin.isEmpty else { self.close(id, retry: false); return }
                session.ready = true
                if let candidate { self.pending.remove(candidate); self.attempts[candidate] = 0 }
                self.emit(["type": "connected", "id": id, "pin": session.pin])
                self.receive(id)
            case .failed(let error):
                if case .tls = error, let candidate {
                    self.blocked.insert(candidate)
                    self.emit(["type": "error", "message": "设备证书校验失败，已阻断连接；请核对设备授权"])
                    self.close(id, retry: false)
                } else { self.close(id, retry: true) }
            case .cancelled:
                self.close(id, retry: false)
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 5) { [weak self] in
            if self?.sessions[id]?.ready == false { self?.close(id, retry: true) }
        }
    }

    /// 递归读取有限大小的流块，协议错误立即断开。
    private func receive(_ id: String) {
        guard let session = sessions[id] else { return }
        session.connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, done, error in
            guard let self, self.sessions[id] != nil else { return }
            do {
                if let data {
                    for frame in try session.decoder.append(data) {
                        self.emit(["type": "message", "id": id, "message": try CryptoService.object(frame)])
                    }
                }
                if done || error != nil { self.close(id, retry: true) } else { self.receive(id) }
            } catch {
                if let candidate = session.candidate { self.blocked.insert(candidate) }
                self.emit(["type": "error", "message": "收到无效或超限消息，连接已阻断"])
                self.close(id, retry: false)
            }
        }
    }

    /// 清理连接，并仅为仍有效的已配对目标安排网络重试。
    private func close(_ id: String, retry: Bool) {
        guard let session = sessions.removeValue(forKey: id) else { return }
        session.connection.cancel()
        emit(["type": "disconnected", "id": id])
        guard let candidate = session.candidate else { return }
        pending.remove(candidate)
        guard retry, !blocked.contains(candidate), configuration["enabled"] as? Bool == true else { return }
        let members = configuration["members"] as? [[String: Any]] ?? []
        guard members.contains(where: { $0["id"] as? String == candidate }) else { return }
        let attempt = min(attempts[candidate, default: 0], 5)
        attempts[candidate] = attempt + 1
        let delay = min(pow(2, Double(attempt)), 30) * Double.random(in: 0.8...1.2)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            try? self?.connectLocked(candidate, pairing: false)
        }
    }
}
