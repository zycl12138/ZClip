import AppKit
import Darwin
import ImageIO
import UniformTypeIdentifiers

/// 主线程剪贴板适配，后台只转换已经取得的不可变图片快照。
public final class ClipboardService {
    private let emit: ([String: Any]) -> Void
    private let worker = DispatchQueue(label: "com.zclip.images", qos: .userInitiated)
    private var timer: Timer?
    private var observed: Int
    private var captured: Int
    private var written = -1
    private var writtenToken = ""
    private var generation = 0
    private var bootID: String?
    private var lastLocalTick: Int
    private var textLimit = 1024 * 1024
    private var imageLimit = 20 * 1024 * 1024
    private let marker = NSPasteboard.PasteboardType("com.zclip.origin")

    /// 建立元数据基线，正文只在核心恢复后明确请求。
    public init(emit: @escaping ([String: Any]) -> Void) {
        self.emit = emit
        observed = NSPasteboard.general.changeCount
        captured = observed
        lastLocalTick = Self.tick
    }

    /// 取得本机单调毫秒时间。
    public static var tick: Int { Int(ProcessInfo.processInfo.systemUptime * 1000) }

    /// 配置当前容量，转换后的 PNG 才计入图片限制。
    public func limits(_ capacity: [String: Any]) {
        if let text = capacity["textBytes"] as? Int, text > 0 { textLimit = text }
        if let image = capacity["imageBytes"] as? Int, image > 0 { imageLimit = image }
    }

    /// 切换监听并返回精确基线，启动快照与后续变化共用稳定读取路径。
    @discardableResult public func capture(_ enabled: Bool, captureCurrent: Bool = false) throws -> [String: Any] {
        if bootID == nil { bootID = try Self.systemBootID() }
        if (timer != nil) != enabled {
            generation += 1
            timer?.invalidate()
            timer = nil
            observed = NSPasteboard.general.changeCount
            captured = observed
            if enabled {
                let timer = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in self?.poll() }
                RunLoop.main.add(timer, forMode: .common)
                self.timer = timer
            }
        }
        let baseline: [String: Any] = ["operation": ["boot": bootID!, "count": captured]]
        if enabled && captureCurrent { read(count: captured, reason: "startup") }
        return baseline
    }

    /// 从内核读取跨进程稳定、重启后改变的启动代次，不依赖正文或墙上时间。
    private static func systemBootID() throws -> String {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { throw NativeFailure.captureIdentity }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { throw NativeFailure.captureIdentity }
        let value = String(cString: bytes)
        guard UUID(uuidString: value) != nil else { throw NativeFailure.captureIdentity }
        return value
    }

    /// 只读取变化元数据，供业务核心在最终写入前再次核对。
    public func clock() -> [String: Any] {
        let count = NSPasteboard.general.changeCount
        if count != observed {
            if count != written { lastLocalTick = Self.tick }
            observed = count
        }
        return ["tick": Self.tick, "changeCount": count, "lastLocalTick": lastLocalTick]
    }

    /// 在同一主线程操作中核对变化编号并写入真实剪贴板。
    public func write(_ content: [String: Any], expected: Int?) throws -> Bool {
        let pasteboard = NSPasteboard.general
        if let expected, pasteboard.changeCount != expected { return false }
        let item = NSPasteboardItem()
        guard let kind = content["kind"] as? String else { throw NativeFailure.invalid }
        if kind == "image" {
            guard let encoded = content["png"] as? String, let png = Data(base64Encoded: encoded),
                  png.count <= imageLimit,
                  CGImageSourceCreateWithData(png as CFData, nil) != nil,
                  item.setData(png, forType: .png) else { throw NativeFailure.invalid }
        } else {
            guard let text = content["text"] as? String, text.utf8.count <= textLimit,
                  item.setString(text, forType: .string) else { throw NativeFailure.invalid }
            if kind == "link" { _ = item.setString(text, forType: .URL) }
        }
        let token = UUID().uuidString
        guard item.setString(token, forType: marker) else { return false }
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        let success = pasteboard.writeObjects([item])
        written = pasteboard.changeCount
        observed = written
        captured = written
        writtenToken = token
        if expected == nil { lastLocalTick = Self.tick }
        return success
    }

    /// 系统文件选择器只授予用户本次明确选择的图片读取权限。
    public func selectImage(completion: @escaping (Result<[String: Any]?, Error>) -> Void) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.begin { [weak self] response in
            guard let self else { return }
            guard response == .OK, let url = panel.url else { completion(.success(nil)); return }
            let limit = self.imageLimit
            self.worker.async {
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do {
                    let source = try Data(contentsOf: url, options: [.mappedIfSafe])
                    let png = try Self.png(source, limit: limit)
                    DispatchQueue.main.async { completion(.success(["kind": "image", "png": png.base64EncodedString()])) }
                } catch {
                    DispatchQueue.main.async { completion(.failure(error)) }
                }
            }
        }
    }

    /// 变化后读取稳定快照，图片转换完成时再次核对来源没有变化。
    private func poll() {
        let pasteboard = NSPasteboard.general
        let count = pasteboard.changeCount
        guard count != captured else { return }
        _ = clock()
        captured = count
        read(count: count, reason: "change")
    }

    /// 来源标记跨进程抑制自身写入，异步图片以采集代次和变化编号共同校验。
    private func read(count: Int, reason: String) {
        let pasteboard = NSPasteboard.general
        guard pasteboard.changeCount == count, let bootID else { return }
        if pasteboard.types?.contains(marker) == true { return }
        let operation: [String: Any] = ["boot": bootID, "count": count]
        let captureGeneration = generation
        if #available(macOS 26.0, *), pasteboard.accessBehavior == .alwaysDeny {
            emit(["type": "error", "message": "剪贴板读取被拒绝，请在系统设置中允许 ZClip 访问"])
            return
        }
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        if pasteboard.types?.contains(concealed) == true { return }
        if pasteboard.types?.contains(.fileURL) == true {
            emit(["type": "error", "message": "本版不采集文件，请复制文字、链接或图片内容"])
            return
        }
        let tick = Self.tick
        if let raw = pasteboard.data(forType: .png) ?? pasteboard.data(forType: .tiff) {
            guard pasteboard.changeCount == count else { return }
            let limit = imageLimit
            worker.async { [weak self] in
                do {
                    let png = try Self.png(raw, limit: limit)
                    DispatchQueue.main.async {
                        guard let self, CaptureSnapshot.valid(generation: captureGeneration,
                            currentGeneration: self.generation, count: count,
                            currentCount: NSPasteboard.general.changeCount, enabled: self.timer != nil) else { return }
                        self.emit(["type": "clipboard", "tick": tick, "operation": operation, "reason": reason,
                            "content": ["kind": "image", "png": png.base64EncodedString()]])
                    }
                } catch {
                    DispatchQueue.main.async {
                        guard let self, CaptureSnapshot.valid(generation: captureGeneration,
                            currentGeneration: self.generation, count: count,
                            currentCount: NSPasteboard.general.changeCount, enabled: self.timer != nil) else { return }
                        self.emit(["type": "error", "message": "图片格式、尺寸或大小不符合当前限制"])
                    }
                }
            }
            return
        }
        guard let text = pasteboard.string(forType: .string) else {
            if pasteboard.changeCount == count, !(pasteboard.types?.isEmpty ?? true) {
                emit(["type": "error", "message": "这次剪贴板格式暂不支持，未创建历史"])
            }
            return
        }
        guard pasteboard.changeCount == count else { return }
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        guard text.utf8.count <= textLimit else {
            emit(["type": "error", "message": "文本超过当前大小限制，未采集"])
            return
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = URLComponents(string: trimmed)
        let isLink = ["https", "http"].contains(url?.scheme?.lowercased() ?? "") && !(url?.host?.isEmpty ?? true)
        emit(["type": "clipboard", "tick": tick, "operation": operation, "reason": reason, "content": ["kind": isLink ? "link" : "text", "text": text]])
    }

    /// 在内存中验证并转换 PNG，拒绝异常尺寸以避免解码资源失控。
    public static func png(_ data: Data, limit: Int) throws -> Data {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width <= 32768, height <= 32768,
              Double(width) * Double(height) <= 100_000_000,
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { throw NativeFailure.invalid }
        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(output, UTType.png.identifier as CFString, 1, nil) else {
            throw NativeFailure.invalid
        }
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination), output.length <= limit else { throw NativeFailure.invalid }
        return output as Data
    }
}
