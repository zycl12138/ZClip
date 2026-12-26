// ZClipShareExtension.swift
// ZClip v2 iOS Share Extension 极简低内存薄壳模板。
//
// 设计原则：
// 1. iOS Share Extension 具有严格内存上限（通常约 120 MB），严禁在扩展内启动 WebView、
//    后台轮询或长连接同步引擎；
// 2. 同时支持 `UTType.url`（Safari/浏览器分享链接）与 `UTType.plainText`（纯文本），
//    兼容 `URL` / `NSURL` / `Data` / `String` 等系统回调类型；
// 3. 使用 `hasProcessedShare` 防重入标记杜绝 `viewDidAppear` 多次触发重复入队；
// 4. 所有 SQLite 与密码学 I/O 统一在 `DispatchQueue.global(qos: .userInitiated)` 后台队列执行，
//    彻底消除主线程卡顿与 Watchdog 强杀风险，完成后切回主线程结束扩展；
// 5. 每次调用 C ABI 后在 `defer` 中立即调用 `zclip_string_free` 释放 Rust 分配的 JSON 字符串。

import Foundation
import UniformTypeIdentifiers
import UIKit

/// 分享入队 JSON 响应信封模型。
private struct ZClipShareResponse: Decodable {
    /// 入队结果数据体。
    struct Payload: Decodable {
        /// 新生成的十六进制事件标识。
        let event_id_hex: String
        /// 已入队的待发对端设备数量。
        let queued_targets: Int
    }

    /// 是否入队成功。
    let ok: Bool
    /// 成功数据体。
    let data: Payload?
    /// 脱敏后的中文错误信息。
    let error: String?
}

/// 解析后的待入队分享内容类别。
private enum SharedContent {
    /// 浏览器或应用分享的链接（调用 `zclip_share_enqueue_link_json`）。
    case link(String)
    /// 普通纯文本内容（调用 `zclip_share_enqueue_text_json`）。
    case text(String)
}

/// ZClip iOS Share Extension 主视图控制器（无额外界面负担的纯桥接薄壳）。
final class ZClipShareExtensionViewController: UIViewController {
    /// 与 iOS 主应用共享的 App Group 标识符（打包前需替换为实际 Apple Developer Team 组名）。
    private static let appGroupIdentifier = "group.dev.zclip.shared"

    /// 共享容器内的 ZClip 数据子目录名（主应用与分享扩展必须指向同一目录）。
    private static let sharedSubdirectory = "zclip_data"

    /// 防重入标记：确保整个扩展生命周期仅处理一次分享载荷，杜绝 `viewDidAppear` 重复入队。
    private var hasProcessedShare = false

    /// 在视图显示后触发单次分享提取与后台加密入队。
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !hasProcessedShare else { return }
        hasProcessedShare = true
        handleIncomingShareItem()
    }

    /// 提取系统分享上下文中的首条链接（`UTType.url`）或纯文本（`UTType.plainText`）载荷并入队。
    private func handleIncomingShareItem() {
        guard let inputItems = extensionContext?.inputItems as? [NSExtensionItem] else {
            finishOnMainWithError(message: "未收到可分享内容")
            return
        }

        let urlType = UTType.url.identifier
        let plainTextType = UTType.plainText.identifier

        // 优先匹配 Safari/浏览器分享的链接，其次匹配普通纯文本。
        for item in inputItems {
            guard let attachments = item.attachments else { continue }
            for provider in attachments where provider.hasItemConformingToTypeIdentifier(urlType) {
                loadAndEnqueue(provider: provider, typeIdentifier: urlType, isURL: true)
                return
            }
        }

        for item in inputItems {
            guard let attachments = item.attachments else { continue }
            for provider in attachments where provider.hasItemConformingToTypeIdentifier(plainTextType) {
                loadAndEnqueue(provider: provider, typeIdentifier: plainTextType, isURL: false)
                return
            }
        }

        finishOnMainWithError(message: "当前分享扩展仅支持链接与纯文本内容")
    }

    /// 加载附件并在后台并发队列完成端到端加密落盘，彻底避免阻塞主线程。
    private func loadAndEnqueue(
        provider: NSItemProvider,
        typeIdentifier: String,
        isURL: Bool
    ) {
        let deviceName = UIDevice.current.name
        provider.loadItem(forTypeIdentifier: typeIdentifier, options: nil) { [weak self] item, error in
            guard let self else { return }
            if error != nil {
                self.finishOnMainWithError(message: "读取系统分享内容失败")
                return
            }
            guard let content = Self.extractSharedContent(from: item, preferLink: isURL) else {
                self.finishOnMainWithError(message: "分享内容为空或格式不受支持")
                return
            }

            // 将 SQLite 写入与加密 I/O 移至后台高优先级队列，避免主线程卡顿触发 Watchdog。
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { return }
                let result = self.enqueueToSharedContainerOnBackground(
                    content: content,
                    deviceName: deviceName
                )
                DispatchQueue.main.async {
                    switch result {
                    case .success:
                        // 绝不将用户剪贴板明文写入系统日志，成功后立即退出扩展释放内存。
                        self.extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
                    case .failure(let err):
                        self.finishOnMainWithError(message: err.localizedDescription)
                    }
                }
            }
        }
    }

    /// 兼容系统回调返回的 `URL` / `NSURL` / `String` / `Data` 四种常见承载类型。
    private static func extractSharedContent(
        from item: NSSecureCoding?,
        preferLink: Bool
    ) -> SharedContent? {
        if let url = item as? URL {
            let value = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
            return value.isEmpty ? nil : .link(value)
        }
        if let nsurl = item as? NSURL, let abs = nsurl.absoluteString {
            let value = abs.trimmingCharacters(in: .whitespacesAndNewlines)
            return value.isEmpty ? nil : .link(value)
        }
        if let text = item as? String {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                return nil
            }
            if preferLink || Self.isHttpLink(trimmed) {
                return .link(trimmed)
            }
            return .text(text)
        }
        if let data = item as? Data, let decoded = String(data: data, encoding: .utf8) {
            let trimmed = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                return nil
            }
            if preferLink || Self.isHttpLink(trimmed) {
                return .link(trimmed)
            }
            return .text(decoded)
        }
        return nil
    }

    /// 判断无空白字符串是否为 `http://` 或 `https://` 链接。
    private static func isHttpLink(_ raw: String) -> Bool {
        guard raw.hasPrefix("http://") || raw.hasPrefix("https://") else {
            return false
        }
        return raw.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
    }

    /// 在后台线程解析 App Group 共享容器路径并调用 Rust C ABI 完成端到端加密入队。
    private func enqueueToSharedContainerOnBackground(
        content: SharedContent,
        deviceName: String
    ) -> Result<Void, NSError> {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        ) else {
            return .failure(Self.makeError(message: "无法访问 App Group 共享容器，请检查 Entitlements 配置"))
        }

        let sharedDirPath = containerURL
            .appendingPathComponent(Self.sharedSubdirectory, isDirectory: true)
            .path

        // 调用 zclip_ffi.h 导出的单次极低内存入队接口（执行后 Rust 立即释放数据库连接与密钥）。
        let rawPtr: UnsafeMutablePointer<CChar>? = sharedDirPath.withCString { dirPtr in
            deviceName.withCString { namePtr in
                switch content {
                case .link(let url):
                    return url.withCString { urlPtr in
                        zclip_share_enqueue_link_json(
                            dirPtr,
                            ZCLIP_PLATFORM_IOS,
                            namePtr,
                            urlPtr
                        )
                    }
                case .text(let text):
                    return text.withCString { textPtr in
                        zclip_share_enqueue_text_json(
                            dirPtr,
                            ZCLIP_PLATFORM_IOS,
                            namePtr,
                            textPtr
                        )
                    }
                }
            }
        }

        // 严禁遗漏内存释放：无论 JSON 解析是否成功，退出作用域前必须调用 zclip_string_free。
        defer {
            if let ptr = rawPtr {
                zclip_string_free(ptr)
            }
        }

        guard let ptr = rawPtr else {
            return .failure(Self.makeError(message: "内核返回空响应"))
        }

        let jsonString = String(cString: ptr)
        guard
            let jsonData = jsonString.data(using: .utf8),
            let response = try? JSONDecoder().decode(ZClipShareResponse.self, from: jsonData)
        else {
            return .failure(Self.makeError(message: "解析内核响应失败"))
        }

        if response.ok {
            return .success(())
        }
        return .failure(Self.makeError(message: response.error ?? "加密入队失败"))
    }

    /// 构造脱敏错误对象。
    private static func makeError(message: String) -> NSError {
        NSError(
            domain: "dev.zclip.share-extension",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }

    /// 确保在主线程以脱敏错误原因结束分享扩展请求。
    private func finishOnMainWithError(message: String) {
        let cancel = { [weak self] in
            self?.extensionContext?.cancelRequest(withError: Self.makeError(message: message))
        }
        if Thread.isMainThread {
            cancel()
        } else {
            DispatchQueue.main.async(execute: cancel)
        }
    }
}
