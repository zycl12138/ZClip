// ZClipShareExtension.swift
// ZClip v2 iOS Share Extension 极简低内存薄壳模板。
//
// 设计原则：
// 1. iOS Share Extension 具有严格内存上限（通常约 120 MB），严禁在扩展内启动 WebView、
//    后台轮询或长连接同步引擎；
// 2. 本薄壳仅提取系统分享面板传入的纯文本，通过 App Group 共享容器路径调用
//    `zclip_share_enqueue_text_json` 完成端到端加密原子入队；
// 3. 每次调用后在 `defer` 中立即调用 `zclip_string_free` 释放 Rust 分配的 JSON 字符串，
//    随后立刻结束扩展进程，由主 App 在下次启动或唤醒时接续完成网络投递。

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

/// ZClip iOS Share Extension 主视图控制器（无额外界面负担的纯桥接薄壳）。
final class ZClipShareExtensionViewController: UIViewController {
    /// 与 iOS 主应用共享的 App Group 标识符（打包前需替换为实际 Apple Developer Team 组名）。
    private static let appGroupIdentifier = "group.dev.zclip.shared"

    /// 共享容器内的 ZClip 数据子目录名（主应用与分享扩展必须指向同一目录）。
    private static let sharedSubdirectory = "zclip_data"

    /// 在视图加载后自动提取分享文本并执行一次性加密入队。
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        handleIncomingShareItem()
    }

    /// 提取系统分享上下文中的首条纯文本内容并入队。
    private func handleIncomingShareItem() {
        guard let inputItems = extensionContext?.inputItems as? [NSExtensionItem] else {
            finishWithError(message: "未收到可分享内容")
            return
        }

        let plainTextType = UTType.plainText.identifier
        for item in inputItems {
            guard let attachments = item.attachments else { continue }
            for provider in attachments where provider.hasItemConformingToTypeIdentifier(plainTextType) {
                provider.loadItem(forTypeIdentifier: plainTextType, options: nil) { [weak self] data, error in
                    DispatchQueue.main.async {
                        guard let self else { return }
                        if error != nil {
                            self.finishWithError(message: "读取分享文本失败")
                            return
                        }
                        guard let sharedText = data as? String, !sharedText.isEmpty else {
                            self.finishWithError(message: "分享文本为空")
                            return
                        }
                        self.enqueueToSharedContainer(text: sharedText)
                    }
                }
                return
            }
        }

        finishWithError(message: "当前薄壳示例仅演示纯文本分享")
    }

    /// 解析 App Group 共享容器路径并调用 Rust C ABI 完成端到端加密入队。
    private func enqueueToSharedContainer(text: String) {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        ) else {
            finishWithError(message: "无法访问 App Group 共享容器，请检查 Entitlements 配置")
            return
        }

        let sharedDirPath = containerURL
            .appendingPathComponent(Self.sharedSubdirectory, isDirectory: true)
            .path
        let deviceName = UIDevice.current.name

        // 调用 zclip_ffi.h 导出的单次极低内存入队接口（执行后 Rust 立即释放数据库连接与密钥）。
        let rawPtr: UnsafeMutablePointer<CChar>? = sharedDirPath.withCString { dirPtr in
            deviceName.withCString { namePtr in
                text.withCString { textPtr in
                    zclip_share_enqueue_text_json(
                        dirPtr,
                        ZCLIP_PLATFORM_IOS,
                        namePtr,
                        textPtr
                    )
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
            finishWithError(message: "内核返回空响应")
            return
        }

        let jsonString = String(cString: ptr)
        guard
            let jsonData = jsonString.data(using: .utf8),
            let response = try? JSONDecoder().decode(ZClipShareResponse.self, from: jsonData)
        else {
            finishWithError(message: "解析内核响应失败")
            return
        }

        if response.ok {
            // 绝不将用户剪贴板明文写入系统日志，仅记录脱敏事件状态并立刻退出扩展释放内存。
            extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
        } else {
            finishWithError(message: response.error ?? "加密入队失败")
        }
    }

    /// 以脱敏错误原因结束分享扩展请求。
    private func finishWithError(message: String) {
        let err = NSError(
            domain: "dev.zclip.share-extension",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
        extensionContext?.cancelRequest(withError: err)
    }
}
