// ZClipAppIntents.swift
// ZClip v2 iOS 快捷指令（App Intents）模板，支持绑定 iPhone 背面轻点与操作按钮（Action Button）。
//
// 设计与安全约束：
// 1. 基于 iOS 16+ AppIntents 框架提供两个用户显式触发动作：
//    - `SendClipboardToZClipIntent`：主动读取本机剪贴板并端到端加密发送 + 快速同步；
//    - `PullLatestFromZClipIntent`：端到端拉取解密最新非文件记录，并仅在本次用户显式动作中写入本机剪贴板；
// 2. 极低内存单次生命周期：每次触发按需 `zclip_mobile_open` -> 执行 -> `defer { zclip_mobile_free }`，
//    所有 C ABI 返回字符串均在 `defer` 中调用 `zclip_string_free` 释放，零常驻线程、零泄漏；
// 3. 严格遵守零明文提示原则：系统通知与快捷指令弹窗仅返回脱敏状态，严禁暴露剪贴板正文；
// 4. Rust 内核永久不自动覆写 iOS 剪贴板，仅在本文件用户主动触发 `PullLatestFromZClipIntent` 且确认
//    `explicit_user_action == true` 后，由宿主按用户意图写入 `UIPasteboard.general`。

import AppIntents
import Foundation
import UIKit

/// 快捷指令公共 App Group 与内核访问常量（与主应用、Share Extension 保持 100% 一致）。
private enum ZClipShortcutStorage {
    /// 与 iOS 主应用及 Share Extension 共享的 App Group 标识符（打包前替换为实际 Team 组名）。
    static let appGroupIdentifier = "group.dev.zclip.shared"

    /// 共享容器内的 ZClip 数据子目录名。
    static let sharedSubdirectory = "zclip_data"

    /// 解析并确保共享数据目录存在。
    static func resolveSharedDataDir() throws -> String {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupIdentifier
        ) else {
            throw ZClipShortcutError.message("无法访问 App Group 共享容器，请检查 Entitlements 配置")
        }
        let dataURL = containerURL.appendingPathComponent(sharedSubdirectory, isDirectory: true)
        if !FileManager.default.fileExists(atPath: dataURL.path) {
            try FileManager.default.createDirectory(at: dataURL, withIntermediateDirectories: true)
        }
        return dataURL.path
    }
}

/// 脱敏快捷指令错误（严禁携带剪贴板明文、私钥或中转密码）。
private enum ZClipShortcutError: Error, CustomLocalizedStringResourceConvertible {
    /// 携带脱敏中文提示文案的错误。
    case message(String)

    /// 向系统快捷指令暴露的本地化错误描述。
    var localizedStringResource: LocalizedStringResource {
        switch self {
        case .message(let text):
            return LocalizedStringResource(stringLiteral: text)
        }
    }
}

/// 一键推送响应信封模型。
private struct ZClipQuickPushEnvelope: Decodable {
    /// 脱敏推送报告体。
    struct Report: Decodable {
        let event_id_hex: String
        let kind: String
        let queued_targets: Int
        let synced: Bool
        let delivered: Int
        let staged_on_server: Int
        let retryable_failed: Int
    }

    let ok: Bool
    let data: Report?
    let error: String?
}

/// 用户显式拉取最新非文件记录响应信封模型。
private struct ZClipQuickPullEnvelope: Decodable {
    /// 解密后的最新非文件记录体（仅用于当前显式快捷指令写入剪贴板，绝不打印或展示于通知）。
    struct Item: Decodable {
        let event_id_hex: String
        let kind: String
        let preview_summary: String
        let text: String?
        let image_png_base64: String?
        let explicit_user_action: Bool
        let synced_before_pull: Bool
        let backfilled_count: Int
    }

    let ok: Bool
    let data: Item?
    let error: String?
}

/// 封装极低内存单次打开 -> 执行 -> 立即释放的 C ABI 调用辅助器。
private enum ZClipShortcutFfiRunner {
    /// 在后台线程打开共享容器，执行 `zclip_mobile_quick_push_text_json` 后立即释放句柄与密钥内存。
    static func quickPush(text: String, deviceName: String) throws -> ZClipQuickPushEnvelope.Report {
        let dataDir = try ZClipShortcutStorage.resolveSharedDataDir()
        let handle: OpaquePointer? = dataDir.withCString { dirPtr in
            deviceName.withCString { namePtr in
                zclip_mobile_open(dirPtr, ZCLIP_PLATFORM_IOS, namePtr)
            }
        }
        guard let handle else {
            throw ZClipShortcutError.message("初始化 ZClip 加密内核失败")
        }
        defer {
            zclip_mobile_free(handle)
        }

        let rawPtr: UnsafeMutablePointer<CChar>? = text.withCString { textPtr in
            zclip_mobile_quick_push_text_json(handle, textPtr)
        }
        defer {
            if let ptr = rawPtr {
                zclip_string_free(ptr)
            }
        }

        guard let ptr = rawPtr else {
            throw ZClipShortcutError.message("内核未返回响应")
        }
        let jsonStr = String(cString: ptr)
        guard
            let jsonData = jsonStr.data(using: .utf8),
            let envelope = try? JSONDecoder().decode(ZClipQuickPushEnvelope.self, from: jsonData)
        else {
            throw ZClipShortcutError.message("解析内核推送响应失败")
        }
        if envelope.ok, let report = envelope.data {
            return report
        }
        throw ZClipShortcutError.message(envelope.error ?? "加密发送剪贴板失败")
    }

    /// 在后台线程打开共享容器，执行 `zclip_mobile_quick_pull_latest_json` 后立即释放句柄与密钥内存。
    static func quickPullLatest(
        syncFirst: Bool,
        deviceName: String
    ) throws -> ZClipQuickPullEnvelope.Item? {
        let dataDir = try ZClipShortcutStorage.resolveSharedDataDir()
        let handle: OpaquePointer? = dataDir.withCString { dirPtr in
            deviceName.withCString { namePtr in
                zclip_mobile_open(dirPtr, ZCLIP_PLATFORM_IOS, namePtr)
            }
        }
        guard let handle else {
            throw ZClipShortcutError.message("初始化 ZClip 加密内核失败")
        }
        defer {
            zclip_mobile_free(handle)
        }

        let rawPtr = zclip_mobile_quick_pull_latest_json(handle, syncFirst ? 1 : 0)
        defer {
            if let ptr = rawPtr {
                zclip_string_free(ptr)
            }
        }

        guard let ptr = rawPtr else {
            throw ZClipShortcutError.message("内核未返回响应")
        }
        let jsonStr = String(cString: ptr)
        guard
            let jsonData = jsonStr.data(using: .utf8),
            let envelope = try? JSONDecoder().decode(ZClipQuickPullEnvelope.self, from: jsonData)
        else {
            throw ZClipShortcutError.message("解析内核拉取响应失败")
        }
        if envelope.ok {
            return envelope.data
        }
        throw ZClipShortcutError.message(envelope.error ?? "拉取最新同步记录失败")
    }
}

/// 快捷指令 1：显式读取本机剪贴板，经 ZClip 端到端加密保存并立即执行一次快速出站同步。
///
/// 推荐在「设置 → 辅助功能 → 触控 → 轻点背面」或「操作按钮（Action Button）」中绑定本指令。
@available(iOS 16.0, *)
struct SendClipboardToZClipIntent: AppIntent {
    /// 快捷指令展示标题。
    static var title: LocalizedStringResource = "发送当前剪贴板到 ZClip"

    /// 快捷指令功能说明。
    static var description = IntentDescription(
        "主动读取当前 iPhone 剪贴板文本或链接，经端到端加密后立即同步至 ZClip 设备组。"
    )

    /// 无需拉起主界面即可安静完成，但允许读取当前用户主动触发时的剪贴板。
    static var openAppWhenRun: Bool = false

    /// 执行显式剪贴板读取与后台端到端加密推送。
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let (clipboardText, deviceName) = await MainActor.run {
            (UIPasteboard.general.string, UIDevice.current.name)
        }

        guard let text = clipboardText, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .result(dialog: IntentDialog("当前剪贴板为空，未发送内容"))
        }

        let report = try await Task.detached(priority: .userInitiated) {
            try ZClipShortcutFfiRunner.quickPush(text: text, deviceName: deviceName)
        }.value

        // 通知与对话文案严格脱敏，绝不回显任何剪贴板正文内容。
        let statusMessage: String
        if report.queued_targets == 0 {
            statusMessage = "已加密保存到本地 ZClip 历史"
        } else if report.delivered > 0 || report.staged_on_server > 0 {
            statusMessage = "已端到端加密发送并同步至设备组"
        } else {
            statusMessage = "已加密入库，待网络可用后自动续传"
        }
        return .result(dialog: IntentDialog(stringLiteral: statusMessage))
    }
}

/// 快捷指令 2：按用户显式触发端到端拉取最新非文件记录并写入本机剪贴板。
///
/// 推荐绑定至 iPhone 操作按钮（Action Button）或「背面轻点三下」，随用随取、无后台自动覆写风险。
@available(iOS 16.0, *)
struct PullLatestFromZClipIntent: AppIntent {
    /// 快捷指令展示标题。
    static var title: LocalizedStringResource = "从 ZClip 拉取最新剪贴板"

    /// 快捷指令功能说明。
    static var description = IntentDescription(
        "按用户主动触发端到端同步并解密最新一条文本、链接或图片记录，显式写入本机剪贴板（通知不显示正文）。"
    )

    /// 无需切出当前应用即可完成拉取与显式复制。
    static var openAppWhenRun: Bool = false

    /// 拉取前是否先执行一次轻量远程补收（默认开启）。
    @Parameter(title: "拉取前先同步", default: true)
    var syncFirst: Bool

    /// 执行后台轻量补收、按需解密并在主线程按用户显式意图写入系统剪贴板。
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let deviceName = await MainActor.run { UIDevice.current.name }
        let shouldSyncFirst = syncFirst

        let pulled = try await Task.detached(priority: .userInitiated) {
            try ZClipShortcutFfiRunner.quickPullLatest(
                syncFirst: shouldSyncFirst,
                deviceName: deviceName
            )
        }.value

        guard let item = pulled else {
            return .result(dialog: IntentDialog("ZClip 中暂无可复制的同步记录"))
        }
        guard item.explicit_user_action else {
            throw ZClipShortcutError.message("安全校验未通过：拒绝在非显式用户操作下写入剪贴板")
        }

        // 仅在本次用户主动触发的快捷指令内显式写入系统剪贴板。
        let written: Bool = await MainActor.run {
            if item.kind == "image_png",
               let b64 = item.image_png_base64,
               let pngData = Data(base64Encoded: b64),
               let image = UIImage(data: pngData) {
                UIPasteboard.general.image = image
                return true
            }
            if let plainText = item.text, !plainText.isEmpty {
                UIPasteboard.general.string = plainText
                return true
            }
            return false
        }

        // 返回脱敏状态提示，通知栏与 Siri 弹窗严禁显示剪贴板正文。
        guard written else {
            return .result(dialog: IntentDialog("最新记录不包含可写入剪贴板的内容"))
        }
        let kindLabel = (item.kind == "image_png") ? "最新图片" : (item.kind == "link" ? "最新链接" : "最新文本")
        return .result(dialog: IntentDialog(stringLiteral: "已将 ZClip \(kindLabel)写入本机剪贴板"))
    }
}

/// 向 iOS 系统「快捷指令」App 自动注册 ZClip 开箱即用快捷指令集合。
@available(iOS 16.0, *)
struct ZClipShortcutsProvider: AppShortcutsProvider {
    /// 声明暴露给系统快捷指令与 Spotlight 的默认快捷操作。
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: SendClipboardToZClipIntent(),
            phrases: [
                "用 \(.applicationName) 发送剪贴板",
                "把剪贴板发到 \(.applicationName)",
            ],
            shortTitle: "发送到 ZClip",
            systemImageName: "arrow.up.doc.on.clipboard"
        )
        AppShortcut(
            intent: PullLatestFromZClipIntent(),
            phrases: [
                "从 \(.applicationName) 获取最新剪贴板",
                "拉取 \(.applicationName) 最新内容",
            ],
            shortTitle: "从 ZClip 拉取",
            systemImageName: "arrow.down.doc.on.clipboard"
        )
    }
}
