//! 零体积系统原生离线图片 OCR 与二维码/条码识别模块。
//!
//! 设计原则：
//! - **0 MB 额外模型体积、平时 0 MB 常驻内存**：直接复用操作系统原生离线识别框架，严禁引入任何第三方 AI 推理或模型依赖；
//! - **macOS**：在 `autoreleasepool` 中直接通过 `objc2` 调用 `Vision.framework` 的 `VNImageRequestHandler`，
//!   单次内存执行 `VNRecognizeTextRequest` 与 `VNDetectBarcodesRequest`，零临时文件、零子进程；
//! - **Windows**：按需通过无窗口后台 `powershell.exe`（`CREATE_NO_WINDOW`）调用系统原生 `Windows.Media.Ocr.OcrEngine`，
//!   图片字节全程经内存 `stdin` base64 传递，零临时文件落盘、零命令行明文泄露；
//! - **严格隐私保护**：`ImageOcrResult` 的 `Debug` 实现与全部错误/日志均严格脱敏，绝不输出任何识别出的文本或二维码明文。

use std::collections::HashSet;
use std::fmt;
use std::io::Cursor;

use image::ImageReader;
use serde::{Deserialize, Serialize};

use crate::backend::{
    validate_dimensions, ClipboardError, ClipboardResult, MAX_CLIPBOARD_PNG_BYTES,
};

/// 离线图片文字与二维码/条码识别统一结果。
///
/// `Debug` 输出已脱敏，仅打印引擎标识、文本字节长度与二维码数量，绝不泄露识别明文。
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ImageOcrResult {
    /// 识别到的纯文本行拼接结果（按阅读顺序换行分隔；无文字时为空串）。
    pub text: String,
    /// 识别到的二维码/条码载荷列表（去重保留顺序）。
    pub qr_codes: Vec<String>,
    /// 实际使用的系统原生引擎标识（如 `"apple_vision"` / `"windows_media_ocr"` / `"unsupported"`）。
    pub engine: String,
}

impl fmt::Debug for ImageOcrResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageOcrResult")
            .field("engine", &self.engine)
            .field("text_len", &self.text.len())
            .field("qr_code_count", &self.qr_codes.len())
            .finish()
    }
}

/// 调用当前操作系统原生离线引擎识别图片中的文字与二维码/条码。
///
/// 安全前置校验：
/// - 拒绝空字节输入；
/// - 拒绝超过 [`MAX_CLIPBOARD_PNG_BYTES`]（32 MiB）的输入；
/// - 预检图片魔数与文件头尺寸，拦截畸形数据或超大尺寸炸弹传入系统识别引擎。
pub fn recognize_image_offline(png_bytes: &[u8]) -> ClipboardResult<ImageOcrResult> {
    validate_ocr_input_bytes(png_bytes)?;
    platform::recognize_image_offline(png_bytes)
}

/// 校验待识别图片字节的长度边界、合法图像魔数与文件头像素尺寸上限。
fn validate_ocr_input_bytes(png_bytes: &[u8]) -> ClipboardResult<()> {
    if png_bytes.is_empty() {
        return Err(ClipboardError::InvalidPayload(
            "待离线识别的图片字节为空".to_string(),
        ));
    }
    if png_bytes.len() > MAX_CLIPBOARD_PNG_BYTES {
        return Err(ClipboardError::PayloadTooLarge {
            actual: png_bytes.len(),
            max: MAX_CLIPBOARD_PNG_BYTES,
        });
    }

    // 仅解析文件头（不展开全量像素）以确认图像格式与尺寸合法，防止畸形输入触发系统引擎 OOM。
    let guessed = ImageReader::new(Cursor::new(png_bytes))
        .with_guessed_format()
        .map_err(|e| ClipboardError::ImageCodec(format!("校验待识别图片格式失败: {e}")))?;
    if guessed.format().is_none() {
        return Err(ClipboardError::ImageCodec(
            "待离线识别的字节不是受支持的图片格式".to_string(),
        ));
    }
    let (width, height) = guessed
        .into_dimensions()
        .map_err(|e| ClipboardError::ImageCodec(format!("解析待识别图片尺寸失败: {e}")))?;
    let total_pixels = (width as u64).saturating_mul(height as u64);
    let expected_rgba_len = usize::try_from(total_pixels.saturating_mul(4)).unwrap_or(usize::MAX);
    validate_dimensions(width, height, expected_rgba_len)?;
    Ok(())
}

/// 去重保留顺序地追加非空二维码/条码载荷字符串。
#[allow(dead_code)]
fn push_unique_payload(out: &mut Vec<String>, seen: &mut HashSet<String>, payload: String) {
    if !payload.is_empty() && seen.insert(payload.clone()) {
        out.push(payload);
    }
}

/// 将 Windows PowerShell OCR 返回的脱敏 JSON 解析为 [`ImageOcrResult`]。
#[cfg(any(target_os = "windows", test))]
fn parse_windows_ocr_stdout(stdout: &[u8]) -> ClipboardResult<ImageOcrResult> {
    /// Windows OCR 子进程 JSON 输出载荷。
    #[derive(Deserialize)]
    struct WindowsOcrPayload {
        /// 识别到的完整纯文本（按行以 `\n` 拼接）。
        #[serde(default)]
        text: String,
    }

    let trimmed = std::str::from_utf8(stdout)
        .map_err(|_| ClipboardError::ReadFailed("Windows OCR 输出包含非 UTF-8 字节".to_string()))?
        .trim();
    if trimmed.is_empty() {
        return Ok(ImageOcrResult {
            text: String::new(),
            qr_codes: Vec::new(),
            engine: "windows_media_ocr".to_string(),
        });
    }

    let parsed: WindowsOcrPayload = serde_json::from_str(trimmed)
        .map_err(|_| ClipboardError::ReadFailed("解析 Windows OCR 结果 JSON 失败".to_string()))?;
    Ok(ImageOcrResult {
        text: parsed.text,
        qr_codes: Vec::new(),
        engine: "windows_media_ocr".to_string(),
    })
}

#[cfg(target_os = "macos")]
mod platform {
    //! macOS 纯原生 `Vision.framework` 离线文字与二维码/条码识别实现（零子进程、零临时文件）。

    use std::collections::HashSet;
    use std::ptr::null_mut;

    use objc2::rc::{autoreleasepool, Allocated, Retained};
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send, sel};
    use objc2_foundation::{NSArray, NSData, NSDictionary, NSString};

    use super::{push_unique_payload, ImageOcrResult};
    use crate::backend::{ClipboardError, ClipboardResult};

    /// `VNRequestTextRecognitionLevelAccurate` 枚举值（高精度离线识别模式）。
    const VN_TEXT_RECOGNITION_LEVEL_ACCURATE: isize = 0;

    /// macOS 原生离线 OCR 引擎标识。
    const APPLE_VISION_ENGINE: &str = "apple_vision";

    // 显式链接系统 `Vision.framework`，配合下方 `class!(VN...)` 符号引用确保 `LC_LOAD_DYLIB` 生效。
    #[link(name = "Vision", kind = "framework")]
    extern "C" {}

    /// 通过 Apple `Vision.framework` 在内存中并行执行离线文字识别与条码/二维码检测。
    pub(super) fn recognize_image_offline(png_bytes: &[u8]) -> ClipboardResult<ImageOcrResult> {
        autoreleasepool(|_| {
            std::panic::catch_unwind(|| run_apple_vision(png_bytes)).unwrap_or_else(|_| {
                Err(ClipboardError::Unavailable(
                    "macOS Vision 离线识别过程发生未预期异常".to_string(),
                ))
            })
        })
    }

    /// 在 `autoreleasepool` 内构造并执行 `VNImageRequestHandler` 识别流水线。
    fn run_apple_vision(png_bytes: &[u8]) -> ClipboardResult<ImageOcrResult> {
        let ns_data = NSData::with_bytes(png_bytes);
        let options: Retained<NSDictionary<NSString, AnyObject>> = NSDictionary::new();

        // 1. 构造 `VNImageRequestHandler(data:options:)`（全程在内存完成，不落临时文件）。
        // SAFETY: `VNImageRequestHandler` 来自已链接的 `Vision.framework`，使用 `Allocated` 托管所有权，
        // `initWithData:options:` 遵循标准 Cocoa 初始化所有权转移规则。
        let handler: Retained<AnyObject> = unsafe {
            let cls = class!(VNImageRequestHandler);
            let alloc: Allocated<AnyObject> = msg_send![cls, alloc];
            let initialized: Option<Retained<AnyObject>> =
                msg_send![alloc, initWithData: &*ns_data, options: &*options];
            initialized
        }
        .ok_or_else(|| {
            ClipboardError::Unavailable("初始化 macOS VNImageRequestHandler 失败".to_string())
        })?;

        // 2. 配置 `VNRecognizeTextRequest`（高精度、语言校正、自动语种检测及中英优先语言列表）。
        // SAFETY: `VNRecognizeTextRequest` 为标准 Vision 类，方法签名严格匹配 Apple SDK 头文件。
        let text_request: Retained<AnyObject> = unsafe {
            let cls = class!(VNRecognizeTextRequest);
            let req: Retained<AnyObject> = msg_send![cls, new];
            let _: () = msg_send![&*req, setRecognitionLevel: VN_TEXT_RECOGNITION_LEVEL_ACCURATE];
            let _: () = msg_send![&*req, setUsesLanguageCorrection: true];

            // macOS 13+ 才提供 `setAutomaticallyDetectsLanguage:`，通过 `respondsToSelector:` 做运行时守卫。
            let auto_lang_sel = sel!(setAutomaticallyDetectsLanguage:);
            let supports_auto_lang: bool = msg_send![&*req, respondsToSelector: auto_lang_sel];
            if supports_auto_lang {
                let _: () = msg_send![&*req, setAutomaticallyDetectsLanguage: true];
            }

            let zh_hans = NSString::from_str("zh-Hans");
            let zh_hant = NSString::from_str("zh-Hant");
            let en_us = NSString::from_str("en-US");
            let languages = NSArray::from_slice(&[&*zh_hans, &*zh_hant, &*en_us]);
            let _: () = msg_send![&*req, setRecognitionLanguages: &*languages];
            req
        };

        // 3. 构造 `VNDetectBarcodesRequest` 与文字识别请求合并提交至同一次 Vision 推理。
        // SAFETY: `VNDetectBarcodesRequest` 为标准 Vision 类，`new` 返回 +1 持有引用。
        let barcode_request: Retained<AnyObject> = unsafe {
            let cls = class!(VNDetectBarcodesRequest);
            msg_send![cls, new]
        };

        let requests = NSArray::from_slice(&[&*text_request, &*barcode_request]);
        let mut ns_error: *mut AnyObject = null_mut();
        // SAFETY: `performRequests:error:` 接收 `NSArray<VNRequest *>` 与 autoreleased `NSError **` 出参，
        // 返回值 `false` 时不泄露任何图像正文，仅读取错误码上报脱敏错误。
        let performed: bool =
            unsafe { msg_send![&*handler, performRequests: &*requests, error: &mut ns_error] };
        if !performed {
            let error_code: isize = if ns_error.is_null() {
                -1
            } else {
                // SAFETY: `ns_error` 非空时指向 autoreleased `NSError`，`code` 为无副作用整型访问器。
                unsafe { msg_send![ns_error, code] }
            };
            return Err(ClipboardError::ImageCodec(format!(
                "macOS Vision 离线识别执行失败 (error_code={error_code})"
            )));
        }

        // 4. 提取每个 `VNRecognizedTextObservation` 的首候选文本并按阅读顺序换行拼接。
        let mut text_lines = Vec::new();
        // SAFETY: `results` 返回 `Option<Retained<NSArray<AnyObject>>>`，元素为 `VNRecognizedTextObservation`。
        let text_results: Option<Retained<NSArray<AnyObject>>> =
            unsafe { msg_send![&*text_request, results] };
        if let Some(observations) = text_results {
            for obs in observations.iter() {
                // SAFETY: `topCandidates:1` 返回最多 1 条 `VNRecognizedText` 候选。
                let candidates: Option<Retained<NSArray<AnyObject>>> =
                    unsafe { msg_send![&*obs, topCandidates: 1usize] };
                if let Some(candidate_list) = candidates {
                    if let Some(best) = candidate_list.iter().next() {
                        // SAFETY: `VNRecognizedText.string` 返回 `NSString`。
                        let candidate_str: Option<Retained<NSString>> =
                            unsafe { msg_send![&*best, string] };
                        if let Some(ns_str) = candidate_str {
                            let line = ns_str.to_string();
                            if !line.is_empty() {
                                text_lines.push(line);
                            }
                        }
                    }
                }
            }
        }

        // 5. 提取每个 `VNBarcodeObservation` 的 `payloadStringValue` 并去重保留顺序。
        let mut qr_codes = Vec::new();
        let mut seen_qr = HashSet::new();
        // SAFETY: `results` 返回 `Option<Retained<NSArray<AnyObject>>>`，元素为 `VNBarcodeObservation`。
        let barcode_results: Option<Retained<NSArray<AnyObject>>> =
            unsafe { msg_send![&*barcode_request, results] };
        if let Some(observations) = barcode_results {
            for obs in observations.iter() {
                // SAFETY: `VNBarcodeObservation.payloadStringValue` 返回可空 `NSString`。
                let payload: Option<Retained<NSString>> =
                    unsafe { msg_send![&*obs, payloadStringValue] };
                if let Some(ns_payload) = payload {
                    push_unique_payload(&mut qr_codes, &mut seen_qr, ns_payload.to_string());
                }
            }
        }

        Ok(ImageOcrResult {
            text: text_lines.join("\n"),
            qr_codes,
            engine: APPLE_VISION_ENGINE.to_string(),
        })
    }
}

#[cfg(target_os = "windows")]
mod platform {
    //! Windows 零模型原生 `Windows.Media.Ocr.OcrEngine` 离线识别实现。
    //!
    //! 仅在用户主动触发 OCR 时以无窗口（`CREATE_NO_WINDOW`）模式拉起系统内置 PowerShell 5.1 调用 WinRT API，
    //! 图片字节全程通过内存 `stdin` base64 传入，零临时文件落盘、零明文命令行参数、零常驻内存。

    use std::io::{Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::{parse_windows_ocr_stdout, ImageOcrResult};
    use crate::backend::{ClipboardError, ClipboardResult};

    /// Windows 离线 OCR 子进程单次执行超时上限（30 秒），防止系统 WinRT 异常卡死调用方。
    const WINDOWS_OCR_TIMEOUT: Duration = Duration::from_secs(30);

    /// 超时等待期间轮询子进程退出的步进间隔（毫秒）。
    const WINDOWS_OCR_POLL_INTERVAL_MS: u64 = 25;

    /// 调用系统原生 `Windows.Media.Ocr.OcrEngine` 的纯内存 WinRT 脚本。
    const WINDOWS_OCR_PS_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.DataWriter, Windows.Storage.Streams, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrResult, Windows.Media.Ocr, ContentType=WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await-WinRt([object]$WinRtOp, [Type]$ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtOp))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

$stream = $null
$writer = $null
$bitmap = $null
try {
    $b64 = [Console]::In.ReadToEnd().Trim()
    if ([string]::IsNullOrEmpty($b64)) {
        throw 'EMPTY_INPUT'
    }
    $bytes = [Convert]::FromBase64String($b64)
    $stream = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
    $writer = [Windows.Storage.Streams.DataWriter]::new($stream)
    $writer.WriteBytes($bytes)
    $null = Await-WinRt ($writer.StoreAsync()) ([UInt32])
    $stream.Seek(0)

    $decoder = Await-WinRt ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Await-WinRt ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])

    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
    if ($null -eq $engine) {
        $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
        if ($langs.Count -gt 0) {
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langs[0])
        }
    }
    if ($null -eq $engine) {
        throw 'NO_OCR_LANGUAGE'
    }

    $ocrResult = Await-WinRt ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    $lines = @($ocrResult.Lines | ForEach-Object { $_.Text })
    $payload = @{ text = ($lines -join "`n") }
    Write-Output ($payload | ConvertTo-Json -Compress)
} finally {
    if ($null -ne $bitmap) { $bitmap.Dispose() }
    if ($null -ne $writer) { $writer.Dispose() }
    if ($null -ne $stream) { $stream.Dispose() }
}
"#;

    /// 将 PowerShell 脚本文本编码为 `-EncodedCommand` 所需的 UTF-16LE Base64 串，彻底消除参数转义风险。
    fn encode_powershell_command(script: &str) -> String {
        let mut utf16le_bytes = Vec::with_capacity(script.len().saturating_mul(2));
        for unit in script.encode_utf16() {
            utf16le_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        BASE64_STANDARD.encode(utf16le_bytes)
    }

    /// 通过无窗口 PowerShell WinRT 桥接调用 `Windows.Media.Ocr.OcrEngine` 完成内存离线 OCR。
    pub(super) fn recognize_image_offline(png_bytes: &[u8]) -> ClipboardResult<ImageOcrResult> {
        let encoded_script = encode_powershell_command(WINDOWS_OCR_PS_SCRIPT);
        let encoded_png = BASE64_STANDARD.encode(png_bytes);

        let mut child = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded_script,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                ClipboardError::Unavailable(format!("启动 Windows 原生 OCR 宿主失败: {e}"))
            })?;

        // 并发写入 stdin 并读取 stdout/stderr，避免大图片管道缓冲写满造成死锁。
        let mut child_stdin = child.stdin.take();
        let mut child_stdout = child.stdout.take();
        let mut child_stderr = child.stderr.take();

        let writer_handle = std::thread::spawn(move || {
            if let Some(mut stdin) = child_stdin.take() {
                let _ = stdin.write_all(encoded_png.as_bytes());
                let _ = stdin.flush();
            }
        });

        let stdout_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut stdout) = child_stdout.take() {
                let _ = stdout.read_to_end(&mut buf);
            }
            buf
        });

        let stderr_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut stderr) = child_stderr.take() {
                let _ = stderr.read_to_end(&mut buf);
            }
            buf
        });

        // 带超时等待子进程退出，超时后强制终止并回收句柄，严禁遗留孤儿进程。
        let deadline = Instant::now() + WINDOWS_OCR_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = writer_handle.join();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(ClipboardError::Unavailable(
                            "Windows 原生离线 OCR 执行超时".to_string(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(WINDOWS_OCR_POLL_INTERVAL_MS));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ClipboardError::Unavailable(format!(
                        "等待 Windows 原生 OCR 进程状态失败: {e}"
                    )));
                }
            }
        };

        let _ = writer_handle.join();
        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let _stderr_bytes = stderr_handle.join().unwrap_or_default();

        if !status.success() {
            // 严禁把 stderr/stdout 原文拼进错误消息或日志，避免意外泄露路径或识别片段。
            let code = status.code().unwrap_or(-1);
            return Err(ClipboardError::Unavailable(format!(
                "Windows 原生离线 OCR 不可用或执行失败 (exit_code={code})"
            )));
        }

        parse_windows_ocr_stdout(&stdout_bytes)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    //! 非 macOS / Windows 平台的离线 OCR 兜底实现。

    use super::ImageOcrResult;
    use crate::backend::ClipboardResult;

    /// 非 macOS / Windows 平台返回 `"unsupported"` 引擎标识与空结果。
    pub(super) fn recognize_image_offline(_png_bytes: &[u8]) -> ClipboardResult<ImageOcrResult> {
        Ok(ImageOcrResult {
            text: String::new(),
            qr_codes: Vec::new(),
            engine: "unsupported".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_ocr_result_debug_redacts_text_and_qr_payloads() {
        let result = ImageOcrResult {
            text: "机密验证码 998877".to_string(),
            qr_codes: vec!["otpauth://totp/secret-token".to_string()],
            engine: "apple_vision".to_string(),
        };
        let debug_str = format!("{result:?}");
        assert!(debug_str.contains("apple_vision"));
        assert!(!debug_str.contains("998877"));
        assert!(!debug_str.contains("secret-token"));
    }

    #[test]
    fn push_unique_payload_deduplicates_preserving_order() {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        push_unique_payload(&mut out, &mut seen, String::new());
        push_unique_payload(&mut out, &mut seen, "https://a.example".to_string());
        push_unique_payload(&mut out, &mut seen, "https://b.example".to_string());
        push_unique_payload(&mut out, &mut seen, "https://a.example".to_string());
        assert_eq!(
            out,
            vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ]
        );
    }

    #[test]
    fn parse_windows_ocr_stdout_handles_multiline_utf8_and_empty() {
        let parsed = parse_windows_ocr_stdout(br#"{"text":"Hello\n\u4e2d\u6587OCR"}"#)
            .expect("合法 JSON 应解析成功");
        assert_eq!(parsed.engine, "windows_media_ocr");
        assert_eq!(parsed.text, "Hello\n中文OCR");
        assert!(parsed.qr_codes.is_empty());

        let empty = parse_windows_ocr_stdout(b"  \r\n ").expect("空输出应安全降级为空文本");
        assert_eq!(empty.engine, "windows_media_ocr");
        assert!(empty.text.is_empty());

        assert!(parse_windows_ocr_stdout(b"{broken json").is_err());
    }
}
