#include "zclip/native/clipboard_service.h"

#include <objbase.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "zclip/native/error.h"
#include "zclip/native/clipboard_formats.h"
#include "zclip/native/platform_identity.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

using Microsoft::WRL::ComPtr;

constexpr UINT_PTR kRetryTimer = 0x8502;
constexpr std::int64_t kRetryWindowMillis = 500;
/// 串行待写队列上限；超出时直接拒绝新写入，避免无界堆积。
constexpr std::size_t kMaximumPendingWrites = 16;

/// 释放全局内存。
struct GlobalDeleter {
  void operator()(HGLOBAL value) const {
    if (value != nullptr) GlobalFree(value);
  }
};
using GlobalPtr = std::unique_ptr<void, GlobalDeleter>;

/// 释放 GDI 对象。
struct GdiDeleter {
  void operator()(HGDIOBJ value) const {
    if (value != nullptr) DeleteObject(value);
  }
};
using GdiPtr = std::unique_ptr<void, GdiDeleter>;

/// 读取剪贴板 DWORD 值。
std::optional<DWORD> DwordFromClipboard(UINT format) {
  HANDLE handle = GetClipboardData(format);
  if (handle == nullptr) return std::nullopt;
  if (GlobalSize(handle) < sizeof(DWORD)) return std::nullopt;
  const void* data = GlobalLock(handle);
  if (data == nullptr) return std::nullopt;
  DWORD value = 0;
  std::memcpy(&value, data, sizeof(value));
  GlobalUnlock(handle);
  return value;
}

/// 从剪贴板复制任意格式的原始字节。
std::optional<Bytes> BytesFromClipboard(UINT format) {
  HANDLE handle = GetClipboardData(format);
  if (handle == nullptr) return std::nullopt;
  const SIZE_T size = GlobalSize(handle);
  if (size == 0 || size > 128 * 1024 * 1024) return std::nullopt;
  const void* data = GlobalLock(handle);
  if (data == nullptr) return std::nullopt;
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  Bytes output(bytes, bytes + size);
  GlobalUnlock(handle);
  if (output.empty()) return std::nullopt;
  return output;
}

/// 从剪贴板读取 Unicode 文本；超过上限时置位 too_large 且不复制正文。
std::optional<std::wstring> TextFromClipboard(std::size_t limit, bool* too_large) {
  *too_large = false;
  HANDLE handle = GetClipboardData(CF_UNICODETEXT);
  if (handle == nullptr) return std::nullopt;
  const SIZE_T size = GlobalSize(handle);
  if (size < sizeof(wchar_t)) return std::nullopt;
  const void* data = GlobalLock(handle);
  if (data == nullptr) return std::nullopt;
  const auto* text = static_cast<const wchar_t*>(data);
  std::size_t length = 0;
  // 上限按 UTF-8 字节给出，而每个 UTF-16 单元至少占 1 字节，因此超过单元数必然超限。
  const ClipboardTextCheck check = CheckClipboardText(text, size, limit, &length);
  std::optional<std::wstring> value;
  try {
    if (check == ClipboardTextCheck::kValid) value.emplace(text, text + length);
  } catch (...) {
    GlobalUnlock(handle);
    throw;
  }
  GlobalUnlock(handle);
  if (check == ClipboardTextCheck::kInvalid) {
    Fail(ErrorCode::kInvalid, "剪贴板文本格式无效");
  }
  *too_large = check == ClipboardTextCheck::kTooLarge;
  return value;
}

/// 判断并裁剪首尾空白。
std::wstring Trim(const std::wstring& value) {
  std::size_t begin = 0;
  std::size_t end = value.size();
  while (begin < end && iswspace(value[begin])) ++begin;
  while (end > begin && iswspace(value[end - 1])) --end;
  return value.substr(begin, end - begin);
}

/// 校验图片尺寸，阻断解码资源失控。
void ValidateSize(UINT width, UINT height) {
  if (width == 0 || height == 0 || width > 32768 || height > 32768 ||
      static_cast<std::uint64_t>(width) * height > 100000000ULL) {
    Fail(ErrorCode::kInvalid, "图片尺寸不符合当前限制");
  }
}

/// 创建 WIC 工厂。
ComPtr<IWICImagingFactory> CreateWicFactory() {
  ComPtr<IWICImagingFactory> factory;
  if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr,
                              CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) {
    Fail(ErrorCode::kSecurity, "无法初始化图像转换");
  }
  return factory;
}

/// 从内存流创建 WIC 解码器帧。
ComPtr<IWICBitmapSource> DecodeContainer(IWICImagingFactory* factory,
                                         const Bytes& encoded) {
  HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, encoded.size());
  if (memory == nullptr) Fail(ErrorCode::kInvalid, "无法读取图片");
  void* target = GlobalLock(memory);
  if (target == nullptr) {
    GlobalFree(memory);
    Fail(ErrorCode::kInvalid, "无法读取图片");
  }
  std::memcpy(target, encoded.data(), encoded.size());
  GlobalUnlock(memory);
  ComPtr<IStream> stream;
  if (FAILED(CreateStreamOnHGlobal(memory, TRUE, &stream))) {
    GlobalFree(memory);
    Fail(ErrorCode::kInvalid, "无法读取图片");
  }
  ComPtr<IWICBitmapDecoder> decoder;
  if (FAILED(factory->CreateDecoderFromStream(
          stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder))) {
    Fail(ErrorCode::kInvalid, "图片格式无法识别");
  }
  ComPtr<IWICBitmapFrameDecode> frame;
  if (FAILED(decoder->GetFrame(0, &frame))) {
    Fail(ErrorCode::kInvalid, "图片帧无法读取");
  }
  ComPtr<IWICBitmapSource> source;
  if (FAILED(frame.As(&source))) Fail(ErrorCode::kInvalid, "图片帧无法读取");
  return source;
}

/// 校验颜色掩码非空、连续且未超出像素位宽。
bool ValidColorMask(DWORD mask, UINT bits) {
  if (mask == 0 || (bits == 16 && (mask >> 16) != 0)) return false;
  while ((mask & 1) == 0) mask >>= 1;
  return (static_cast<std::uint64_t>(mask) &
          (static_cast<std::uint64_t>(mask) + 1)) == 0;
}

/// 将连续位掩码表示的颜色分量缩放到八位，兼容非标准 BGRA 掩码。
BYTE DibChannel(DWORD pixel, DWORD mask) {
  while ((mask & 1) == 0) {
    pixel >>= 1;
    mask >>= 1;
  }
  return static_cast<BYTE>((static_cast<std::uint64_t>(pixel & mask) * 255 +
                            mask / 2) / mask);
}

/// 将 DIB 转换为 WIC 位图源，并保留明确声明的透明通道。
ComPtr<IWICBitmapSource> DecodeDib(IWICImagingFactory* factory,
                                   const Bytes& dib) {
  if (dib.size() < sizeof(BITMAPINFOHEADER)) {
    Fail(ErrorCode::kInvalid, "DIB 数据不完整");
  }
  const auto* header = reinterpret_cast<const BITMAPINFOHEADER*>(dib.data());
  if (header->biSize < sizeof(BITMAPINFOHEADER) || header->biSize > dib.size() ||
      header->biWidth <= 0 || header->biHeight == 0 || header->biPlanes != 1 ||
      (header->biCompression != BI_RGB && header->biCompression != BI_BITFIELDS) ||
      (header->biBitCount != 1 && header->biBitCount != 4 &&
       header->biBitCount != 8 && header->biBitCount != 16 &&
       header->biBitCount != 24 && header->biBitCount != 32)) {
    Fail(ErrorCode::kInvalid, "DIB 头无效");
  }
  // 先用宽整数处理负高度，再检查资源限制，避免 INT_MIN 取绝对值溢出。
  const auto height = static_cast<UINT>(header->biHeight < 0
      ? -static_cast<std::int64_t>(header->biHeight) : header->biHeight);
  const auto width = static_cast<UINT>(header->biWidth);
  ValidateSize(width, height);
  std::size_t palette = 0;
  if (header->biBitCount <= 8) {
    const DWORD colors = header->biClrUsed == 0
                             ? (1u << header->biBitCount)
                             : header->biClrUsed;
    if (colors > (1u << header->biBitCount)) {
      Fail(ErrorCode::kInvalid, "DIB 调色板无效");
    }
    palette = static_cast<std::size_t>(colors) * 4;
  } else if (header->biCompression == BI_BITFIELDS &&
             header->biSize == sizeof(BITMAPINFOHEADER)) {
    palette = 12;
  }
  const std::size_t offset = header->biSize + palette;
  const std::size_t row =
      ((static_cast<std::size_t>(header->biWidth) * header->biBitCount + 31) / 32) *
      4;
  const std::size_t pixels = row * height;
  if (offset > dib.size() || pixels > dib.size() - offset) {
    Fail(ErrorCode::kInvalid, "DIB 像素数据不完整");
  }
  // 显式声明透明掩码的 V4/V5 图片直接交给 WIC，避免 GDI 转换丢弃透明通道。
  if (header->biSize >= sizeof(BITMAPV4HEADER) &&
      (header->biBitCount == 16 || header->biBitCount == 32)) {
    const auto* v4 = reinterpret_cast<const BITMAPV4HEADER*>(dib.data());
    // BI_RGB 的 V4/V5 头可以把 RGB 掩码留空，只有明确声明掩码时才走自定义转换。
    if (UsesDibColorMasks(header->biCompression == BI_BITFIELDS, v4->bV4RedMask,
                          v4->bV4GreenMask, v4->bV4BlueMask,
                          v4->bV4AlphaMask)) {
      DWORD used = 0;
      for (const DWORD mask : {v4->bV4RedMask, v4->bV4GreenMask,
                               v4->bV4BlueMask, v4->bV4AlphaMask}) {
        if (!ValidColorMask(mask, header->biBitCount) || (used & mask) != 0) {
          Fail(ErrorCode::kInvalid, "DIB 颜色掩码无效");
        }
        used |= mask;
      }
      const UINT stride = width * 4;
      const UINT buffer_size = stride * height;
      Bytes top_down(buffer_size);
      for (UINT y = 0; y < height; ++y) {
        const UINT source_y = header->biHeight > 0 ? height - 1 - y : y;
        const auto* source = dib.data() + offset + source_y * row;
        if (header->biBitCount == 32 && v4->bV4RedMask == 0x00FF0000 &&
            v4->bV4GreenMask == 0x0000FF00 && v4->bV4BlueMask == 0x000000FF &&
            v4->bV4AlphaMask == 0xFF000000) {
          std::memcpy(top_down.data() + y * stride, source, stride);
          continue;
        }
        for (UINT x = 0; x < width; ++x) {
          DWORD pixel = 0;
          std::memcpy(&pixel, source + x * (header->biBitCount / 8),
                      header->biBitCount / 8);
          auto* target = top_down.data() + y * stride + x * 4;
          target[0] = DibChannel(pixel, v4->bV4BlueMask);
          target[1] = DibChannel(pixel, v4->bV4GreenMask);
          target[2] = DibChannel(pixel, v4->bV4RedMask);
          target[3] = DibChannel(pixel, v4->bV4AlphaMask);
        }
      }
      ComPtr<IWICBitmap> bitmap;
      if (FAILED(factory->CreateBitmapFromMemory(
              width, height, GUID_WICPixelFormat32bppBGRA,
              stride, buffer_size,
              top_down.data(), &bitmap))) {
        Fail(ErrorCode::kInvalid, "DIB 透明图片转换失败");
      }
      ComPtr<IWICBitmapSource> result;
      if (FAILED(bitmap.As(&result))) Fail(ErrorCode::kInvalid, "DIB 转换失败");
      return result;
    }
  }
  HDC screen = GetDC(nullptr);
  if (screen == nullptr) Fail(ErrorCode::kInvalid, "无法读取 DIB");
  HBITMAP bitmap = CreateDIBitmap(
      screen, header, CBM_INIT, dib.data() + offset,
      reinterpret_cast<const BITMAPINFO*>(header), DIB_RGB_COLORS);
  ReleaseDC(nullptr, screen);
  if (bitmap == nullptr) Fail(ErrorCode::kInvalid, "DIB 转换失败");
  GdiPtr holder(bitmap);
  ComPtr<IWICBitmap> source;
  if (FAILED(factory->CreateBitmapFromHBITMAP(
          bitmap, nullptr, WICBitmapIgnoreAlpha, &source))) {
    Fail(ErrorCode::kInvalid, "DIB 转换失败");
  }
  ComPtr<IWICBitmapSource> result;
  if (FAILED(source.As(&result))) Fail(ErrorCode::kInvalid, "DIB 转换失败");
  return result;
}

/// 将位图源编码为有界 PNG。
Bytes EncodePng(IWICImagingFactory* factory, IWICBitmapSource* source,
                std::size_t limit) {
  UINT width = 0;
  UINT height = 0;
  if (FAILED(source->GetSize(&width, &height))) {
    Fail(ErrorCode::kInvalid, "无法读取图片尺寸");
  }
  ValidateSize(width, height);
  ComPtr<IStream> stream;
  HGLOBAL memory = nullptr;
  if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) {
    Fail(ErrorCode::kStorage, "无法创建图片输出流");
  }
  ComPtr<IWICBitmapEncoder> encoder;
  if (FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
      FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache))) {
    Fail(ErrorCode::kStorage, "无法创建 PNG 编码器");
  }
  ComPtr<IWICBitmapFrameEncode> frame;
  if (FAILED(encoder->CreateNewFrame(&frame, nullptr)) ||
      FAILED(frame->Initialize(nullptr)) ||
      FAILED(frame->WriteSource(source, nullptr)) || FAILED(frame->Commit()) ||
      FAILED(encoder->Commit())) {
    Fail(ErrorCode::kInvalid, "PNG 编码失败");
  }
  if (FAILED(GetHGlobalFromStream(stream.Get(), &memory)) || memory == nullptr) {
    Fail(ErrorCode::kStorage, "无法读取 PNG 输出");
  }
  STATSTG statistics{};
  if (FAILED(stream->Stat(&statistics, STATFLAG_NONAME))) {
    Fail(ErrorCode::kStorage, "无法读取 PNG 长度");
  }
  const auto size = statistics.cbSize.QuadPart;
  if (size == 0 || size > limit) {
    Fail(ErrorCode::kInvalid, "图片超过当前大小限制");
  }
  const void* data = GlobalLock(memory);
  if (data == nullptr) Fail(ErrorCode::kStorage, "无法读取 PNG 输出");
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  Bytes output(bytes, bytes + size);
  GlobalUnlock(memory);
  return output;
}

/// 将 PNG 转换为 CF_DIBV5 所需的 BGRA 数据。
Bytes DibFromPng(IWICImagingFactory* factory, const Bytes& png) {
  ComPtr<IWICBitmapSource> source = DecodeContainer(factory, png);
  UINT width = 0;
  UINT height = 0;
  if (FAILED(source->GetSize(&width, &height))) {
    Fail(ErrorCode::kInvalid, "无法读取图片尺寸");
  }
  ValidateSize(width, height);
  ComPtr<IWICFormatConverter> converter;
  if (FAILED(factory->CreateFormatConverter(&converter)) ||
      FAILED(converter->Initialize(source.Get(), GUID_WICPixelFormat32bppBGRA,
                                   WICBitmapDitherTypeNone, nullptr, 0,
                                   WICBitmapPaletteTypeCustom))) {
    Fail(ErrorCode::kInvalid, "图片格式无法转换");
  }
  const UINT stride = width * 4;
  const UINT size = stride * height;
  Bytes pixels(size);
  if (FAILED(converter->CopyPixels(nullptr, stride, size, pixels.data()))) {
    Fail(ErrorCode::kInvalid, "图片像素无法读取");
  }
  BITMAPV5HEADER header{};
  header.bV5Size = sizeof(BITMAPV5HEADER);
  header.bV5Width = static_cast<LONG>(width);
  header.bV5Height = static_cast<LONG>(height);
  header.bV5Planes = 1;
  header.bV5BitCount = 32;
  header.bV5Compression = BI_BITFIELDS;
  header.bV5SizeImage = size;
  header.bV5RedMask = 0x00FF0000;
  header.bV5GreenMask = 0x0000FF00;
  header.bV5BlueMask = 0x000000FF;
  header.bV5AlphaMask = 0xFF000000;
  header.bV5CSType = LCS_sRGB;
  header.bV5Intent = LCS_GM_IMAGES;
  Bytes output(sizeof(BITMAPV5HEADER) + size);
  std::memcpy(output.data(), &header, sizeof(header));
  // DIB 正高度要求自底向上存储，WIC 返回自上而下像素。
  for (UINT row = 0; row < height; ++row) {
    std::memcpy(output.data() + sizeof(BITMAPV5HEADER) + row * stride,
                pixels.data() + (height - 1 - row) * stride, stride);
  }
  return output;
}

/// 解码输入并编码为 PNG。
Bytes NormalizeWithFactory(IWICImagingFactory* factory, const Bytes& encoded,
                           bool is_png, std::size_t limit, bool container) {
  ComPtr<IWICBitmapSource> source =
      container ? DecodeContainer(factory, encoded)
                : (is_png ? DecodeContainer(factory, encoded)
                          : DecodeDib(factory, encoded));
  return EncodePng(factory, source.Get(), limit);
}

/// 图片任务类型。
enum class ImageTaskKind { kCapture, kWrite, kSelect };

/// 后台图片任务。
struct ImageTask {
  ImageTaskKind kind = ImageTaskKind::kCapture;
  Bytes data;
  bool is_png = false;
  bool container = false;
  std::uint64_t count = 0;
  std::int64_t tick = 0;
  int generation = 0;
  std::string reason;
  Json content;
  std::optional<std::int64_t> expected;
  ClipboardService::WriteCompletion write_done;
  std::filesystem::path path;
  ClipboardService::ImageCompletion image_done;
};

/// 后台线程需要的最小主线程提交数据。
struct PreparedWrite {
  std::string kind;
  std::wstring text;
  Bytes png;
  Bytes dib;
  std::optional<std::int64_t> expected;
  ClipboardService::WriteCompletion done;
  std::int64_t deadline = 0;
};

}  // namespace

struct ClipboardService::Impl {
  /// 建立唯一图片线程，不读取任何正文。
  Impl(HWND window, EventCallback callback)
      : owner(window),
        emit(std::move(callback)),
        marker_format(RegisterClipboardFormatW(L"ZClip.Origin")),
        png_format(RegisterClipboardFormatW(L"PNG")),
        concealed_format(
            RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing")),
        hidden_format(RegisterClipboardFormatW(L"org.nspasteboard.ConcealedType")),
        history_format(RegisterClipboardFormatW(L"CanIncludeInClipboardHistory")),
        cloud_format(RegisterClipboardFormatW(L"CanUploadToCloudClipboard")),
        last_raw(GetClipboardSequenceNumber()),
        last_local_tick(MonotonicMillis()) {
    if (marker_format == 0 || png_format == 0) {
      Fail(ErrorCode::kStorage, "无法注册剪贴板格式");
    }
    worker = std::thread([this] { WorkerLoop(); });
  }

  ~Impl() { Shutdown(); }

  /// 返回当前扩展变化编号并处理 DWORD 回绕。
  std::uint64_t CurrentExtended() {
    const DWORD raw = GetClipboardSequenceNumber();
    if (raw < last_raw) ++epoch;
    last_raw = raw;
    return (static_cast<std::uint64_t>(epoch) << 32) | raw;
  }

  /// 更新观察编号和最近本机操作时间。
  std::uint64_t TouchSequence() {
    const std::uint64_t current = CurrentExtended();
    if (current != observed) {
      if (current != written) last_local_tick = MonotonicMillis();
      observed = current;
    }
    return current;
  }

  /// 构造操作标识。
  Json Operation() const {
    return {
        {"boot", boot},
        {"count", static_cast<std::int64_t>(captured)},
    };
  }

  /// 主线程排入一个短任务并唤醒消息循环。
  /// 任务参数为 false 表示服务已停止，任务只需给调用方返回失败结果。
  void PostMain(std::function<void(bool)> task) {
    {
      std::lock_guard<std::mutex> lock(main_mutex);
      if (main_accepting) {
        main_tasks.push_back(std::move(task));
        PostMessageW(owner, ClipboardService::kMainTaskMessage, 0, 0);
        return;
      }
    }
    // 停止后不再进入消息循环，直接给出失败结果。
    task(false);
  }

  /// 确保重试计时器存在。
  void EnsureTimer() {
    if (!timer_active) {
      timer_active = SetTimer(owner, kRetryTimer, 20, nullptr) != 0;
    }
  }

  /// 没有等待任务时释放计时器。
  void CancelTimerIfIdle() {
    if (!pending_read.has_value() && write_queue.empty() && timer_active) {
      KillTimer(owner, kRetryTimer);
      timer_active = false;
    }
  }

  /// 判断剪贴板项目是否明确拒绝监控。
  bool Hidden() const {
    if ((concealed_format != 0 &&
         IsClipboardFormatAvailable(concealed_format)) ||
        (hidden_format != 0 && IsClipboardFormatAvailable(hidden_format))) {
      return true;
    }
    for (const UINT format : {history_format, cloud_format}) {
      if (format != 0 && IsClipboardFormatAvailable(format)) {
        const auto value = DwordFromClipboard(format);
        if (value.has_value() && *value == 0) return true;
      }
    }
    return false;
  }

  /// 提交一次读取；旧的重试被最新变化替换。
  void ScheduleRead(std::uint64_t count, const std::string& reason) {
    pending_read = PendingRead{count, reason, generation,
                               MonotonicMillis() + kRetryWindowMillis};
    AttemptRead();
  }

  /// 尝试打开剪贴板并读取稳定快照。
  void AttemptRead() {
    if (!pending_read.has_value()) return;
    const PendingRead request = *pending_read;
    if (!enabled || request.generation != generation ||
        (request.count & 0xFFFFFFFFULL) != GetClipboardSequenceNumber()) {
      pending_read.reset();
      CancelTimerIfIdle();
      return;
    }
    if (!OpenClipboard(owner)) {
      if (MonotonicMillis() >= request.deadline) {
        pending_read.reset();
        CancelTimerIfIdle();
      } else {
        EnsureTimer();
      }
      return;
    }
    const std::int64_t tick = MonotonicMillis();
    bool image = false;
    Bytes image_bytes;
    bool image_is_png = false;
    try {
      if ((request.count & 0xFFFFFFFFULL) != GetClipboardSequenceNumber() ||
          IsClipboardFormatAvailable(marker_format)) {
        CloseClipboard();
        pending_read.reset();
        CancelTimerIfIdle();
        return;
      }
      if (Hidden()) {
        CloseClipboard();
        pending_read.reset();
        CancelTimerIfIdle();
        return;
      }
      if (IsClipboardFormatAvailable(CF_HDROP)) {
        CloseClipboard();
        pending_read.reset();
        CancelTimerIfIdle();
        EmitError("本版不采集文件，请复制文字、链接或图片内容");
        return;
      }
      if (IsClipboardFormatAvailable(png_format)) {
        const auto data = BytesFromClipboard(png_format);
        if (data.has_value()) {
          image = true;
          image_is_png = true;
          image_bytes = *data;
        }
      }
      if (!image && (IsClipboardFormatAvailable(CF_DIBV5) ||
                     IsClipboardFormatAvailable(CF_DIB))) {
        const UINT format = IsClipboardFormatAvailable(CF_DIBV5) ? CF_DIBV5 : CF_DIB;
        const auto data = BytesFromClipboard(format);
        if (data.has_value()) {
          image = true;
          image_is_png = false;
          image_bytes = *data;
        }
      }
      if (image) {
        if ((request.count & 0xFFFFFFFFULL) != GetClipboardSequenceNumber()) {
          CloseClipboard();
          pending_read.reset();
          CancelTimerIfIdle();
          return;
        }
        CloseClipboard();
        SubmitCapture(std::move(image_bytes), image_is_png, request, tick);
        pending_read.reset();
        CancelTimerIfIdle();
        return;
      }
      if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        bool too_large = false;
        const auto text = TextFromClipboard(text_limit.load(), &too_large);
        if (too_large) {
          CloseClipboard();
          pending_read.reset();
          CancelTimerIfIdle();
          EmitError("文本超过当前大小限制，未采集");
          return;
        }
        if (!text.has_value()) {
          CloseClipboard();
          pending_read.reset();
          CancelTimerIfIdle();
          return;
        }
        if ((request.count & 0xFFFFFFFFULL) != GetClipboardSequenceNumber()) {
          CloseClipboard();
          pending_read.reset();
          CancelTimerIfIdle();
          return;
        }
        CloseClipboard();
        EmitText(*text, request, tick);
        pending_read.reset();
        CancelTimerIfIdle();
        return;
      }
      CloseClipboard();
      if (CountClipboardFormats() > 0) {
        EmitError("这次剪贴板格式暂不支持，未创建历史");
      }
    } catch (...) {
      CloseClipboard();
      pending_read.reset();
      CancelTimerIfIdle();
      EmitError("剪贴板读取失败，未创建历史");
      return;
    }
    pending_read.reset();
    CancelTimerIfIdle();
  }

  /// 待处理的剪贴板读取请求。
  struct PendingRead {
    std::uint64_t count = 0;
    std::string reason;
    int generation = 0;
    std::int64_t deadline = 0;
  };

  /// 转换并发布文本内容。
  void EmitText(const std::wstring& text, const PendingRead& request,
                std::int64_t tick) {
    const std::wstring trimmed = Trim(text);
    if (trimmed.empty()) return;
    const std::string utf8 = Utf8FromWide(text);
    if (utf8.size() > text_limit.load()) {
      EmitError("文本超过当前大小限制，未采集");
      return;
    }
    emit({
        {"type", "clipboard"},
        {"tick", tick},
        {"operation",
         {{"boot", boot}, {"count", static_cast<std::int64_t>(request.count)}}},
        {"reason", request.reason},
        {"content",
         {{"kind", IsHttpLink(trimmed) ? "link" : "text"}, {"text", utf8}}},
    });
  }

  /// 发布受控错误，不包含剪贴板正文。
  void EmitError(const char* message) {
    emit({{"type", "error"}, {"message", message}});
  }

  /// 提交图片转换任务，只保留最新等待项。
  void SubmitCapture(Bytes data, bool is_png, const PendingRead& request,
                     std::int64_t tick) {
    ImageTask task;
    task.kind = ImageTaskKind::kCapture;
    task.data = std::move(data);
    task.is_png = is_png;
    task.count = request.count;
    task.tick = tick;
    task.generation = request.generation;
    task.reason = request.reason;
    {
      std::lock_guard<std::mutex> lock(worker_mutex);
      const auto remove_from = std::remove_if(
          tasks.begin(), tasks.end(), [](const ImageTask& existing) {
            return existing.kind == ImageTaskKind::kCapture;
          });
      tasks.erase(remove_from, tasks.end());
      tasks.push_back(std::move(task));
    }
    worker_condition.notify_one();
  }

  /// 提交图片写入转换任务。
  void SubmitWrite(Json content, std::optional<std::int64_t> expected,
                   WriteCompletion done) {
    ImageTask task;
    task.kind = ImageTaskKind::kWrite;
    task.content = std::move(content);
    task.expected = expected;
    task.write_done = std::move(done);
    {
      std::lock_guard<std::mutex> lock(worker_mutex);
      tasks.push_back(std::move(task));
    }
    worker_condition.notify_one();
  }

  /// 提交图片选择转换任务。
  void SubmitSelect(std::filesystem::path path, ImageCompletion done) {
    ImageTask task;
    task.kind = ImageTaskKind::kSelect;
    task.path = std::move(path);
    task.image_done = std::move(done);
    {
      std::lock_guard<std::mutex> lock(worker_mutex);
      tasks.push_back(std::move(task));
    }
    worker_condition.notify_one();
  }

  /// 图片线程主循环；只处理有界任务并回到主线程提交窗口操作。
  void WorkerLoop() {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = SUCCEEDED(com);
    try {
      const auto factory = CreateWicFactory();
      while (true) {
        ImageTask task;
        {
          std::unique_lock<std::mutex> lock(worker_mutex);
          worker_condition.wait(lock, [this] { return stopping || !tasks.empty(); });
          if (stopping) break;
          task = std::move(tasks.front());
          tasks.pop_front();
        }
        if (task.kind == ImageTaskKind::kCapture) {
          try {
            const Bytes png =
                NormalizeWithFactory(factory.Get(), task.data, task.is_png,
                                     image_limit.load(), false);
            if (!enabled.load() || task.generation != generation.load() ||
                (task.count & 0xFFFFFFFFULL) != GetClipboardSequenceNumber()) {
              continue;
            }
            emit({
                {"type", "clipboard"},
                {"tick", task.tick},
                {"operation",
                 {{"boot", boot},
                  {"count", static_cast<std::int64_t>(task.count)}}},
                {"reason", task.reason},
                {"content",
                 {{"kind", "image"}, {"png", Base64Encode(png)}}},
            });
          } catch (const std::exception&) {
            emit({{"type", "error"},
                  {"message", "图片格式、尺寸或大小不符合当前限制"}});
          }
          continue;
        }
        if (task.kind == ImageTaskKind::kWrite) {
          try {
            if (task.content.value("kind", std::string()) != "image") {
              throw NativeError(ErrorCode::kInvalid, "图片内容无效");
            }
            const Bytes png =
                Base64Decode(task.content.at("png").get<std::string>());
            if (png.size() > image_limit.load()) {
              throw NativeError(ErrorCode::kInvalid, "图片超过当前大小限制");
            }
            const Bytes dib = DibFromPng(factory.Get(), png);
            PostMain([this, png, dib, expected = task.expected,
                      done = std::move(task.write_done)](bool run) mutable {
              if (!run) {
                if (done) done(false);
                return;
              }
              QueuePreparedWrite(PreparedWrite{"image", {}, png, dib, expected,
                                               std::move(done)});
            });
          } catch (const std::exception&) {
            if (task.write_done) {
              PostMain([done = std::move(task.write_done)](bool) mutable {
                done(false);
              });
            }
          }
          continue;
        }
        if (task.kind == ImageTaskKind::kSelect) {
          try {
            std::ifstream file(task.path, std::ios::binary);
            if (!file) throw NativeError(ErrorCode::kStorage, "无法读取图片");
            file.seekg(0, std::ios::end);
            const std::streamoff size = file.tellg();
            if (size <= 0 || size > 64 * 1024 * 1024) {
              throw NativeError(ErrorCode::kInvalid, "图片文件过大");
            }
            file.seekg(0, std::ios::beg);
            Bytes bytes(static_cast<std::size_t>(size));
            file.read(reinterpret_cast<char*>(bytes.data()),
                      static_cast<std::streamsize>(size));
            if (!file) throw NativeError(ErrorCode::kStorage, "无法读取图片");
            const Bytes png = NormalizeWithFactory(
                factory.Get(), bytes, false, image_limit.load(), true);
            PostMain([done = std::move(task.image_done), png](bool run) mutable {
              if (!done) return;
              if (!run) {
                done(std::nullopt);
                return;
              }
              done(Json{{"kind", "image"}, {"png", Base64Encode(png)}});
            });
          } catch (const std::exception&) {
            // 图片损坏或超限要明确提示，与用户取消选择区分开。
            emit({{"type", "error"},
                  {"message", "所选图片格式、尺寸或大小不符合当前限制"}});
            if (task.image_done) {
              PostMain([done = std::move(task.image_done)](bool) mutable {
                done(std::nullopt);
              });
            }
          }
        }
      }
    } catch (const std::exception&) {
      emit({{"type", "error"}, {"message", "图片处理线程不可用"}});
    }
    if (uninitialize) CoUninitialize();
  }

  /// 执行主线程中的剪贴板短任务。
  void DrainMainTasks() {
    std::deque<std::function<void(bool)>> pending;
    {
      std::lock_guard<std::mutex> lock(main_mutex);
      pending.swap(main_tasks);
    }
    for (auto& task : pending) {
      try {
        task(true);
      } catch (...) {
        // 主线程任务失败由各自受控回调反馈，不输出敏感信息。
      }
    }
  }

  /// 记录一次待提交写入；图片转换完成后也从这里进入。
  /// 写入按到达顺序串行执行，队列满时拒绝新请求而不是取消正在重试的写入。
  void QueuePreparedWrite(PreparedWrite request) {
    if (stopping.load() || write_queue.size() >= kMaximumPendingWrites) {
      if (request.done) request.done(false);
      return;
    }
    request.deadline = 0;
    write_queue.push_back(std::move(request));
    // 已有写入在重试时由计时器继续推进，避免重入打乱顺序。
    if (write_queue.size() == 1) AttemptWrite();
  }

  /// 依次处理待写队列；队首占用时有限重试，到期后失败并继续下一项。
  void AttemptWrite() {
    while (!write_queue.empty()) {
      PreparedWrite& head = write_queue.front();
      // 重试窗口从成为队首时开始计算，排队等待不消耗窗口。
      if (head.deadline == 0) head.deadline = MonotonicMillis() + kRetryWindowMillis;
      if (!OpenClipboard(owner)) {
        if (MonotonicMillis() < head.deadline) {
          EnsureTimer();
          return;
        }
        PreparedWrite expired = std::move(head);
        write_queue.pop_front();
        if (expired.done) expired.done(false);
        continue;
      }
      PreparedWrite request = std::move(head);
      write_queue.pop_front();
      CommitWrite(request);
    }
    CancelTimerIfIdle();
  }

  /// 在已打开的剪贴板上提交单个写入并关闭剪贴板，最后回调结果。
  void CommitWrite(PreparedWrite& request) {
    bool success = false;
    try {
      if (request.expected.has_value() &&
          CurrentExtended() != static_cast<std::uint64_t>(*request.expected)) {
        CloseClipboard();
        if (request.done) request.done(false);
        return;
      }
      if (!EmptyClipboard()) throw NativeError(ErrorCode::kStorage, "无法清空剪贴板");
      const std::wstring token = WideFromUtf8(NewId());
      HGLOBAL marker = GlobalAlloc(GMEM_MOVEABLE,
                                   (token.size() + 1) * sizeof(wchar_t));
      if (marker == nullptr) throw NativeError(ErrorCode::kStorage, "无法写入来源标记");
      void* marker_data = GlobalLock(marker);
      if (marker_data == nullptr) {
        GlobalFree(marker);
        throw NativeError(ErrorCode::kStorage, "无法写入来源标记");
      }
      std::memcpy(marker_data, token.c_str(), (token.size() + 1) * sizeof(wchar_t));
      GlobalUnlock(marker);
      if (SetClipboardData(marker_format, marker) == nullptr) {
        GlobalFree(marker);
        throw NativeError(ErrorCode::kStorage, "无法写入来源标记");
      }
      if (request.kind == "image") {
        HGLOBAL png = GlobalAlloc(GMEM_MOVEABLE, request.png.size());
        if (png == nullptr) throw NativeError(ErrorCode::kStorage, "无法写入图片");
        void* png_data = GlobalLock(png);
        if (png_data == nullptr) {
          GlobalFree(png);
          throw NativeError(ErrorCode::kStorage, "无法写入图片");
        }
        std::memcpy(png_data, request.png.data(), request.png.size());
        GlobalUnlock(png);
        if (SetClipboardData(png_format, png) == nullptr) {
          GlobalFree(png);
          throw NativeError(ErrorCode::kStorage, "无法写入图片");
        }
        if (!request.dib.empty()) {
          HGLOBAL dib = GlobalAlloc(GMEM_MOVEABLE, request.dib.size());
          if (dib == nullptr) throw NativeError(ErrorCode::kStorage, "无法写入图片");
          void* dib_data = GlobalLock(dib);
          if (dib_data == nullptr) {
            GlobalFree(dib);
            throw NativeError(ErrorCode::kStorage, "无法写入图片");
          }
          std::memcpy(dib_data, request.dib.data(), request.dib.size());
          GlobalUnlock(dib);
          if (SetClipboardData(CF_DIBV5, dib) == nullptr) {
            GlobalFree(dib);
            throw NativeError(ErrorCode::kStorage, "无法写入图片");
          }
        }
      } else {
        HGLOBAL text = GlobalAlloc(GMEM_MOVEABLE,
                                   (request.text.size() + 1) * sizeof(wchar_t));
        if (text == nullptr) throw NativeError(ErrorCode::kStorage, "无法写入文本");
        void* text_data = GlobalLock(text);
        if (text_data == nullptr) {
          GlobalFree(text);
          throw NativeError(ErrorCode::kStorage, "无法写入文本");
        }
        std::memcpy(text_data, request.text.c_str(),
                    (request.text.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(text);
        if (SetClipboardData(CF_UNICODETEXT, text) == nullptr) {
          GlobalFree(text);
          throw NativeError(ErrorCode::kStorage, "无法写入文本");
        }
      }
      success = true;
    } catch (const std::exception&) {
      success = false;
    }
    CloseClipboard();
    if (success) {
      written = CurrentExtended();
      observed = written;
      // 来源标记负责抑制自身写入；不把 captured 直接推进到 written，
      // 避免在关闭剪贴板后正好发生的新复制被误当作自身操作跳过。
      if (!request.expected.has_value()) last_local_tick = MonotonicMillis();
    }
    if (request.done) request.done(success);
  }

  /// 读取当前正文并提交写入。
  void StartTextWrite(Json content, std::optional<std::int64_t> expected,
                      WriteCompletion done) {
    const std::string kind = content.value("kind", std::string());
    const std::string text = content.value("text", std::string());
    if (kind != "text" && kind != "link") {
      if (done) done(false);
      return;
    }
    if (text.size() > text_limit.load()) {
      if (done) done(false);
      return;
    }
    QueuePreparedWrite(PreparedWrite{kind, WideFromUtf8(text), {}, {}, expected,
                                     std::move(done)});
  }

  /// 判断选图失败是否为用户主动取消。
  static bool Cancelled(HRESULT result) {
    return result == HRESULT_FROM_WIN32(ERROR_CANCELLED);
  }

  /// 打开系统图片选择器；取消只返回空结果，系统错误额外发出受控错误事件。
  void OpenImageDialog(ImageCompletion done) {
    if (stopping.load()) {
      if (done) done(std::nullopt);
      return;
    }
    ComPtr<IFileOpenDialog> dialog;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&dialog)))) {
      EmitError("无法打开图片选择器");
      if (done) done(std::nullopt);
      return;
    }
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST |
                       FOS_PATHMUSTEXIST);
    COMDLG_FILTERSPEC filters[] = {{L"图片", L"*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp"}};
    dialog->SetFileTypes(1, filters);
    // 模态对话框期间消息循环可能销毁服务；返回后先检查存活标记，失效即不再访问成员。
    const std::shared_ptr<std::atomic<bool>> guard = alive;
    const HRESULT shown = dialog->Show(owner);
    if (!guard->load()) return;
    if (FAILED(shown)) {
      if (!Cancelled(shown)) EmitError("无法打开图片选择器");
      if (done) done(std::nullopt);
      return;
    }
    ComPtr<IShellItem> item;
    if (FAILED(dialog->GetResult(&item))) {
      EmitError("无法读取所选图片");
      if (done) done(std::nullopt);
      return;
    }
    PWSTR path = nullptr;
    if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) || path == nullptr) {
      EmitError("无法读取所选图片");
      if (done) done(std::nullopt);
      return;
    }
    std::filesystem::path selected(path);
    CoTaskMemFree(path);
    SubmitSelect(std::move(selected), std::move(done));
  }

  /// 停止监听、结束全部等待回调并关闭图片线程，调用方不会永久挂起。
  void Shutdown() {
    {
      // 与 WorkerLoop 的等待条件共用锁，避免停止通知在检查与等待之间丢失。
      std::lock_guard<std::mutex> lock(worker_mutex);
      if (stopping.exchange(true)) return;
    }
    alive->store(false);
    if (enabled.exchange(false)) RemoveClipboardFormatListener(owner);
    ++generation;
    pending_read.reset();
    if (timer_active) {
      KillTimer(owner, kRetryTimer);
      timer_active = false;
    }
    worker_condition.notify_all();
    if (worker.joinable()) worker.join();
    // 图片线程已退出，剩余后台任务直接按失败结束。
    std::deque<ImageTask> unfinished;
    {
      std::lock_guard<std::mutex> lock(worker_mutex);
      unfinished.swap(tasks);
    }
    for (auto& task : unfinished) {
      if (task.write_done) task.write_done(false);
      if (task.image_done) task.image_done(std::nullopt);
    }
    std::deque<std::function<void(bool)>> pending;
    {
      std::lock_guard<std::mutex> lock(main_mutex);
      main_accepting = false;
      pending.swap(main_tasks);
    }
    for (auto& task : pending) task(false);
    // 回调期间可能再次提交写入，统一按失败结束。
    std::deque<PreparedWrite> writes;
    writes.swap(write_queue);
    for (auto& request : writes) {
      if (request.done) request.done(false);
    }
  }

  HWND owner;
  EventCallback emit;
  UINT marker_format;
  UINT png_format;
  UINT concealed_format;
  UINT hidden_format;
  UINT history_format;
  UINT cloud_format;
  std::string boot;
  std::uint32_t epoch = 0;
  DWORD last_raw = 0;
  std::uint64_t observed = 0;
  std::uint64_t captured = 0;
  std::uint64_t written = 0;
  int generation_value = 0;
  std::atomic<int> generation{0};
  std::atomic<bool> enabled{false};
  std::int64_t last_local_tick = 0;
  std::atomic<std::size_t> text_limit{1024 * 1024};
  std::atomic<std::size_t> image_limit{20 * 1024 * 1024};

  std::optional<PendingRead> pending_read;
  /// 主线程串行待写队列，容量受 kMaximumPendingWrites 限制。
  std::deque<PreparedWrite> write_queue;
  bool timer_active = false;
  /// 模态选图期间的存活守卫，Shutdown 时置为 false。
  std::shared_ptr<std::atomic<bool>> alive = std::make_shared<std::atomic<bool>>(true);

  std::mutex worker_mutex;
  std::condition_variable worker_condition;
  std::deque<ImageTask> tasks;
  std::thread worker;
  std::atomic<bool> stopping{false};

  std::mutex main_mutex;
  std::deque<std::function<void(bool)>> main_tasks;
  /// 受 main_mutex 保护；停止后新的主线程任务不再排队。
  bool main_accepting = true;
};

ClipboardService::ClipboardService(HWND owner, EventCallback emit)
    : impl_(std::make_unique<Impl>(owner, std::move(emit))) {}

ClipboardService::~ClipboardService() = default;

void ClipboardService::SetLimits(const Json& capacity) {
  if (!capacity.is_object()) return;
  // 调用方容量只能收紧，不能突破文本 4 MiB 与图片 24 MiB 的硬上限。
  const auto text = capacity.find("textBytes");
  if (text != capacity.end() && text->is_number_integer()) {
    const auto value =
        ClampClipboardLimit(text->get<std::int64_t>(), kMaximumTextBytes);
    if (value.has_value()) impl_->text_limit = *value;
  }
  const auto image = capacity.find("imageBytes");
  if (image != capacity.end() && image->is_number_integer()) {
    const auto value =
        ClampClipboardLimit(image->get<std::int64_t>(), kMaximumImageBytes);
    if (value.has_value()) impl_->image_limit = *value;
  }
}

Json ClipboardService::Capture(bool enabled, bool capture_current) {
  if (enabled && impl_->boot.empty()) impl_->boot = SystemBootIdentity();
  const bool current = impl_->enabled.load();
  if (current != enabled) {
    ++impl_->generation_value;
    impl_->generation.store(impl_->generation_value);
    impl_->enabled.store(enabled);
    if (enabled) {
      if (!AddClipboardFormatListener(impl_->owner)) {
        impl_->enabled.store(false);
        Fail(ErrorCode::kStorage, "无法监听剪贴板变化");
      }
      impl_->captured = impl_->CurrentExtended();
      impl_->observed = impl_->captured;
    } else {
      RemoveClipboardFormatListener(impl_->owner);
      impl_->pending_read.reset();
      impl_->CancelTimerIfIdle();
    }
  }
  const Json operation = impl_->Operation();
  if (enabled && capture_current) {
    impl_->ScheduleRead(impl_->captured, "startup");
  }
  return {{"operation", operation}};
}

Json ClipboardService::Clock() {
  const std::uint64_t count = impl_->TouchSequence();
  return {
      {"tick", MonotonicMillis()},
      {"changeCount", static_cast<std::int64_t>(count)},
      {"lastLocalTick", impl_->last_local_tick},
  };
}

void ClipboardService::Write(
    Json content, std::optional<std::int64_t> expected_change_count,
    WriteCompletion done) {
  // 停止后图片线程已退出，任何写入都直接失败，避免回调永不返回。
  if (!content.is_object() || impl_->stopping.load()) {
    if (done) done(false);
    return;
  }
  const std::string kind = content.value("kind", std::string());
  if (kind == "image") {
    impl_->SubmitWrite(std::move(content), expected_change_count, std::move(done));
    return;
  }
  impl_->StartTextWrite(std::move(content), expected_change_count, std::move(done));
}

void ClipboardService::SelectImage(ImageCompletion done) {
  impl_->OpenImageDialog(std::move(done));
}

void ClipboardService::HandleClipboardUpdate() {
  if (!impl_->enabled.load()) return;
  const std::uint64_t count = impl_->TouchSequence();
  if (count == impl_->captured) return;
  impl_->captured = count;
  impl_->ScheduleRead(count, "change");
}

void ClipboardService::HandleTimer(unsigned int id) {
  if (id != kRetryTimer) return;
  if (impl_->pending_read.has_value()) impl_->AttemptRead();
  if (!impl_->write_queue.empty()) impl_->AttemptWrite();
  impl_->CancelTimerIfIdle();
}

void ClipboardService::HandleMainTaskMessage() { impl_->DrainMainTasks(); }

void ClipboardService::RestoreCheckpoint(const Json& checkpoint) {
  if (!checkpoint.is_object()) return;
  const auto boot = checkpoint.find("boot");
  const auto count = checkpoint.find("count");
  if (boot == checkpoint.end() || !boot->is_string() || count == checkpoint.end() ||
      !count->is_number_integer() || count->get<std::int64_t>() < 0) {
    return;
  }
  if (impl_->boot.empty()) impl_->boot = SystemBootIdentity();
  if (boot->get<std::string>() != impl_->boot) return;
  const std::uint64_t saved = static_cast<std::uint64_t>(count->get<std::int64_t>());
  impl_->epoch = static_cast<std::uint32_t>(saved >> 32);
  impl_->last_raw = GetClipboardSequenceNumber();
  if (impl_->last_raw < (saved & 0xFFFFFFFFULL)) ++impl_->epoch;
}

Bytes ClipboardService::NormalizePng(const Bytes& encoded, bool is_png,
                                     std::size_t limit, bool container) {
  const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  const bool uninitialize = SUCCEEDED(com);
  try {
    Bytes result;
    {
      const auto factory = CreateWicFactory();
      result = NormalizeWithFactory(factory.Get(), encoded, is_png, limit, container);
    }
    if (uninitialize) CoUninitialize();
    return result;
  } catch (...) {
    if (uninitialize) CoUninitialize();
    throw;
  }
}

void ClipboardService::Shutdown() { impl_->Shutdown(); }

}  // namespace zclip::native
