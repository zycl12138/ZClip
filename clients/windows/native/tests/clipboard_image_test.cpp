#include <gtest/gtest.h>
#include <objbase.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <array>
#include <cstring>
#include <limits>

#include "zclip/native/clipboard_service.h"
#include "zclip/native/error.h"

namespace zclip::native {
namespace {

/// 创建两行不同颜色与透明度的内存 DIBV5，不触碰系统剪贴板。
Bytes TransparentDib(bool top_down, bool swapped = false) {
  BITMAPV5HEADER header{};
  header.bV5Size = sizeof(header);
  header.bV5Width = 1;
  header.bV5Height = top_down ? -2 : 2;
  header.bV5Planes = 1;
  header.bV5BitCount = 32;
  header.bV5Compression = BI_BITFIELDS;
  header.bV5RedMask = swapped ? 0x000000FF : 0x00FF0000;
  header.bV5GreenMask = 0x0000FF00;
  header.bV5BlueMask = swapped ? 0x00FF0000 : 0x000000FF;
  header.bV5AlphaMask = 0xFF000000;
  const std::array<std::uint8_t, 4> first =
      swapped ? std::array<std::uint8_t, 4>{255, 0, 0, 128}
              : std::array<std::uint8_t, 4>{0, 0, 255, 128};
  const std::array<std::uint8_t, 4> second{0, 0, 0, 0};
  Bytes bytes(sizeof(header) + 8);
  std::memcpy(bytes.data(), &header, sizeof(header));
  std::memcpy(bytes.data() + sizeof(header),
              top_down ? first.data() : second.data(), 4);
  std::memcpy(bytes.data() + sizeof(header) + 4,
              top_down ? second.data() : first.data(), 4);
  return bytes;
}

/// 为独立 WIC 解码断言管理 COM，保证对象先于 COM 反初始化释放。
class ImageTest : public testing::Test {
 protected:
  /// 为每个测试建立单独的 COM 计数。
  void SetUp() override {
    com_ = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    ASSERT_TRUE(SUCCEEDED(com_));
  }

  /// 释放当前测试的 COM 计数。
  void TearDown() override {
    if (SUCCEEDED(com_)) CoUninitialize();
  }

 private:
  HRESULT com_ = E_FAIL;
};

/// 用独立 WIC PNG 解码器检查颜色、方向及半透明像素，不做自我往返比较。
TEST_F(ImageTest, PreservesDibV5AlphaAndBothRowOrientations) {
  for (const bool top_down : {false, true}) {
    for (const bool swapped : {false, true}) {
      const Bytes png = ClipboardService::NormalizePng(
          TransparentDib(top_down, swapped), false, 1024 * 1024);
      Microsoft::WRL::ComPtr<IWICImagingFactory> factory;
      ASSERT_TRUE(SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr,
                                             CLSCTX_INPROC_SERVER,
                                             IID_PPV_ARGS(&factory))));
      Microsoft::WRL::ComPtr<IWICStream> stream;
      ASSERT_TRUE(SUCCEEDED(factory->CreateStream(&stream)));
      ASSERT_TRUE(SUCCEEDED(stream->InitializeFromMemory(
          const_cast<BYTE *>(png.data()), static_cast<DWORD>(png.size()))));
      Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
      ASSERT_TRUE(SUCCEEDED(factory->CreateDecoderFromStream(
          stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder)));
      Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
      ASSERT_TRUE(SUCCEEDED(decoder->GetFrame(0, &frame)));
      Microsoft::WRL::ComPtr<IWICFormatConverter> converter;
      ASSERT_TRUE(SUCCEEDED(factory->CreateFormatConverter(&converter)));
      ASSERT_TRUE(SUCCEEDED(converter->Initialize(
          frame.Get(), GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone,
          nullptr, 0, WICBitmapPaletteTypeCustom)));
      std::array<BYTE, 8> pixels{};
      ASSERT_TRUE(
          SUCCEEDED(converter->CopyPixels(nullptr, 4, 8, pixels.data())));
      EXPECT_EQ(pixels[2], 255);
      EXPECT_EQ(pixels[3], 128);
      EXPECT_EQ(pixels[7], 0);
      EXPECT_EQ(png[png.size() - 8], 'I');
      EXPECT_EQ(png[png.size() - 7], 'E');
      EXPECT_EQ(png[png.size() - 6], 'N');
      EXPECT_EQ(png[png.size() - 5], 'D');
    }
  }
}

/// 畸形尺寸和截断数据在分配像素或调用 GDI 之前拒绝。
TEST_F(ImageTest, RejectsInvalidDibDimensionsAndTruncatedPixels) {
  for (const LONG height :
       {LONG{0}, LONG{32769}, std::numeric_limits<LONG>::min()}) {
    Bytes dib = TransparentDib(false);
    reinterpret_cast<BITMAPV5HEADER *>(dib.data())->bV5Height = height;
    EXPECT_THROW(ClipboardService::NormalizePng(dib, false, 1024), NativeError);
  }
  Bytes dib = TransparentDib(false);
  dib.pop_back();
  EXPECT_THROW(ClipboardService::NormalizePng(dib, false, 1024), NativeError);
  dib = TransparentDib(false);
  reinterpret_cast<BITMAPV5HEADER *>(dib.data())->bV5Width = 10001;
  reinterpret_cast<BITMAPV5HEADER *>(dib.data())->bV5Height = 10000;
  EXPECT_THROW(ClipboardService::NormalizePng(dib, false, 1024), NativeError);
  dib = TransparentDib(false);
  reinterpret_cast<BITMAPV5HEADER *>(dib.data())->bV5AlphaMask = 0x00FF0000;
  EXPECT_THROW(ClipboardService::NormalizePng(dib, false, 1024), NativeError);
}

/// 输出超过当前容量时返回受控错误，不返回部分图片。
TEST_F(ImageTest, RejectsPngLargerThanCapacity) {
  EXPECT_THROW(ClipboardService::NormalizePng(TransparentDib(false), false, 1),
               NativeError);
}

}  // namespace
}  // namespace zclip::native
