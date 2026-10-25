import 'package:flutter/painting.dart';

/// 每个桌面界面引擎共用的有界图片缓存预算。
void configureDesktopImageBudget() {
  final cache = PaintingBinding.instance.imageCache;
  cache.maximumSizeBytes = 24 * 1024 * 1024;
  cache.maximumSize = 64;
}
