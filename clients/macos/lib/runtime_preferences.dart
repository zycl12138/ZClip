import 'package:flutter/painting.dart';

/// 每个 macOS 界面引擎使用有界缓存，保留当前图片并避免累计大量预览。
void configureImageBudget() {
  final cache = PaintingBinding.instance.imageCache;
  cache.maximumSizeBytes = 24 * 1024 * 1024;
  cache.maximumSize = 64;
}
