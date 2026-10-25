import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_macos/runtime_preferences.dart';

/// 图片预算只操作测试绑定内存，不启动应用或访问数据库。
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('两次配置仍复用原缓存，尺寸及条数均有界', () {
    final cache = PaintingBinding.instance.imageCache;
    final bytes = cache.maximumSizeBytes;
    final count = cache.maximumSize;
    addTearDown(() {
      cache.maximumSizeBytes = bytes;
      cache.maximumSize = count;
    });
    configureImageBudget();
    expect(cache.maximumSizeBytes, 24 * 1024 * 1024);
    expect(cache.maximumSize, 64);
    configureImageBudget();
    expect(identical(cache, PaintingBinding.instance.imageCache), isTrue);
    expect(cache.maximumSizeBytes, 24 * 1024 * 1024);
  });
}
