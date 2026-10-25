import 'package:flutter/material.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 装配并启动 android 客户端的共享应用外壳。
void main() {
  runApp(const ZClipApp(platform: ClientPlatform.android));
}
