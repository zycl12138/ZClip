import 'package:flutter/material.dart';

import '../widgets/page_placeholder.dart';

/// 设备管理占位页面。
class DevicesPage extends StatelessWidget {
  /// 创建尚未接入设备授权的设备页面。
  const DevicesPage({super.key});

  /// 展示设备模块的空状态。
  @override
  Widget build(BuildContext context) => const PagePlaceholder(
    title: '设备',
    description: '设备管理尚未接入',
    icon: Icons.devices_outlined,
  );
}
