import 'package:flutter/material.dart';

import '../widgets/page_placeholder.dart';

/// 剪贴板历史占位页面。
class HistoryPage extends StatelessWidget {
  /// 创建尚未接入历史存储的剪贴板页面。
  const HistoryPage({super.key});

  /// 展示历史模块的空状态。
  @override
  Widget build(BuildContext context) => const PagePlaceholder(
    title: '剪贴板',
    description: '本地历史尚未接入',
    icon: Icons.content_paste_outlined,
  );
}
