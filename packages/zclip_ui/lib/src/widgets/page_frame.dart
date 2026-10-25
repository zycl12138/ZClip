import 'package:flutter/material.dart';

/// 统一页面的滚动区域、内容宽度和标题间距。
class PageFrame extends StatelessWidget {
  /// 使用页面标题和正文内容创建公共页面容器。
  const PageFrame({required this.title, required this.child, super.key});

  /// 显示在正文上方的页面标题。
  final String title;

  /// 页面自身负责构建的正文。
  final Widget child;

  /// 构建可滚动、限制最大宽度的页面布局。
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: Align(
        alignment: Alignment.topLeft,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 960),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: theme.textTheme.headlineLarge?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 24),
              child,
            ],
          ),
        ),
      ),
    );
  }
}
