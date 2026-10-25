import 'package:flutter/material.dart';

import 'page_frame.dart';

/// 为尚未接入业务的页面提供统一空状态。
class PagePlaceholder extends StatelessWidget {
  /// 创建包含标题、说明和图标的空页面。
  const PagePlaceholder({
    required this.title,
    required this.description,
    required this.icon,
    super.key,
  });

  /// 页面标题。
  final String title;

  /// 空状态说明，不表示业务操作已成功。
  final String description;

  /// 用于区分页面内容的提示图标。
  final IconData icon;

  /// 在公共页面容器中展示空状态卡片。
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return PageFrame(
      title: title,
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 48),
        decoration: BoxDecoration(
          color: theme.colorScheme.surface,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(color: theme.colorScheme.outlineVariant),
        ),
        child: Column(
          children: [
            Icon(icon, size: 36),
            const SizedBox(height: 16),
            Text(
              description,
              textAlign: TextAlign.center,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
