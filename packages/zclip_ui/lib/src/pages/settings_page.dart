import 'package:flutter/material.dart';

import '../widgets/page_frame.dart';

/// 提供当前会话的主题选择和后续设置入口说明。
class SettingsPage extends StatelessWidget {
  /// 使用当前主题和变更回调创建设置页。
  const SettingsPage({
    required this.themeMode,
    required this.onThemeChanged,
    super.key,
  });

  /// 当前会话采用的主题模式。
  final ThemeMode themeMode;

  /// 用户选择新主题时通知应用外壳。
  final ValueChanged<ThemeMode> onThemeChanged;

  /// 在公共页面容器中构建主题选择控件。
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return PageFrame(
      title: '设置',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('界面主题', style: theme.textTheme.titleMedium),
          const SizedBox(height: 16),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final mode in ThemeMode.values)
                ChoiceChip(
                  label: Text(switch (mode) {
                    ThemeMode.system => '跟随系统',
                    ThemeMode.light => '浅色',
                    ThemeMode.dark => '深色',
                  }),
                  selected: mode == themeMode,
                  onSelected: (_) => onThemeChanged(mode),
                ),
            ],
          ),
          const SizedBox(height: 24),
          Text(
            '同步、平台能力与远程服务设置将在后续接入',
            style: theme.textTheme.bodyMedium?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}
