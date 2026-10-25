import 'package:flutter/material.dart';

/// 按原型语义配色构建浅色和深色主题。
abstract final class AppTheme {
  /// 创建浅色主题。
  static ThemeData light() => _build(Brightness.light);

  /// 创建深色主题。
  static ThemeData dark() => _build(Brightness.dark);

  /// 根据亮度共享主题结构，并设置对应的语义颜色。
  static ThemeData _build(Brightness brightness) {
    final dark = brightness == Brightness.dark;
    final ink = Color(dark ? 0xfff5f5f7 : 0xff1d1d1f);
    final surface = Color(dark ? 0xff161617 : 0xffffffff);
    final background = Color(dark ? 0xff0b0b0c : 0xfff5f5f7);
    final muted = Color(dark ? 0xffa1a1a6 : 0xff6e6e73);
    final line = Color(dark ? 0xff333336 : 0xffe5e5ea);
    final scheme = ColorScheme.fromSeed(seedColor: ink, brightness: brightness)
        .copyWith(
          primary: ink,
          onPrimary: surface,
          surface: surface,
          onSurface: ink,
          onSurfaceVariant: muted,
          outline: line,
          outlineVariant: line,
          secondaryContainer: Color(dark ? 0xff303032 : 0xffeaeaed),
          onSecondaryContainer: ink,
          error: Color(dark ? 0xffff6961 : 0xffc9342f),
        );
    return ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: scheme,
      scaffoldBackgroundColor: background,
      dividerColor: line,
      appBarTheme: AppBarTheme(
        backgroundColor: background,
        foregroundColor: ink,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
      ),
      navigationBarTheme: NavigationBarThemeData(backgroundColor: surface),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: surface,
        selectedIconTheme: IconThemeData(color: ink),
        unselectedIconTheme: IconThemeData(color: muted),
      ),
    );
  }
}
