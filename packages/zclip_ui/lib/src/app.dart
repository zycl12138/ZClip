import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:zclip_platform/zclip_platform.dart';

import 'pages/devices_page.dart';
import 'pages/history_page.dart';
import 'pages/settings_page.dart';
import 'theme/app_theme.dart';
import 'business/controller.dart';
import 'business/desktop_app.dart';
import 'business/hint.dart';

/// 四个独立客户端共用的应用外壳。
class ZClipApp extends StatefulWidget {
  /// 根据客户端平台创建共享应用，不授予任何业务权限。
  const ZClipApp({
    required this.platform,
    this.controller,
    this.floating = false,
    super.key,
  });

  /// 当前应用的平台标识，仅用于装配和布局。
  final ClientPlatform platform;

  /// 已装配的真实业务能力；未实现的平台保持原有骨架。
  final ZClipController? controller;

  /// 是否显示独立快捷浮窗。
  final bool floating;

  /// 创建管理会话内主题的状态。
  @override
  State<ZClipApp> createState() => _ZClipAppState();
}

class _ZClipAppState extends State<ZClipApp> {
  ThemeMode _themeMode = ThemeMode.system;
  SemanticsHandle? _semantics;
  late final HintController _hints;
  late final HintRouteObserver _hintObserver = HintRouteObserver(_hints);

  /// 监听实际业务主题和跨窗口状态。
  @override
  void initState() {
    super.initState();
    // Windows 使用系统 Segoe UI；macOS 保持原有苹果系统字体。
    _hints = HintController(
      textStyle: widget.platform == ClientPlatform.windows
          ? const TextStyle(
              fontFamily: 'Segoe UI',
              fontSize: 12,
              fontWeight: FontWeight.w400,
              height: 1.35,
            )
          : const TextStyle(
              fontFamily: '.AppleSystemUIFont',
              fontSize: 12,
              fontWeight: FontWeight.w400,
              height: 1.35,
            ),
    );
    if (widget.floating && _floatingVisible) {
      _semantics = WidgetsBinding.instance.ensureSemantics();
    }
    widget.controller?.addListener(_changed);
  }

  /// 控制器更新时保持导航状态并重建主题。
  void _changed() {
    if (widget.floating) {
      if (_floatingVisible) {
        _semantics ??= WidgetsBinding.instance.ensureSemantics();
      } else {
        _semantics?.dispose();
        _semantics = null;
        // 隐藏窗口时不保留遗留提示。
        _hints.hide();
      }
    }
    if (mounted) setState(() {});
  }

  /// 缺少平台信号的预览与测试默认可见，原生浮窗由实际可见性控制。
  bool get _floatingVisible =>
      widget.controller?.state['floatingVisible'] != false;

  /// 释放界面监听与提示宿主，不终止后台业务核心。
  @override
  void dispose() {
    _semantics?.dispose();
    _hints.dispose();
    widget.controller?.removeListener(_changed);
    super.dispose();
  }

  /// 原生桌面两个窗口共享材质偏好，其他平台仍使用原有骨架。
  ThemeData _windowTheme(ThemeData base) {
    final desktop = widget.controller?.state['desktop'] as Map? ?? const {};
    final glass =
        widget.controller != null &&
        widget.controller?.state['settings']?['windowFrosted'] != false &&
        desktop['reduceTransparency'] != true &&
        desktop['materialSupported'] != false;
    final themed = widget.platform == ClientPlatform.windows
        ? base.copyWith(
            textTheme: base.textTheme.apply(fontFamily: 'Segoe UI'),
            primaryTextTheme: base.primaryTextTheme.apply(
              fontFamily: 'Segoe UI',
            ),
          )
        : base;
    return themed.copyWith(
      tooltipTheme: const TooltipThemeData(
        waitDuration: Duration(milliseconds: 500),
      ),
      scaffoldBackgroundColor: glass
          ? Colors.transparent
          : themed.scaffoldBackgroundColor,
      colorScheme: glass
          ? themed.colorScheme.copyWith(
              surface: themed.colorScheme.surface.withValues(alpha: 0.55),
              surfaceContainerLow: themed.colorScheme.surfaceContainerLow
                  .withValues(alpha: 0.45),
              surfaceContainerHighest: themed
                  .colorScheme
                  .surfaceContainerHighest
                  .withValues(alpha: 0.68),
            )
          : themed.colorScheme,
    );
  }

  /// 组装中文界面、本地主题和页面导航。
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZClip',
      debugShowCheckedModeBanner: false,
      builder: widget.controller == null
          ? null
          : (context, child) => HintHost(
              controller: _hints,
              child: widget.floating
                  ? TickerMode(
                      enabled: _floatingVisible,
                      child: ExcludeFocus(
                        excluding: !_floatingVisible,
                        child: ExcludeSemantics(
                          excluding: !_floatingVisible,
                          child: child ?? const SizedBox.shrink(),
                        ),
                      ),
                    )
                  : (child ?? const SizedBox.shrink()),
            ),
      navigatorObservers: widget.controller == null
          ? const []
          : [_hintObserver],
      locale: const Locale('zh', 'CN'),
      supportedLocales: const [Locale('zh', 'CN')],
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      theme: _windowTheme(AppTheme.light()),
      darkTheme: _windowTheme(AppTheme.dark()),
      themeMode: widget.controller == null
          ? _themeMode
          : switch (widget.controller!.state['settings']?['theme']) {
              'light' => ThemeMode.light,
              'dark' => ThemeMode.dark,
              _ => ThemeMode.system,
            },
      home: widget.controller != null
          ? widget.floating
                ? FloatingDesktop(controller: widget.controller!)
                : BusinessDesktop(
                    controller: widget.controller!,
                    platform: widget.platform,
                  )
          : _AppShell(
              platform: widget.platform,
              themeMode: _themeMode,
              onThemeChanged: (mode) => setState(() => _themeMode = mode),
            ),
    );
  }
}

class _AppShell extends StatefulWidget {
  /// 接收平台和当前主题，构建应用内导航外壳。
  const _AppShell({
    required this.platform,
    required this.themeMode,
    required this.onThemeChanged,
  });

  final ClientPlatform platform;
  final ThemeMode themeMode;
  final ValueChanged<ThemeMode> onThemeChanged;

  /// 创建独立保存当前导航项的状态。
  @override
  State<_AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<_AppShell> {
  int _selectedIndex = 0;

  static const _labels = ['剪贴板', '设备', '设置'];
  static const _icons = [
    Icons.content_paste_outlined,
    Icons.devices_outlined,
    Icons.settings_outlined,
  ];

  /// 根据平台选择侧栏或底部导航，并共享同一组页面。
  @override
  Widget build(BuildContext context) {
    final pages = [
      const HistoryPage(),
      const DevicesPage(),
      SettingsPage(
        themeMode: widget.themeMode,
        onThemeChanged: widget.onThemeChanged,
      ),
    ];
    final content = IndexedStack(index: _selectedIndex, children: pages);
    return Scaffold(
      appBar: AppBar(
        title: Text(
          'ZClip',
          style: const TextStyle(fontWeight: FontWeight.w600),
        ),
        actions: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24),
            child: Center(child: Text(widget.platform.displayName)),
          ),
        ],
      ),
      body: SafeArea(
        child: widget.platform.isDesktop
            ? LayoutBuilder(
                builder: (context, constraints) => Row(
                  children: [
                    NavigationRail(
                      extended: constraints.maxWidth >= 840,
                      labelType: constraints.maxWidth >= 840
                          ? NavigationRailLabelType.none
                          : NavigationRailLabelType.all,
                      minExtendedWidth: 200,
                      selectedIndex: _selectedIndex,
                      onDestinationSelected: _select,
                      destinations: [
                        for (var i = 0; i < _labels.length; i++)
                          NavigationRailDestination(
                            icon: Icon(_icons[i]),
                            label: Text(_labels[i]),
                          ),
                      ],
                    ),
                    const VerticalDivider(width: 1),
                    Expanded(child: content),
                  ],
                ),
              )
            : content,
      ),
      bottomNavigationBar: widget.platform.isDesktop
          ? null
          : NavigationBar(
              selectedIndex: _selectedIndex,
              onDestinationSelected: _select,
              destinations: [
                for (var i = 0; i < _labels.length; i++)
                  NavigationDestination(
                    icon: Icon(_icons[i]),
                    label: _labels[i],
                  ),
              ],
            ),
    );
  }

  /// 切换当前页面，供桌面侧栏和移动导航共同使用。
  void _select(int index) => setState(() => _selectedIndex = index);
}
