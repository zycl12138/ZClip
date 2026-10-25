import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_platform/zclip_platform.dart';

import 'controller.dart';
import 'hint.dart';

part 'desktop_history.dart';
part 'desktop_dialogs.dart';

/// 将边界对象转换为只读界面行。
List<JsonMap> _rows(dynamic value) => (value as List? ?? [])
    .map((row) => Map<String, dynamic>.from(row as Map))
    .toList();

/// 执行真实操作并显示受控错误。
Future<dynamic> _execute(
  BuildContext context,
  ZClipController controller,
  String name, [
  JsonMap arguments = const {},
]) async {
  try {
    return await controller.command(name, arguments);
  } catch (error) {
    if (context.mounted) {
      final message = error is ZClipException
          ? error.message
          : error is PlatformException
          ? error.message ?? '系统操作失败'
          : '操作失败，请稍后重试';
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(message)));
    }
    return null;
  }
}

/// 共用原型卡片表面。
class _Surface extends StatelessWidget {
  /// 设置卡片内容及内边距。
  const _Surface({required this.child});
  final Widget child;

  /// 按当前主题显示圆角和细边框。
  @override
  Widget build(BuildContext context) => Material(
    color: Theme.of(context).colorScheme.surface,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(16),
      side: BorderSide(color: Theme.of(context).dividerColor),
    ),
    child: Padding(padding: const EdgeInsets.all(20), child: child),
  );
}

/// 圆点和文字共同表达真实状态。
class _Badge extends StatelessWidget {
  /// 创建连接或投递标签。
  const _Badge(this.text, {this.connected = false, this.warning = false});
  final String text;
  final bool connected;
  final bool warning;

  /// 使用有限语义颜色，不将本机绿点当作同步成功。
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 6,
            height: 6,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: connected
                  ? const Color(0xff248a3d)
                  : warning
                  ? const Color(0xffb07b25)
                  : scheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(width: 6),
          Flexible(child: Text(text, style: const TextStyle(fontSize: 11))),
        ],
      ),
    );
  }
}

/// macOS 主窗口的完整三页应用。
class BusinessDesktop extends StatefulWidget {
  /// 使用实际控制器和客户端平台构建主窗口。
  const BusinessDesktop({
    required this.controller,
    required this.platform,
    super.key,
  });

  /// 主引擎业务控制器。
  final ZClipController controller;

  /// 当前客户端平台，只影响文案、宽度和平台图标。
  final ClientPlatform platform;

  /// 创建保留导航位置的状态。
  @override
  State<BusinessDesktop> createState() => _BusinessDesktopState();
}

class _BusinessDesktopState extends State<BusinessDesktop> {
  int _page = 0;
  String? _requestedPage;

  /// 根据实际状态构建原型侧栏和内容区。
  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final state = c.state;
    if (state['error'] != null) {
      return Scaffold(
        body: Center(
          child: SizedBox(
            width: 430,
            child: _Surface(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.lock_outline, size: 38),
                  const SizedBox(height: 18),
                  const Text('无法安全启动 ZClip', style: TextStyle(fontSize: 23)),
                  const SizedBox(height: 14),
                  Text(state['error'] as String),
                  const SizedBox(height: 14),
                  const Text('请检查应用密钥文件和数据目录的访问权限后重新启动。'),
                ],
              ),
            ),
          ),
        ),
      );
    }
    if (state['ready'] != true) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    final requested = state['requestedPage'] as String?;
    if (requested != null && requested != _requestedPage) {
      _requestedPage = requested;
      _page = requested.startsWith('settings:') ? 2 : 0;
    }
    final scheme = Theme.of(context).colorScheme;
    final connected = _rows(state['connections'])
        .where((s) => s['authorized'] == true)
        .length;
    final settings = state['settings'] as Map;
    final enabled = settings['sync'] == true;
    final desktop = state['desktop'] as Map? ?? const {};
    return Scaffold(
      body: Row(
        children: [
          _SideNav(
            platform: widget.platform,
            collapsed: settings['sidebarCollapsed'] == true,
            page: _page,
            onSelect: (index) => setState(() => _page = index),
            onToggle: () async {
              // 设置保存成功后才由状态更新导航栏；失败保持原样并提示错误。
              await _execute(context, c, 'settings', {
                'sidebarCollapsed': settings['sidebarCollapsed'] != true,
              });
            },
            connected: connected,
            enabled: enabled,
            reduceMotion: desktop['reduceMotion'] == true,
          ),
          Expanded(
            child: Column(
              children: [
                Expanded(
                  child: IndexedStack(
                    index: _page,
                    children: [
                      _History(controller: c),
                      _Devices(controller: c, platform: widget.platform),
                      _Settings(
                        controller: c,
                        platform: widget.platform,
                        active: _page == 2,
                      ),
                    ],
                  ),
                ),
                if ((state['notice'] as String? ?? '').isNotEmpty)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 24,
                      vertical: 9,
                    ),
                    color: scheme.surfaceContainerLow,
                    child: Text(
                      state['notice'] as String,
                      maxLines: 2,
                      style: TextStyle(
                        fontSize: 11,
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 主窗口左侧导航：手动展开收起，Windows 206/66 DIP，macOS 192/66 DIP。
class _SideNav extends StatelessWidget {
  /// 使用已保存偏好、客户端平台和当前页面构建导航栏。
  const _SideNav({
    required this.platform,
    required this.collapsed,
    required this.page,
    required this.onSelect,
    required this.onToggle,
    required this.connected,
    required this.enabled,
    required this.reduceMotion,
  });

  /// 当前客户端平台。
  final ClientPlatform platform;

  /// 是否处于收起状态，来自可靠保存的导航偏好。
  final bool collapsed;
  final int page;
  final ValueChanged<int> onSelect;
  final Future<void> Function() onToggle;
  final int connected;
  final bool enabled;
  final bool reduceMotion;

  /// 展开与收起两种宽度都在最小窗口下可用。
  double get _expandedWidth => platform == ClientPlatform.windows ? 206 : 192;
  static const _collapsedWidth = 66.0;

  /// 简洁连接状态文字，收起时通过提示和无障碍名称提供完整含义。
  String get _statusText => enabled ? '$connected 台设备已连接' : '同步已暂停';

  /// 导航条目过渡时长，减少动态效果时直接切换。
  Duration get _motion =>
      reduceMotion ? Duration.zero : const Duration(milliseconds: 180);

  /// 组合图标、页面名称、连接摘要与展开收起按钮。
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final statusColor = enabled && connected > 0
        ? const Color(0xff248a3d)
        : enabled
        ? scheme.onSurfaceVariant
        : const Color(0xffb07b25);
    const labels = ['剪贴板', '设备', '设置'];
    const icons = [
      Icons.content_paste_outlined,
      Icons.devices_outlined,
      Icons.settings_outlined,
    ];
    return AnimatedContainer(
      duration: _motion,
      curve: Curves.easeOutCubic,
      width: collapsed ? _collapsedWidth : _expandedWidth,
      // 过渡过程中裁剪溢出，不产生横向溢出。
      clipBehavior: Clip.hardEdge,
      decoration: BoxDecoration(color: scheme.surfaceContainerLow),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (var i = 0; i < 3; i++)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Material(
                color: page == i
                    ? scheme.surfaceContainerHighest
                    : Colors.transparent,
                borderRadius: BorderRadius.circular(10),
                child: InkWell(
                  borderRadius: BorderRadius.circular(10),
                  onTap: () => onSelect(i),
                  child: HintRegion(
                    // 折叠后页面名称通过提示和无障碍名称提供完整含义。
                    message: labels[i],
                    focusAnchor: true,
                    child: Semantics(
                      button: true,
                      selected: page == i,
                      label: labels[i],
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 13,
                        ),
                        child: Row(
                          children: [
                            SizedBox(
                              width: 22,
                              child: Icon(icons[i], size: 20),
                            ),
                            // 标签区域受剩余宽度约束，折叠过渡不产生横向溢出。
                            Expanded(
                              child: ClipRect(
                                child: AnimatedSize(
                                  duration: _motion,
                                  alignment: Alignment.centerLeft,
                                  // 标签内容按自然宽度布局，由 ClipRect 随过渡裁剪。
                                  child: SizedBox(
                                    height: 20,
                                    child: OverflowBox(
                                      alignment: Alignment.centerLeft,
                                      maxWidth: double.infinity,
                                      maxHeight: 20,
                                      child: collapsed
                                          ? const SizedBox(width: 0)
                                          : Padding(
                                              padding: const EdgeInsets.only(
                                                left: 12,
                                              ),
                                              child: Text(labels[i]),
                                            ),
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          const Spacer(),
          // 连接摘要：展开显示徽章，收起显示状态圆点。
          AnimatedSize(
            duration: _motion,
            alignment: Alignment.center,
            child: collapsed
                ? Padding(
                    padding: const EdgeInsets.only(bottom: 14),
                    child: Center(
                      child: HintRegion(
                        message: _statusText,
                        child: Container(
                          width: 8,
                          height: 8,
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            color: statusColor,
                          ),
                        ),
                      ),
                    ),
                  )
                : Padding(
                    padding: const EdgeInsets.only(bottom: 14),
                    child: _Badge(
                      _statusText,
                      connected: enabled && connected > 0,
                      warning: !enabled,
                    ),
                  ),
          ),
          // 左下角按钮分别标注“收起导航栏”和“展开导航栏”，点击目标至少 36×36。
          Center(
            child: HintRegion(
              message: collapsed ? '展开导航栏' : '收起导航栏',
              focusAnchor: true,
              child: IconButton(
                onPressed: () => unawaited(onToggle()),
                icon: Icon(
                  collapsed ? Icons.chevron_right : Icons.chevron_left,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// 设备页中按需开启的同步配置，不阻塞本机功能。
class _DeviceSetup extends StatefulWidget {
  /// 绑定设备管理控制器和客户端平台。
  const _DeviceSetup({required this.controller, required this.platform});
  final ZClipController controller;
  final ClientPlatform platform;

  /// 创建独立输入状态。
  @override
  State<_DeviceSetup> createState() => _DeviceSetupState();
}

class _DeviceSetupState extends State<_DeviceSetup> {
  late final TextEditingController _name;
  bool _busy = false;

  /// 使用已保存名称或平台默认名称建立输入。
  @override
  void initState() {
    super.initState();
    final identityName = widget.controller.state['identity']?['name'];
    _name = TextEditingController(
      text: identityName is String && identityName.trim().isNotEmpty
          ? identityName
          : _defaultDeviceName(widget.platform),
    );
  }

  /// 释放输入。
  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  /// 展示建组与发现候选，不载入演示设备。
  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final candidates = _rows(c.state['candidates'])
        .where((r) => r['pairing'] == true)
        .toList();
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(32),
        child: SizedBox(
          width: 560,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.content_paste_rounded, size: 48),
              const SizedBox(height: 24),
              const Text(
                '添加同步设备',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 29, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 12),
              const Text('本机功能已经可用，可按需配置局域网同步。', textAlign: TextAlign.center),
              const SizedBox(height: 32),
              _Surface(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    TextField(
                      controller: _name,
                      maxLength: 40,
                      decoration: const InputDecoration(labelText: '本机名称'),
                    ),
                    const SizedBox(height: 20),
                    FilledButton(
                      onPressed: _busy
                          ? null
                          : () async {
                              setState(() => _busy = true);
                              await _execute(context, c, 'createGroup', {
                                'name': _name.text,
                              });
                              if (mounted) setState(() => _busy = false);
                            },
                      child: const Text('创建我的同步组'),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      widget.platform == ClientPlatform.windows
                          ? '这台 Windows 电脑将管理设备加入和移除。本版尚无管理身份备份，管理身份丢失后需重新建组。'
                          : '这台 Mac 将管理设备加入和移除。本版尚无管理身份备份，管理身份丢失后需重新建组。',
                      style: const TextStyle(fontSize: 12, height: 1.7),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 26),
              const Text(
                '加入已有同步组',
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 12),
              Text(
                widget.platform == ClientPlatform.windows
                    ? '先在管理设备的“设备”页开启配对，然后在下方选择它。'
                    : '先在管理 Mac 的“设备”页开启配对，然后在下方选择它。',
                style: const TextStyle(fontSize: 12),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: () => _execute(context, c, 'discover'),
                icon: const Icon(Icons.radar),
                label: const Text('搜索局域网设备'),
              ),
              const SizedBox(height: 12),
              if (candidates.isEmpty)
                const _Surface(child: Text('点击搜索，查找允许配对的管理设备。')),
              for (final candidate in candidates)
                ListTile(
                  leading: Icon(_deviceIcon(widget.platform)),
                  title: Text(candidate['name'] as String),
                  trailing: OutlinedButton(
                    onPressed: () => _execute(context, c, 'join', {
                      'id': candidate['id'],
                      'name': _name.text,
                    }),
                    child: const Text('请求加入'),
                  ),
                ),
              ..._pairingCards(context, c),
              if ((c.state['notice'] as String? ?? '').isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 16),
                  child: Text(c.state['notice'] as String),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

/// 构建双方明确核对的真实配对请求。
List<Widget> _pairingCards(BuildContext context, ZClipController c) =>
    _rows(c.state['pairings'])
        .map(
          (pair) => Padding(
            padding: const EdgeInsets.only(top: 16),
            child: _Surface(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    (pair['peer'] as Map)['name'] as String,
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 10),
                  const Text('请在两台设备上核对下方代码完全一致：'),
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 18),
                    child: SelectableText(
                      pair['code'] as String,
                      style: const TextStyle(
                        fontSize: 25,
                        letterSpacing: 3,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                  Text(
                    pair['remoteConfirmed'] == true ? '对方已确认，等待本机批准' : '等待对方确认',
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: [
                      OutlinedButton(
                        onPressed: () => _execute(context, c, 'rejectPairing', {
                          'id': pair['id'],
                        }),
                        child: const Text('拒绝'),
                      ),
                      const SizedBox(width: 10),
                      FilledButton(
                        onPressed: pair['localConfirmed'] == true
                            ? null
                            : () => _execute(context, c, 'confirmPairing', {
                                'id': pair['id'],
                              }),
                        child: Text(
                          pair['localConfirmed'] == true
                              ? '本机已确认'
                              : c.state['isAdmin'] == true
                              ? '代码一致，批准加入'
                              : '代码一致，确认',
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        )
        .toList();

/// 受信成员、管理权限及连接详情页。
class _Devices extends StatelessWidget {
  /// 使用已验证业务状态和客户端平台创建页面。
  const _Devices({required this.controller, required this.platform});
  final ZClipController controller;
  final ClientPlatform platform;

  /// 构建真实设备和配对操作。
  @override
  Widget build(BuildContext context) {
    final c = controller;
    final state = c.state;
    final members = _rows(state['members']);
    if (state['group'] == null) {
      return _DeviceSetup(controller: c, platform: platform);
    }
    return ListView(
      padding: const EdgeInsets.all(30),
      children: [
        _heading(
          'TRUSTED BY YOU.',
          '设备',
          '只有你批准的设备才能加入；发现候选仍需校验获批身份，管理设备离线不影响已有成员同步。',
        ),
        if (state['isAdmin'] == true)
          Align(
            alignment: Alignment.centerLeft,
            child: FilledButton.icon(
              onPressed: () => _execute(context, c, 'allowPairing', {
                'allow': state['pairingEnabled'] != true,
              }),
              icon: const Icon(Icons.add, size: 18),
              label: Text(
                state['pairingEnabled'] == true ? '关闭配对窗口' : '允许新设备配对（5 分钟）',
              ),
            ),
          ),
        ..._pairingCards(context, c),
        const SizedBox(height: 24),
        LayoutBuilder(
          builder: (context, constraints) {
            final columns = math.max(1, (constraints.maxWidth / 290).floor());
            final width = (constraints.maxWidth - (columns - 1) * 16) / columns;
            return Wrap(
              spacing: 16,
              runSpacing: 16,
              children: members.map((member) {
                final own = member['id'] == state['identity']['id'];
                final connected = _rows(state['connections']).any(
                  (s) => s['peerId'] == member['id'] && s['authorized'] == true,
                );
                return SizedBox(
                  width: width,
                  child: _Surface(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(_deviceIcon(platform), size: 40),
                            const Spacer(),
                            Text(
                              member['role'] == 'admin' ? '管理设备' : '普通成员',
                              style: const TextStyle(fontSize: 10),
                            ),
                          ],
                        ),
                        const SizedBox(height: 22),
                        Text(
                          member['name'] as String,
                          style: const TextStyle(
                            fontSize: 17,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 12),
                        InkWell(
                          onTap: own
                              ? null
                              : () => _connectionDialog(context, c, member),
                          child: _Badge(
                            own
                                ? '本机'
                                : connected
                                ? '局域网直连'
                                : '等待连接',
                            connected: own || connected,
                          ),
                        ),
                        const SizedBox(height: 18),
                        if (!own && state['isAdmin'] == true)
                          OutlinedButton(
                            onPressed: () async {
                              if (await _confirm(
                                context,
                                '移除这台设备？',
                                '撤销后停止后续投递。已收到的内容无法追回，离线节点需在取得最新授权后生效。',
                              )) {
                                if (context.mounted) {
                                  await _execute(context, c, 'revoke', {
                                    'id': member['id'],
                                  });
                                }
                              }
                            },
                            child: const Text('移除设备'),
                          ),
                      ],
                    ),
                  ),
                );
              }).toList(),
            );
          },
        ),
      ],
    );
  }
}

/// 共用原型页面标题。
Widget _heading(String eyebrow, String title, String description) => Padding(
  padding: const EdgeInsets.only(bottom: 24),
  child: _hint(
    description,
    Text(
      title,
      style: const TextStyle(fontSize: 30, fontWeight: FontWeight.w600),
    ),
  ),
);

/// 用统一的跟随鼠标提示保留说明及无障碍描述。
Widget _hint(String message, Widget child) =>
    HintRegion(message: message, child: child);

/// 持久化偏好、容量及真实同步状态。
class _Settings extends StatelessWidget {
  /// 绑定共享控制器和平台；active 为假时撤销尚未提交的外观预览。
  const _Settings({
    required this.controller,
    required this.platform,
    this.active = true,
  });
  final ZClipController controller;
  final ClientPlatform platform;

  /// 当前设置页是否可见（IndexedStack 中仅当前页可见）。
  final bool active;

  /// 展示原型设置并连接真实保存结果。
  @override
  Widget build(BuildContext context) {
    final c = controller;
    final state = c.state;
    final settings = Map<String, dynamic>.from(state['settings'] as Map);
    final connected = _rows(state['connections'])
        .where((s) => s['authorized'] == true)
        .length;
    final pending = _rows(state['tasks'])
        .where((t) => t['status'] == 'pending')
        .length;
    return ListView(
      padding: const EdgeInsets.all(30),
      children: [
        _heading('PREFERENCES', '设置', '配置同步、外观和日常取用方式。'),
        _Surface(
          child: Row(
            children: [
              const Icon(Icons.devices_outlined, size: 40),
              const SizedBox(width: 20),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      settings['sync'] == true ? '$connected 台设备已连接' : '同步已暂停',
                      style: const TextStyle(
                        fontSize: 23,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text('局域网端到端加密 · $pending 项目标投递等待完成'),
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        _Surface(
          child: Column(
            children: [
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint('暂停后停止采集和收发，已有历史仍可取用', const Text('启用同步')),
                value: settings['sync'] == true,
                onChanged: (value) =>
                    _execute(context, c, 'settings', {'sync': value}),
              ),
              const Divider(),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint('补收、迟到或顺序不明确的内容始终只进入历史', const Text('实时内容自动写入')),
                value: settings['autoWrite'] == true,
                onChanged: (value) =>
                    _execute(context, c, 'settings', {'autoWrite': value}),
              ),
              ListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint(
                  platform == ClientPlatform.windows
                      ? '通过托盘或快捷键随时唤回'
                      : '通过菜单栏或快捷键随时唤回',
                  const Text('关闭主窗口继续运行'),
                ),
                trailing: Text(
                  platform == ClientPlatform.windows ? '后台常驻托盘' : '后台常驻',
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        _Surface(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '外观与本地历史',
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 18),
              Wrap(
                spacing: 10,
                children: [
                  for (final entry in {
                    'system': '跟随系统',
                    'light': '浅色',
                    'dark': '深色',
                  }.entries)
                    ChoiceChip(
                      label: Text(entry.value),
                      selected: settings['theme'] == entry.key,
                      onSelected: (_) => _execute(context, c, 'settings', {
                        'theme': entry.key,
                      }),
                    ),
                ],
              ),
              const SizedBox(height: 16),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint(
                  '分别调节主窗口和快捷列表的背景通透度；系统减少透明度时使用不透明背景',
                  const Text('窗口毛玻璃'),
                ),
                value: settings['windowFrosted'] != false,
                onChanged: (value) =>
                    _execute(context, c, 'settings', {'windowFrosted': value}),
              ),
              _TranslucencyGroup(
                controller: c,
                active: active,
                enabled:
                    settings['windowFrosted'] != false &&
                    (state['desktop'] as Map? ??
                            const {})['reduceTransparency'] !=
                        true &&
                    (state['desktop'] as Map? ??
                            const {})['materialSupported'] !=
                        false,
                reduceMotion:
                    (state['desktop'] as Map? ?? const {})['reduceMotion'] ==
                    true,
                mainWindow: settings['mainWindowTranslucency'] is int
                    ? settings['mainWindowTranslucency'] as int
                    : 100,
                floatingWindow: settings['floatingWindowTranslucency'] is int
                    ? settings['floatingWindowTranslucency'] as int
                    : 100,
              ),
              ListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint('不会删除其他设备记录，也不破坏有效待发任务', const Text('清理本机历史')),
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    if (await _confirm(
                      context,
                      '清理本机历史？',
                      '删除本机全部历史，其他设备和已接纳的待发任务不受影响。',
                    )) {
                      if (context.mounted) await _execute(context, c, 'clear');
                    }
                  },
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        _Surface(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '快捷剪贴板浮窗',
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
              ),
              ListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint(
                  platform == ClientPlatform.windows
                      ? '设置带 Ctrl、Alt 或 Win 的字母或数字组合'
                      : '设置带 ⌘、Ctrl 或 Option 的字母或数字组合',
                  const Text('唤出快捷键'),
                ),
                trailing: OutlinedButton(
                  onPressed: () => _shortcutDialog(context, c, platform),
                  child: Text(_shortcutLabel(settings['shortcut'], platform)),
                ),
              ),
              if (platform != ClientPlatform.windows)
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: _hint(
                    '实际贴齐瞬间请求一次轻微触觉，手指需保持接触支持触觉的触控板；硬件和系统可能抑制反馈',
                    const Text('吸附触感'),
                  ),
                  value: settings['dockingHaptics'] != false,
                  onChanged: (value) => _execute(context, c, 'settings', {
                    'dockingHaptics': value,
                  }),
                ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: _hint('靠近边缘松手后自动固定，拖离可解除吸附', const Text('浮窗贴边自动收起')),
                value: settings['autoEdge'] != false,
                onChanged: (value) =>
                    _execute(context, c, 'settings', {'autoEdge': value}),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        _Surface(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '容量与保留策略',
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 12),
              Text(_capacitySummary(settings['capacity'])),
              const SizedBox(height: 12),
              OutlinedButton(
                onPressed: () => _capacityDialog(context, c),
                child: const Text('调整容量限制'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        const _Surface(
          child: ListTile(
            contentPadding: EdgeInsets.zero,
            leading: Icon(Icons.cloud_outlined),
            title: Text('自建远程服务'),
            subtitle: Text('后续支持 · 本版只使用局域网直连'),
            enabled: false,
          ),
        ),
        const SizedBox(height: 18),
        OutlinedButton(
          onPressed: () async {
            if (await _confirm(
              context,
              '解除本机同步组？',
              '终止本机旧组任务并重新建组或加入；本机历史保留。不会远程修改其他设备。',
            )) {
              if (context.mounted) await _execute(context, c, 'resetGroup');
            }
          },
          child: const Text('重新建组或加入其他组'),
        ),
      ],
    );
  }
}

/// 主窗口与快捷列表分别调节毛玻璃通透度；拖动实时预览，松开后保存一次。
class _TranslucencyGroup extends StatefulWidget {
  /// 绑定共享控制器和快速路径状态。
  const _TranslucencyGroup({
    required this.controller,
    required this.active,
    required this.enabled,
    required this.reduceMotion,
    required this.mainWindow,
    required this.floatingWindow,
  });
  final ZClipController controller;

  /// 设置页当前是否可见，离开时撤销尚未提交的预览。
  final bool active;

  /// 开关关闭或系统减少透明度时滑杆禁用，但保留用户数值。
  final bool enabled;
  final bool reduceMotion;
  final int mainWindow;
  final int floatingWindow;

  /// 创建拖动与会话状态。
  @override
  State<_TranslucencyGroup> createState() => _TranslucencyGroupState();
}

class _TranslucencyGroupState extends State<_TranslucencyGroup> {
  Timer? _saveDebounce;
  // 每次交互（拖动或键盘调节）建立独立会话；预览与结束命令携带匹配标识。
  _PreviewSession? _session;
  // 帧合并队列：flush 代次使已被同步投递或会话已结束的旧帧回调失效。
  final Map<String, int> _framePending = {};
  bool _frameQueued = false;
  int _frameGeneration = 0;
  final Map<String, int> _dirty = {};
  int? _mainPreview;
  int? _floatingPreview;
  // 仅由有效主按钮指针按下驱动并记录指针身份；次要按钮、中键和额外触点
  // 不进入调节状态，匹配的抬起或取消才清理。
  int? _activePointer;
  bool get _pointerDragging => _activePointer != null;
  // 保存串行化：保存期间的新修改进入下一轮，避免交错提交或丢失。
  bool _saving = false;
  bool _saveQueued = false;

  /// 释放前撤销尚未提交的预览并结束会话。
  @override
  void dispose() {
    _saveDebounce?.cancel();
    _saveQueued = false;
    _activePointer = null;
    _discardPendingFrames();
    _endSession(_session);
    _session = null;
    super.dispose();
  }

  /// 离开设置页或控件被禁用时撤销未提交预览，显示回到已保存数值。
  @override
  void didUpdateWidget(covariant _TranslucencyGroup oldWidget) {
    super.didUpdateWidget(oldWidget);
    if ((oldWidget.active && !widget.active) ||
        (oldWidget.enabled && !widget.enabled)) {
      _revertPreview();
    }
  }

  /// 撤销本地预览显示并结束当前会话：未投递帧全部丢弃，不发残留预览。
  void _revertPreview() {
    _saveDebounce?.cancel();
    _saveQueued = false;
    _activePointer = null;
    _discardPendingFrames();
    _dirty.clear();
    _mainPreview = null;
    _floatingPreview = null;
    _endSession(_session);
    _session = null;
    if (mounted) setState(() {});
  }

  /// 开启一次交互会话；已有会话延续，避免同一交互被拆分。
  void _beginSession() => _session ??= _PreviewSession(newId());

  /// 使尚未投递的帧回调失效并清空待发送值。
  void _discardPendingFrames() {
    _frameGeneration++;
    _frameQueued = false;
    _framePending.clear();
  }

  /// 立即同步投递当前排队的预览值（保存前调用，保证 preview 先于 settings/end）。
  void _flushPendingPreviews() {
    final session = _session;
    if (session == null || _framePending.isEmpty) {
      _discardPendingFrames();
      return;
    }
    final pending = Map<String, int>.of(_framePending);
    _discardPendingFrames();
    for (final entry in pending.entries) {
      unawaited(_sendPreview(session, entry.key, entry.value));
    }
  }

  /// 结束指定会话：先标记关闭（后续帧不再发送该会话），再发出结束命令。
  /// 调用方必须保证此前排队的预览已全部投递（_flushPendingPreviews）或被丢弃。
  /// 同一会话只结束一次，避免保存收尾与释放路径重复发送 end。
  void _endSession(_PreviewSession? session, {ZClipController? controller}) {
    if (session == null || session.closed) return;
    session.closed = true;
    unawaited(
      (controller ?? widget.controller)
          .command('appearancePreviewEnd', {'sessionId': session.id})
          .catchError((Object _) {}),
    );
  }

  /// 预览命令转发原生，只覆盖对应字段并携带会话标识。
  Future<void> _sendPreview(
    _PreviewSession session,
    String field,
    int value,
  ) async {
    if (session.closed) return;
    try {
      await widget.controller.command('appearancePreview', {
        'sessionId': session.id,
        field: value,
      });
    } catch (_) {}
  }

  /// 预览按帧合并：只保留每个字段的最新值；帧回调同时校验会话与 flush 代次，
  /// 会话结束或同步投递后，旧帧回调全部失效，不再出现 end 之后的 preview。
  void _queuePreview(String field, int value) {
    final session = _session;
    if (session == null || session.closed) return;
    _framePending[field] = value;
    if (_frameQueued) return;
    _frameQueued = true;
    final generation = _frameGeneration;
    SchedulerBinding.instance.addPostFrameCallback((_) {
      if (generation != _frameGeneration) return;
      _frameQueued = false;
      final pending = Map<String, int>.of(_framePending);
      _framePending.clear();
      if (pending.isEmpty) return;
      for (final entry in pending.entries) {
        unawaited(_sendPreview(session, entry.key, entry.value));
      }
    });
  }

  /// 拖动或键盘调节：本地实时显示并按帧合并预览；保存时机由交互类型决定。
  void _changed(String field, int value) {
    _beginSession();
    setState(() {
      if (field == 'mainWindowTranslucency') {
        _mainPreview = value;
      } else {
        _floatingPreview = value;
      }
    });
    _dirty[field] = value;
    _queuePreview(field, value);
    if (_pointerDragging) return;
    // 键盘调节（含 Slider 键盘序列里的 onChanged）停止约 200ms 后合并保存一次。
    _saveDebounce?.cancel();
    _saveDebounce = Timer(const Duration(milliseconds: 200), _save);
  }

  /// 有效主按钮按下：记录指针身份；整个按住期间只预览，不持久化。
  /// 次要按钮、中键、多指追加触点不进入调节状态。
  void _pointerDown(PointerDownEvent event) {
    if (event.buttons != kPrimaryButton || _activePointer != null) return;
    _activePointer = event.pointer;
    _saveDebounce?.cancel();
  }

  /// 原始抬起：与 Slider 的 onChangeEnd 互为兜底，二者最多提交一次。
  void _pointerUp(PointerUpEvent event) {
    if (event.pointer != _activePointer) return;
    _finishPointer(commit: true);
  }

  /// onChangeEnd：仅当有效指针仍处于按下状态时提交；键盘序列由防抖处理。
  Future<void> _dragEnd(_) async {
    if (_activePointer == null) return;
    _finishPointer(commit: true);
  }

  /// 指针取消：不保存，按取消规则撤销未提交预览并恢复已保存数值。
  void _pointerCancel(PointerCancelEvent event) {
    if (event.pointer != _activePointer) return;
    _finishPointer(commit: false);
  }

  /// 结束有效指针调节：提交时只保存一次；取消时丢弃预览并结束会话。
  void _finishPointer({required bool commit}) {
    _activePointer = null;
    if (commit) {
      unawaited(_save());
    } else {
      _revertPreview();
    }
  }

  /// 可靠保存流程：先投递全部排队预览（preview 先于 settings 与 end），再提交设置；
  /// 成功与失败都结束会话——成功时已保存设置为最终外观，失败时结束撤销预览并
  /// 恢复已保存数值。保存期间控件保持可用，新修改串行进入下一轮，避免交错提交。
  Future<void> _save() async {
    if (!mounted) return;
    if (_saving) {
      if (_dirty.isNotEmpty) _saveQueued = true;
      return;
    }
    final pending = Map<String, dynamic>.of(_dirty);
    if (pending.isEmpty) {
      _saveQueued = false;
      return;
    }
    final controller = widget.controller;
    final session = _session;
    _saveQueued = false;
    _dirty.clear();
    setState(() => _saving = true);
    _flushPendingPreviews();
    var failed = false;
    try {
      await controller.command('settings', pending);
    } catch (error) {
      failed = true;
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(_errorText(error))));
      }
    } finally {
      if (identical(_session, session)) _session = null;
      _endSession(session, controller: controller);
      if (failed) {
        // 失败时丢弃保存期间产生的修改，显示回到已保存数值。
        _saveDebounce?.cancel();
        _saveQueued = false;
        _dirty.clear();
      }
      if (mounted) {
        setState(() {
          _saving = false;
          if (failed || !_dirty.containsKey('mainWindowTranslucency')) {
            _mainPreview = null;
          }
          if (failed || !_dirty.containsKey('floatingWindowTranslucency')) {
            _floatingPreview = null;
          }
        });
        if (!failed && _saveQueued && !_pointerDragging) {
          _saveQueued = false;
          scheduleMicrotask(() {
            if (mounted && !_saving && !_pointerDragging) {
              unawaited(_save());
            }
          });
        }
      }
    }
  }

  /// 两个窗口各一条滑杆，均为 0-100%、步长 1%；保存期间保持可交互，
  /// 新修改由串行保存队列接续，避免禁用导致键盘焦点丢失。
  @override
  Widget build(BuildContext context) {
    final usable = widget.enabled;
    return IgnorePointer(
      // 开关关闭或系统覆盖时禁用本组控件，数值保留。
      ignoring: !widget.enabled,
      child: Opacity(
        opacity: widget.enabled ? 1 : 0.45,
        child: Padding(
          padding: const EdgeInsets.only(bottom: 6),
          child: Column(
            children: [
              _sliderRow(
                context,
                label: '主窗口通透度',
                field: 'mainWindowTranslucency',
                value: _mainPreview ?? widget.mainWindow,
                usable: usable,
              ),
              _sliderRow(
                context,
                label: '快捷列表通透度',
                field: 'floatingWindowTranslucency',
                value: _floatingPreview ?? widget.floatingWindow,
                usable: usable,
              ),
            ],
          ),
        ),
      ),
    );
  }

  /// 单条滑杆行：实时百分比和稳定宽度。
  Widget _sliderRow(
    BuildContext context, {
    required String label,
    required String field,
    required int value,
    required bool usable,
  }) {
    return Row(
      children: [
        Expanded(
          flex: 3,
          child: _hint(
            '0% 完全不透明，100% 使用系统材质最大通透效果；仅调节背景',
            Text(label, style: const TextStyle(fontSize: 13)),
          ),
        ),
        Expanded(
          flex: 5,
          child: Listener(
            // 真实指针生命周期是区分拖动与键盘调节的唯一依据；
            // 原始抬起与 Slider 结束回调共同保证只提交一次。
            onPointerDown: usable ? _pointerDown : null,
            onPointerUp: usable ? _pointerUp : null,
            onPointerCancel: usable ? _pointerCancel : null,
            child: Slider(
              value: value.clamp(0, 100).toDouble(),
              min: 0,
              max: 100,
              divisions: 100,
              label: '$value%',
              onChanged: usable
                  ? (next) => _changed(field, next.round())
                  : null,
              // 鼠标松开时指针状态仍成立，保存一次；键盘序列不落盘。
              onChangeEnd: usable ? (next) => unawaited(_dragEnd(next)) : null,
            ),
          ),
        ),
        SizedBox(width: 44, child: Text('$value%', textAlign: TextAlign.end)),
      ],
    );
  }
}

/// 一次外观交互的预览会话：结束（closed）后不再发送或接受该会话的有效更新。
class _PreviewSession {
  /// 创建带唯一标识的会话。
  _PreviewSession(this.id);

  /// 会话标识，预览与结束命令携带匹配值。
  final String id;

  /// 会话是否已结束。
  bool closed = false;
}

/// 以实际配置展示快捷键，Windows 使用文本修饰键，macOS 保留符号。
String _shortcutLabel(dynamic value, ClientPlatform platform) {
  final fallback = platform == ClientPlatform.windows
      ? {'ctrl': true, 'shift': true, 'key': 'v'}
      : {'meta': true, 'shift': true, 'key': 'v'};
  final map = value is Map ? value : fallback;
  final key = (map['key'] as String? ?? 'v').toUpperCase();
  if (platform == ClientPlatform.windows) {
    return [
      if (map['ctrl'] == true) 'Ctrl',
      if (map['alt'] == true) 'Alt',
      if (map['shift'] == true) 'Shift',
      if (map['meta'] == true) 'Win',
      key,
    ].join('+');
  }
  return '${map['ctrl'] == true ? '⌃' : ''}${map['alt'] == true ? '⌥' : ''}'
      '${map['shift'] == true ? '⇧' : ''}${map['meta'] == true ? '⌘' : ''}'
      '$key';
}

/// 平台默认设备名称，仅作为输入初始值。
String _defaultDeviceName(ClientPlatform platform) =>
    platform == ClientPlatform.windows ? '我的 Windows 电脑' : '我的 Mac';

/// 平台设备图标，不改变成员权限。
IconData _deviceIcon(ClientPlatform platform) =>
    platform == ClientPlatform.windows
    ? Icons.desktop_windows_outlined
    : Icons.laptop_mac_outlined;

/// 展示实际持久容量。
String _capacitySummary(dynamic value) {
  final p = CapacityPolicy.fromMap(
    Map<String, dynamic>.from(value as Map? ?? {}),
  );
  return '历史 ${p.historyDays} 天 / ${p.historyCount} 条 / ${p.historyBytes ~/ (1024 * 1024)} MB\n'
      '待发 ${p.queueDays} 天 / ${p.queueCount} 条 / ${p.queueBytes ~/ (1024 * 1024)} MB';
}
