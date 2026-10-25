part of 'desktop_app.dart';

/// 用户可读错误不包含任意底层异常或业务正文。
String _errorText(Object error) => error is ZClipException
    ? error.message
    : error is PlatformException
    ? error.message ?? '系统操作失败'
    : '操作失败，请稍后重试';

/// 居中显示有界弹窗，并在整个操作期间阻止原生自动收起。
/// fixedChrome 为真时滚动承载由调用方控制，仅预览采用固定头部和底部。
Future<T?> _modal<T>(
  BuildContext context,
  ZClipController c,
  Widget child, {
  bool fixedChrome = false,
}) async {
  await c.command('desktop', {'action': 'interaction', 'modal': true});
  try {
    if (!context.mounted) return null;
    return await showDialog<T>(
      context: context,
      builder: (context) => Dialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: 540,
            maxHeight: MediaQuery.sizeOf(context).height * 0.86,
          ),
          child: fixedChrome
              ? child
              : SingleChildScrollView(
                  padding: const EdgeInsets.all(24),
                  child: child,
                ),
        ),
      ),
    );
  } finally {
    await c.command('desktop', {'action': 'interaction', 'modal': false});
  }
}

/// 对仅影响本机或撤销授权的操作取得明确确认。
Future<bool> _confirm(
  BuildContext context,
  String title,
  String explanation,
) async =>
    await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: Text(explanation),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('确认'),
          ),
        ],
      ),
    ) ??
    false;

/// 展示选中内容：顶部标题和复制按钮固定，中部为唯一纵向滚动区域。
/// 失败复制时保留可选文字及再次取用入口。
Future<void> _previewDialog(
  BuildContext context,
  ZClipController c,
  JsonMap record, {
  bool floating = false,
  bool failed = false,
  Future<bool> Function(JsonMap record, {bool reportFailureDialog})? onCopy,
}) async {
  // 预览显式创建唯一的滚动控制器，只绑定一条滚动条。
  final scroll = ScrollController();
  try {
    await _modal<void>(
      context,
      c,
      // 关闭 macOS 平台自动生成的滚动条，只保留显式控制的唯一一条。
      ScrollConfiguration(
        behavior: ScrollConfiguration.of(context).copyWith(scrollbars: false),
        child: Builder(
          builder: (dialogContext) => Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 16, 12, 10),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        failed ? '复制失败，请手动取用' : '内容预览',
                        style: const TextStyle(
                          fontSize: 20,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    IconButton(
                      onPressed: () => Navigator.pop(dialogContext),
                      icon: const Icon(Icons.close),
                    ),
                  ],
                ),
              ),
              if (failed)
                const Padding(
                  padding: EdgeInsets.fromLTRB(24, 0, 24, 12),
                  child: Text('可选择下方文字，使用系统复制操作；只有实际写入成功才会显示已复制。'),
                ),
              const Divider(height: 1),
              Expanded(
                child: Scrollbar(
                  controller: scroll,
                  child: SingleChildScrollView(
                    controller: scroll,
                    padding: const EdgeInsets.all(24),
                    child: _RecordDetail(
                      controller: c,
                      record: record,
                      floating: floating,
                      showBodyLabel: false,
                      showCopyButton: false,
                      onCopy: onCopy,
                    ),
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 12, 24, 18),
                child: FilledButton.icon(
                  onPressed: () async {
                    // 复制成功返回列表并显示对应记录的成功状态；失败保留弹窗供手动取用。
                    final route = ModalRoute.of(dialogContext);
                    final copied = onCopy == null
                        ? await _execute(context, c, 'copy', {
                                'id': record['id'],
                              }) ==
                              true
                        : await onCopy(record, reportFailureDialog: false);
                    // 只关闭本弹窗自身：等待期间被替换的其他弹窗不受影响。
                    if (copied &&
                        dialogContext.mounted &&
                        route?.isCurrent == true) {
                      Navigator.pop(dialogContext);
                    }
                  },
                  icon: const Icon(Icons.copy_outlined, size: 17),
                  label: const Text('复制到本机'),
                ),
              ),
            ],
          ),
        ),
      ),
      fixedChrome: true,
    );
  } finally {
    scroll.dispose();
  }
}

/// 展示该目标实际连接和投递阶段。
Future<void> _connectionDialog(
  BuildContext context,
  ZClipController c,
  JsonMap member,
) async {
  await _modal<void>(
    context,
    c,
    ListenableBuilder(
      listenable: c,
      builder: (context, _) {
        final sessions = _rows(c.state['connections'])
            .where((s) => s['peerId'] == member['id'])
            .toList();
        final connected = sessions.any((s) => s['authorized'] == true);
        final pending = _rows(c.state['tasks'])
            .where(
              (t) => t['target'] == member['id'] && t['status'] == 'pending',
            )
            .length;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    member['name'] as String,
                    style: const TextStyle(
                      fontSize: 20,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                IconButton(
                  onPressed: () => Navigator.pop(context),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            const SizedBox(height: 18),
            _Badge(
              _rows(c.state['connections']).any(
                    (s) => s['peerId'] == member['id'] && s['error'] != null,
                  )
                  ? '安全阻断'
                  : connected
                  ? '局域网直连'
                  : '等待网络连接',
              connected: connected,
            ),
            const SizedBox(height: 20),
            Text(connected ? '已验证设备身份、TLS 证书及管理授权。' : '目标暂时不可达或正在认证，尚未确认内容接收。'),
            const SizedBox(height: 14),
            Text('$pending 项目标任务等待完成。'),
            const SizedBox(height: 14),
            const Text('本版仅提供局域网通道。连接建立不代表内容已收到，逐条结果以目标签名回执为准。'),
          ],
        );
      },
    ),
  );
}

/// 打开真实发送表单。
Future<void> _sendDialog(BuildContext context, ZClipController c) async {
  await _modal<void>(context, c, _SendContentDialog(controller: c));
}

/// 发送表单独立管理输入与未提交图片。
class _SendContentDialog extends StatefulWidget {
  /// 使用共享控制器创建发送表单。
  const _SendContentDialog({required this.controller});
  final ZClipController controller;

  /// 创建可撤销输入状态。
  @override
  State<_SendContentDialog> createState() => _SendContentDialogState();
}

class _SendContentDialogState extends State<_SendContentDialog> {
  final _text = TextEditingController();
  final _targets = <String>{};
  ContentKind _kind = ContentKind.text;
  ClipboardContent? _image;
  bool _busy = false;
  String? _error;

  /// 初始勾选所有其他有效成员。
  @override
  void initState() {
    super.initState();
    _targets.addAll(
      _rows(widget.controller.state['members'])
          .where((m) => m['id'] != widget.controller.state['identity']['id'])
          .map((m) => m['id'] as String),
    );
  }

  /// 释放未提交文本。
  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  /// 按真实接纳结果关闭表单，失败保留输入。
  Future<void> _submit() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (_kind == ContentKind.image && _image == null) {
        throw const ZClipException('image', '请选择一张图片');
      }
      await widget.controller.command('send', {
        'content': _kind == ContentKind.image
            ? _image!.toMap()
            : {'kind': _kind.name, 'text': _text.text},
        'targets': _targets.toList(),
      });
      if (mounted) Navigator.pop(context);
    } catch (error) {
      if (mounted) setState(() => _error = _errorText(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// 构建类型、内容与逐目标选择。
  @override
  Widget build(BuildContext context) {
    final members = _rows(widget.controller.state['members'])
        .where((m) => m['id'] != widget.controller.state['identity']['id'])
        .toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          '发送一条新内容',
          style: TextStyle(fontSize: 21, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 12),
        const Text('先保存在本机，再逐个目标投递并确认。'),
        const SizedBox(height: 18),
        Wrap(
          spacing: 8,
          children: [
            for (final kind in ContentKind.values)
              ChoiceChip(
                label: Text(
                  {'text': '文本', 'link': '链接', 'image': '图片'}[kind.name]!,
                ),
                selected: _kind == kind,
                onSelected: _busy ? null : (_) => setState(() => _kind = kind),
              ),
          ],
        ),
        const SizedBox(height: 16),
        if (_kind == ContentKind.image) ...[
          if (_image != null) _ContentImage(bytes: _image!.png!, height: 180),
          OutlinedButton.icon(
            onPressed: _busy
                ? null
                : () async {
                    final result = await _execute(
                      context,
                      widget.controller,
                      'selectImage',
                    );
                    if (result is Map && mounted) {
                      try {
                        final image = ClipboardContent.fromMap(
                          Map<String, dynamic>.from(result),
                        );
                        setState(() => _image = image);
                      } catch (_) {
                        setState(() => _error = '图片无法预览，请重新选择');
                      }
                    }
                  },
            icon: const Icon(Icons.image_outlined),
            label: const Text('从本机选择图片'),
          ),
        ] else
          TextField(
            controller: _text,
            minLines: 5,
            maxLines: 10,
            decoration: InputDecoration(
              hintText: _kind == ContentKind.link
                  ? 'https://…'
                  : '写下或粘贴想发送的内容…',
              border: const OutlineInputBorder(),
            ),
          ),
        const SizedBox(height: 20),
        const Text('发送到', style: TextStyle(fontWeight: FontWeight.w600)),
        if (members.isEmpty)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Text('尚无其他受信设备，请先在设备页完成配对。'),
          ),
        for (final member in members)
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(member['name'] as String),
            value: _targets.contains(member['id']),
            onChanged: _busy
                ? null
                : (selected) => setState(() {
                    if (selected == true) {
                      _targets.add(member['id'] as String);
                    } else {
                      _targets.remove(member['id']);
                    }
                  }),
          ),
        if (_error != null)
          Text(
            _error!,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        const SizedBox(height: 18),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(
              onPressed: _busy ? null : () => Navigator.pop(context),
              child: const Text('取消'),
            ),
            const SizedBox(width: 10),
            FilledButton(
              onPressed: _busy || members.isEmpty ? null : _submit,
              child: Text(_busy ? '正在安全保存…' : '发送内容'),
            ),
          ],
        ),
      ],
    );
  }
}

/// 捕获用户明确设置的全局快捷键组合。
Future<void> _shortcutDialog(
  BuildContext context,
  ZClipController c,
  ClientPlatform platform,
) async {
  JsonMap? shortcut;
  String? error;
  await _modal<void>(
    context,
    c,
    StatefulBuilder(
      builder: (context, setState) => Focus(
        autofocus: true,
        onKeyEvent: (_, event) {
          if (event is! KeyDownEvent) return KeyEventResult.ignored;
          final keyboard = HardwareKeyboard.instance;
          final key = event.logicalKey.keyLabel.toLowerCase();
          if (RegExp(r'^[a-z0-9]$').hasMatch(key) &&
              (keyboard.isMetaPressed ||
                  keyboard.isControlPressed ||
                  keyboard.isAltPressed)) {
            setState(() {
              shortcut = {
                'key': key,
                'meta': keyboard.isMetaPressed,
                'ctrl': keyboard.isControlPressed,
                'alt': keyboard.isAltPressed,
                'shift': keyboard.isShiftPressed,
              };
              error = null;
            });
            return KeyEventResult.handled;
          }
          return KeyEventResult.ignored;
        },
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              '设置唤出快捷键',
              style: TextStyle(fontSize: 21, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 20),
            Text(
              platform == ClientPlatform.windows
                  ? '按下带 Ctrl、Alt 或 Win 的字母、数字组合，可附加 Shift。'
                  : '按下带 ⌘、Ctrl 或 Option 的字母、数字组合，可附加 Shift。',
            ),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 30),
              child: Text(
                shortcut == null ? '等待按键…' : _shortcutLabel(shortcut, platform),
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 30),
              ),
            ),
            if (error != null)
              Text(
                error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('取消'),
                ),
                FilledButton(
                  onPressed: shortcut == null
                      ? null
                      : () async {
                          try {
                            await c.command('settings', {'shortcut': shortcut});
                            if (context.mounted) Navigator.pop(context);
                          } catch (exception) {
                            setState(() => error = _errorText(exception));
                          }
                        },
                  child: const Text('保存'),
                ),
              ],
            ),
          ],
        ),
      ),
    ),
  );
}

/// 编辑真实容量策略；降低队列容量不删除已接纳任务。
Future<void> _capacityDialog(BuildContext context, ZClipController c) async {
  final existing = CapacityPolicy.fromMap(
    Map<String, dynamic>.from(
      (c.state['settings'] as Map)['capacity'] as Map? ?? {},
    ),
  ).toMap();
  final labels = {
    'historyDays': '历史保留天数',
    'historyCount': '历史最大条数',
    'historyBytes': '历史容量（MB）',
    'queueDays': '待发有效天数',
    'queueCount': '待发最大事件数',
    'queueBytes': '待发容量（MB）',
    'textBytes': '单条文本（MB）',
    'imageBytes': '单张图片（MB）',
  };
  final controllers = {
    for (final key in labels.keys)
      key: TextEditingController(
        text:
            ((existing[key] as int) ~/
                    (key.endsWith('Bytes') ? 1024 * 1024 : 1))
                .toString(),
      ),
  };
  String? error;
  try {
    await _modal<void>(
      context,
      c,
      StatefulBuilder(
        builder: (context, setState) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              '容量与保留策略',
              style: TextStyle(fontSize: 21, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 16),
            const Text('历史按最先达到的限制清理。降低待发容量不会删除现有有效任务。'),
            const SizedBox(height: 16),
            for (final entry in labels.entries)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: TextField(
                  controller: controllers[entry.key],
                  keyboardType: TextInputType.number,
                  decoration: InputDecoration(
                    labelText: entry.value,
                    isDense: true,
                    border: const OutlineInputBorder(),
                  ),
                ),
              ),
            if (error != null)
              Text(
                error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('取消'),
                ),
                FilledButton(
                  onPressed: () async {
                    try {
                      final values = <String, dynamic>{};
                      for (final entry in controllers.entries) {
                        final value = int.tryParse(entry.value.text);
                        if (value == null || value <= 0) {
                          throw const ZClipException('capacity', '请填写有效的正整数');
                        }
                        values[entry.key] =
                            value *
                            (entry.key.endsWith('Bytes') ? 1024 * 1024 : 1);
                      }
                      CapacityPolicy.fromMap(values);
                      await c.command('settings', {'capacity': values});
                      if (context.mounted) Navigator.pop(context);
                    } catch (exception) {
                      setState(() => error = _errorText(exception));
                    }
                  },
                  child: const Text('保存'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  } finally {
    for (final controller in controllers.values) {
      controller.dispose();
    }
  }
}
