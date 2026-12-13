part of 'desktop_app.dart';

/// 历史主列表和快捷浮窗复用同一内容与查询规则。
class _History extends StatefulWidget {
  /// 创建主窗口列表或独立浮窗列表。
  const _History({required this.controller, this.floating = false});
  final ZClipController controller;
  final bool floating;

  /// 创建独立搜索和选择状态。
  @override
  State<_History> createState() => _HistoryState();
}

class _HistoryState extends State<_History> {
  static const int _pageSize = 100;

  final _query = TextEditingController();
  final _searchFocus = FocusNode();
  final _scroll = ScrollController();
  Timer? _debounce;
  Timer? _copyResetTimer;
  List<JsonMap> _records = [];
  String? _kind;
  String? _selected;
  int _generation = 0;
  bool _loading = false;
  bool _more = true;
  bool _remoteSearching = false;
  bool _staleWhileHidden = false;
  String? _lastFocus;
  String _lastQuery = '';
  String _loadedQuery = '';
  String? _loadedKind;
  TextRange _lastComposition = TextRange.empty;
  bool _wasVisible = true;
  Object? _lastHistoryVersion;
  (int, Object?, Object?, Object?) _lastHistorySignature = (
    0,
    null,
    null,
    null,
  );
  // 窗口级复制反馈：请求代次只允许当前请求更新提示。
  int _copyGeneration = 0;
  String? _copyRequest;
  String? _copyRecord;
  String _copyPhase = '';

  /// 当前窗口对应的搜索作用域，主副窗口各自独立取消不串扰。
  String get _scope => widget.floating ? 'floating' : 'main';

  /// 订阅共享历史，并为可见浮窗搜索设置初始焦点。
  @override
  void initState() {
    super.initState();
    final state = widget.controller.state;
    _wasVisible = state['floatingVisible'] != false;
    _lastHistoryVersion = state['historyVersion'];
    _lastHistorySignature = _historySignature(state['history']);
    widget.controller.addListener(_controllerChanged);
    _query.addListener(_queryChanged);

    _scroll.addListener(_scrollChanged);
    _reload();
    if (widget.floating && _wasVisible) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _searchFocus.requestFocus();
      });
    }
  }

  /// 释放窗口自身的搜索、滚动和反馈计时；销毁使旧复制反馈回调失效。
  @override
  void dispose() {
    widget.controller.removeListener(_controllerChanged);
    _debounce?.cancel();
    _cancelRemoteSearch();
    _generation++;
    // 销毁只清理状态与回调，不再触发重建。
    _invalidateCopyFeedback(notify: false);
    _query.dispose();
    _searchFocus.dispose();
    _scroll.dispose();
    super.dispose();
  }

  /// 输入去抖，旧查询尽早取消且响应不能覆盖新查询。
  void _queryChanged() {
    final value = _query.value;
    final textChanged = value.text != _lastQuery;
    final compositionChanged = value.composing != _lastComposition;
    _lastQuery = value.text;
    _lastComposition = value.composing;
    // 单纯获得焦点或选择文字不续期输入保护，也不重复查询。
    if (!textChanged && !compositionChanged) return;
    if (widget.floating) {
      unawaited(widget.controller.command('desktop', {'action': 'activity'}));
      unawaited(
        widget.controller.command('desktop', {
          'action': 'interaction',
          'composing': value.composing.isValid && !value.composing.isCollapsed,
        }),
      );
    }
    if (textChanged) {
      _debounce?.cancel();
      if (_remoteSearching) {
        _cancelRemoteSearch();
        _generation++;
        _loading = false;
      }
      _debounce = Timer(const Duration(milliseconds: 200), _reload);
    }
  }

  /// 接近列表末尾时按页继续加载。
  void _scrollChanged() {
    if (_scroll.hasClients &&
        _scroll.position.extentAfter < 250 &&
        _more &&
        !_loading) {
      unawaited(_load(append: true));
    }
  }

  /// 隐藏时停止查询和反馈；非历史通知或单纯唤回焦点不再重复搜索。
  void _controllerChanged() {
    final state = widget.controller.state;
    var revealed = false;
    if (widget.floating) {
      final visible = state['floatingVisible'] != false;
      if (!visible) {
        _wasVisible = false;
        // 去抖尚未触发、在途远程搜索或加载尚未落盘时隐藏，必须在下次展开重新同步查询。
        final hadPendingQuery =
            (_debounce?.isActive ?? false) || _remoteSearching || _loading;
        _debounce?.cancel();
        _debounce = null;
        if (hadPendingQuery) _staleWhileHidden = true;
        _cancelRemoteSearch();
        _generation++;
        _loading = false;
        // 隐藏使旧复制反馈与回调失效，重新打开后旧请求不能写入新展示。
        _invalidateCopyFeedback();
        return;
      }
      revealed = !_wasVisible;
      _wasVisible = true;
    }
    final focus = state['focusGeneration'] as String?;
    final focusChanged =
        widget.floating && focus != null && focus != _lastFocus;
    if (focusChanged) {
      _lastFocus = focus;
      // 显式唤回（含已可见时再次唤出）代表新的窗口展示代次，旧复制反馈失效。
      _invalidateCopyFeedback();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _searchFocus.requestFocus();
      });
    }
    final hasVersion = state.containsKey('historyVersion');
    final version = state['historyVersion'];
    final signature = hasVersion ? null : _historySignature(state['history']);
    final historyChanged = hasVersion
        ? version != _lastHistoryVersion
        : signature != _lastHistorySignature;
    if (hasVersion) {
      _lastHistoryVersion = version;
    } else {
      _lastHistorySignature = signature!;
    }
    if (revealed) {
      final queryOutOfSync =
          _query.text != _loadedQuery || _kind != _loadedKind;
      // 未携带 historyVersion 的旧/测试控制器在显式展开时保守刷新一次；
      // 真实运行时在历史变化、隐藏期间中断待查/在途查询，或输入框/筛选与当前列表不一致时重查。
      if (!hasVersion ||
          historyChanged ||
          _staleWhileHidden ||
          queryOutOfSync) {
        _staleWhileHidden = false;
        _reload();
      }
      return;
    }
    if (focusChanged && !historyChanged) return;
    if (!historyChanged) return;
    _reload();
  }

  /// 对未提供版本号的历史列表计算 O(1) 首尾签名，避免全量深比较。
  (int, Object?, Object?, Object?) _historySignature(dynamic raw) {
    if (raw is! List || raw.isEmpty) return (0, null, null, null);
    final first = raw.first;
    final last = raw.last;
    return (
      raw.length,
      first is Map ? first['id'] : null,
      first is Map ? first['historyOnly'] : null,
      last is Map ? last['id'] : null,
    );
  }

  /// 通知当前窗口作用域中止在途远程搜索，不影响另一窗口。
  void _cancelRemoteSearch() {
    if (!_remoteSearching) return;
    _remoteSearching = false;
    unawaited(
      widget.controller
          .command('searchCancel', {'scope': _scope})
          .catchError((Object _) => null),
    );
  }

  /// 使当前复制反馈失效：递增请求代次、取消计时，并通知原生取消。
  /// dispose 路径（notifyFalse）只清状态不触发重建。
  void _invalidateCopyFeedback({bool notify = true}) {
    final requestId = _copyRequest;
    _copyGeneration++;
    _copyResetTimer?.cancel();
    _copyResetTimer = null;
    if (requestId != null && _copyPhase.isNotEmpty && widget.floating) {
      unawaited(_sendFeedback(requestId, 'cancelled'));
    }
    final hadFeedback =
        _copyRequest != null || _copyRecord != null || _copyPhase.isNotEmpty;
    if (hadFeedback && notify && mounted) {
      setState(() {
        _copyRequest = null;
        _copyRecord = null;
        _copyPhase = '';
      });
    } else {
      _copyRequest = null;
      _copyRecord = null;
      _copyPhase = '';
    }
  }

  /// 数据变化或筛选变更时重置查询，隐藏浮窗等到下一次展开再更新。
  void _reload() {
    _debounce?.cancel();
    if (widget.floating &&
        widget.controller.state['floatingVisible'] == false) {
      _staleWhileHidden = true;
      _cancelRemoteSearch();
      return;
    }
    unawaited(_load());
  }

  /// 分页加载摘要；关键字查询携带类型、游标和窗口作用域，空查询避免全量复制列表。
  Future<void> _load({bool append = false}) async {
    final generation = ++_generation;
    final offset = append ? _records.length : 0;
    final previousLast = append && _records.isNotEmpty ? _records.last : null;
    final queryText = _query.text;
    _loading = true;
    List<JsonMap> records;
    if (queryText.trim().isEmpty) {
      _cancelRemoteSearch();
      final raw = widget.controller.state['history'] as List? ?? const [];
      final page = <JsonMap>[];
      var skipped = 0;
      for (final item in raw) {
        if (item is! Map) continue;
        final itemKind =
            item['kind'] ??
            (item['content'] is Map ? (item['content'] as Map)['kind'] : null);
        if (_kind != null && itemKind != _kind) continue;
        if (skipped < offset) {
          skipped++;
          continue;
        }
        page.add(Map<String, dynamic>.from(item));
        if (page.length == _pageSize) break;
      }
      records = page;
    } else {
      _remoteSearching = true;
      final useCursor =
          append &&
          previousLast != null &&
          previousLast['created'] is int &&
          previousLast['id'] is String &&
          (previousLast['id'] as String).isNotEmpty;
      try {
        records = _rows(
          await widget.controller.command('search', {
            'query': queryText,
            'kind': _kind,
            'offset': useCursor ? 0 : offset,
            'limit': _pageSize,
            'scope': _scope,
            if (useCursor) 'beforeCreated': previousLast['created'],
            if (useCursor) 'beforeId': previousLast['id'],
          }),
        );
      } catch (_) {
        records = [];
      } finally {
        if (generation == _generation) _remoteSearching = false;
      }
    }
    if (!mounted || generation != _generation) return;
    setState(() {
      _records = append ? [..._records, ...records] : records;
      _loadedQuery = queryText;
      _loadedKind = _kind;
      _more = records.length == _pageSize;
      _loading = false;
      if (!_records.any((r) => r['id'] == _selected)) {
        _selected = _records.firstOrNull?['id'] as String?;
      }
    });
  }

  /// 从本窗口发起复制：等待真实写入结果，成功后才显示已复制。
  /// 返回真实结果，调用方据此决定弹窗关闭或保留手动取用入口。
  Future<bool> _copy(JsonMap record, {bool reportFailureDialog = true}) async {
    // 新请求使旧反馈回调失效，慢的旧请求不能覆盖新提示。
    final generation = ++_copyGeneration;
    final requestId = newId();
    final recordId = record['id'] as String;
    _copyResetTimer?.cancel();
    if (mounted) {
      setState(() {
        _copyRequest = requestId;
        _copyRecord = recordId;
        _copyPhase = 'copying';
      });
    }
    // 浮窗把反馈交给原生：反馈期间暂停自动收起。
    if (widget.floating) {
      unawaited(_sendFeedback(requestId, 'begin'));
      unawaited(widget.controller.command('desktop', {'action': 'activity'}));
    }
    final success =
        await _execute(context, widget.controller, 'copy', {'id': recordId}) ==
        true;
    if (!mounted || generation != _copyGeneration) return success;
    if (widget.floating) {
      unawaited(_sendFeedback(requestId, success ? 'succeeded' : 'failed'));
    }
    setState(() => _copyPhase = success ? 'succeeded' : 'failed');
    // 成功与失败反馈都在约 1.2 秒后恢复操作区；临时浮窗由原生在约 600ms 后关闭。
    _copyResetTimer = Timer(const Duration(milliseconds: 1200), () {
      if (!mounted || generation != _copyGeneration) return;
      if (_copyRequest == requestId) {
        setState(() {
          _copyRequest = null;
          _copyRecord = null;
          _copyPhase = '';
        });
      }
    });
    if (success) return true;
    // 失败不关闭窗口，保留重试及手动取用入口。
    if (reportFailureDialog && mounted) {
      await _previewDialog(
        context,
        widget.controller,
        record,
        floating: widget.floating,
        failed: true,
        onCopy: _copy,
      );
      // 失败弹窗关闭后立即恢复操作区，不让"复制失败"长期占用按钮位置。
      if (mounted &&
          generation == _copyGeneration &&
          _copyRequest == requestId &&
          _copyPhase == 'failed') {
        setState(() {
          _copyRequest = null;
          _copyRecord = null;
          _copyPhase = '';
        });
      }
    }
    return false;
  }

  /// 提交原生反馈命令；命令失败不影响真实复制结果。
  Future<void> _sendFeedback(String requestId, String phase) async {
    try {
      await widget.controller.command('desktop', {
        'action': 'copyFeedback',
        'requestId': requestId,
        'phase': phase,
      });
    } catch (_) {}
  }

  /// 键盘选择和回车使用当前筛选结果，不操作空列表。
  KeyEventResult _key(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    if (widget.floating) {
      unawaited(widget.controller.command('desktop', {'action': 'activity'}));
    }
    if (_records.isEmpty) return KeyEventResult.ignored;
    final index = _records.indexWhere((r) => r['id'] == _selected);
    if (event.logicalKey == LogicalKeyboardKey.arrowDown ||
        event.logicalKey == LogicalKeyboardKey.arrowUp) {
      final next =
          (index + (event.logicalKey == LogicalKeyboardKey.arrowDown ? 1 : -1))
              .clamp(0, _records.length - 1);
      setState(() => _selected = _records[next]['id'] as String);
      return KeyEventResult.handled;
    }
    // 上下方向键只改变选中项；回车仅在列表区域自身（或浮窗搜索框）持有焦点时复制，
    // 预览、删除等子按钮的回车激活不被拦截。
    if (event.logicalKey == LogicalKeyboardKey.enter) {
      final primary = FocusManager.instance.primaryFocus;
      final allowed = widget.floating
          ? primary == _searchFocus || primary == node
          : primary == node;
      if (allowed) {
        unawaited(_copy(_records[index < 0 ? 0 : index]));
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  /// 按可用宽度组织列表及详情，窄窗使用预览弹窗。
  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final deliveries = <String, List<JsonMap>>{};
    final rawTasks = c.state['tasks'] as List? ?? const [];
    for (final rawTask in rawTasks) {
      if (rawTask is! Map) continue;
      final task = rawTask is JsonMap
          ? rawTask
          : Map<String, dynamic>.from(rawTask);
      deliveries.putIfAbsent(task['eventId'] as String, () => []).add(task);
    }
    return Focus(
      onKeyEvent: _key,
      child: LayoutBuilder(
        builder: (context, constraints) {
          final details = !widget.floating && constraints.maxWidth >= 760;
          final selected = _records
              .where((r) => r['id'] == _selected)
              .firstOrNull;
          final list = Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _query,
                focusNode: _searchFocus,
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search, size: 19),
                  hintText: '搜索你的剪贴板…',
                  isDense: true,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.all(Radius.circular(10)),
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Wrap(
                  spacing: 7,
                  children: [
                    for (final entry in <String?, String>{
                      null: '全部',
                      'text': '文本',
                      'link': '链接',
                      'image': '图片',
                    }.entries)
                      ChoiceChip(
                        label: Text(
                          entry.value,
                          style: const TextStyle(fontSize: 12),
                        ),
                        selected: _kind == entry.key,
                        onSelected: (_) {
                          if (_kind == entry.key) return;
                          _kind = entry.key;
                          _reload();
                        },
                      ),
                  ],
                ),
              ),
              Expanded(
                child: _records.isEmpty
                    ? Center(
                        child: Text(
                          _loading ? '正在搜索…' : '没有找到记录\n复制或发送一条新内容，即可开始。',
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            color: Theme.of(context)
                                .colorScheme
                                .onSurfaceVariant,
                            height: 2,
                          ),
                        ),
                      )
                    : ListView.builder(
                        controller: _scroll,
                        itemCount: _records.length,
                        itemBuilder: (context, index) {
                          final record = _records[index];
                          final recordId = record['id'] as String;
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 9),
                            child: _HistoryRecord(
                              record: record,
                              deliverySummary: _deliverySummary(
                                deliveries[recordId] ?? [],
                                record,
                              ),
                              selected: recordId == _selected,
                              compact: widget.floating,
                              copyPhase: _copyRecord == recordId
                                  ? _copyPhase
                                  : '',
                              onTap: () {
                                // 单击即复制；宽窗口同时更新右侧详情，窄窗口不再自动打开预览。
                                setState(() => _selected = recordId);
                                unawaited(_copy(record));
                              },
                              onPreview: () async {
                                // 打开新预览代表切换展示：旧复制完成不得影响新预览。
                                _invalidateCopyFeedback();
                                await _previewDialog(
                                  context,
                                  c,
                                  record,
                                  floating: widget.floating,
                                  onCopy: _copy,
                                );
                              },
                              onDelete: widget.floating
                                  ? null
                                  : () async {
                                      if (await _confirm(
                                            context,
                                            '删除本机记录？',
                                            '仅删除本机历史，不影响其他设备和已接纳任务。',
                                          ) &&
                                          context.mounted) {
                                        await _execute(context, c, 'delete', {
                                          'id': recordId,
                                        });
                                      }
                                    },
                            ),
                          );
                        },
                      ),
              ),
            ],
          );
          return Padding(
            padding: EdgeInsets.all(widget.floating ? 12 : 30),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (!widget.floating)
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(
                        child: _heading(
                          'LOCAL COLLECTION',
                          '剪贴板',
                          '一点灵感，一段文字，都在这里。',
                        ),
                      ),
                      FilledButton.icon(
                        onPressed:
                            (c.state['settings'] as Map)['sync'] == true &&
                                _rows(c.state['members']).any(
                                  (m) => m['id'] != c.state['identity']['id'],
                                )
                            ? () => _sendDialog(context, c)
                            : null,
                        icon: const Icon(Icons.add, size: 18),
                        label: const Text('发送内容'),
                      ),
                    ],
                  ),
                Expanded(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(child: list),
                      if (details) ...[
                        const SizedBox(width: 22),
                        SizedBox(
                          width: 300,
                          child: selected == null
                              ? const _Surface(child: Text('选择一条记录查看详情'))
                              : // 右侧详情保持单一纵向滚动归属。
                                SingleChildScrollView(
                                  child: _RecordDetail(
                                    controller: c,
                                    record: selected,
                                    onCopy: _copy,
                                  ),
                                ),
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            ),
          );
        },
      ),
    );
  }
}

/// 记录卡片：内容区与底部信息带分离，单击主体即复制。
class _HistoryRecord extends StatelessWidget {
  /// 为两个窗口提供统一记录布局；copyPhase 非空表示本窗口有进行中的取用反馈。
  const _HistoryRecord({
    required this.record,
    required this.deliverySummary,
    required this.selected,
    required this.compact,
    required this.copyPhase,
    required this.onTap,
    required this.onPreview,
    this.onDelete,
  });
  final JsonMap record;
  final String deliverySummary;
  final bool selected;
  final bool compact;

  /// 当前记录的取用反馈阶段，空字符串表示无反馈。
  final String copyPhase;
  final VoidCallback onTap;
  final Future<void> Function() onPreview;
  final Future<void> Function()? onDelete;

  /// 内容区右上角：反馈优先显示并预留空间，避免卡片高度跳动。
  Widget _trailing(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final child = switch (copyPhase) {
      'copying' => const SizedBox(
        width: 16,
        height: 16,
        child: CircularProgressIndicator(strokeWidth: 2),
      ),
      'succeeded' => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.check_circle, size: 14, color: scheme.primary),
          const SizedBox(width: 4),
          Text(
            '已复制',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: scheme.primary,
            ),
          ),
        ],
      ),
      'failed' => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.error_outline, size: 14, color: scheme.error),
          const SizedBox(width: 4),
          Text('复制失败', style: TextStyle(fontSize: 11, color: scheme.error)),
        ],
      ),
      _ => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          // 预览与删除独立处理点击，不冒泡触发整卡复制。
          HintRegion(
            message: '预览',
            focusAnchor: true,
            child: IconButton(
              visualDensity: VisualDensity.compact,
              icon: const Icon(Icons.open_in_full, size: 15),
              onPressed: () => unawaited(onPreview()),
            ),
          ),
          if (onDelete != null)
            HintRegion(
              message: '本机删除',
              focusAnchor: true,
              child: IconButton(
                visualDensity: VisualDensity.compact,
                icon: const Icon(Icons.delete_outline, size: 17),
                onPressed: () => unawaited(onDelete!()),
              ),
            ),
        ],
      ),
    };
    // 反馈区域固定占位避免高度跳动；按钮态保持固有尺寸不收窄。
    return switch (copyPhase) {
      '' => child,
      _ => SizedBox(width: 74, height: 24, child: Center(child: child)),
    };
  }

  /// 组合内容区、细分隔线和底部信息带。
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final highlight = copyPhase == 'succeeded';
    return Material(
      color: highlight
          ? Color.lerp(scheme.surface, scheme.primary, 0.08)
          : selected
          ? scheme.surfaceContainerLow
          : scheme.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(
          color: selected
              ? scheme.onSurface.withValues(alpha: 0.35)
              : Theme.of(context).dividerColor,
        ),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(12),
        onTap: onTap,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: EdgeInsets.all(compact ? 11 : 17),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    record['kind'] == 'image'
                        ? Icons.image_outlined
                        : record['kind'] == 'link'
                        ? Icons.link
                        : Icons.notes,
                    size: compact ? 21 : 25,
                    color: scheme.onSurfaceVariant,
                  ),
                  const SizedBox(width: 11),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          record['title'] as String,
                          maxLines: compact ? 1 : 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontWeight: FontWeight.w600,
                            fontSize: compact ? 12 : 14,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          record['preview'] as String,
                          maxLines: compact ? 1 : 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11,
                            color: scheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  _trailing(context),
                ],
              ),
            ),
            // 两区之间的细分隔线与轻微背景差异。
            Container(height: 1, color: Theme.of(context).dividerColor),
            _infoBand(context),
          ],
        ),
      ),
    );
  }

  /// 底部信息带：来源和时间在左，投递状态在右，最窄窗口允许换行。
  Widget _infoBand(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final source = record['sourceName'] as String? ?? '';
    final infoStyle = TextStyle(fontSize: 10, color: scheme.onSurfaceVariant);
    return Container(
      width: double.infinity,
      decoration: BoxDecoration(
        color: scheme.surfaceContainerLowest,
        borderRadius: const BorderRadius.vertical(bottom: Radius.circular(12)),
      ),
      padding: EdgeInsets.symmetric(horizontal: compact ? 11 : 17, vertical: 6),
      child: LayoutBuilder(
        builder: (context, bounds) => Wrap(
          spacing: 10,
          runSpacing: 3,
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            ConstrainedBox(
              constraints: BoxConstraints(maxWidth: bounds.maxWidth - 10),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  // 来源名称过长时省略，悬停显示完整名称。
                  Flexible(
                    child: HintRegion(
                      message: source,
                      child: Text(
                        source,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: infoStyle,
                      ),
                    ),
                  ),
                  Text(
                    ' · ${_time(record['created'] as int)}',
                    style: infoStyle,
                  ),
                ],
              ),
            ),
            // 投递摘要不截掉等待、部分失败和异常信息。
            ConstrainedBox(
              constraints: BoxConstraints(maxWidth: bounds.maxWidth - 10),
              child: Text(deliverySummary, style: infoStyle),
            ),
          ],
        ),
      ),
    );
  }
}

/// 汇总全部目标的实际结果，部分成功不能隐藏等待或异常。
String _deliverySummary(List<JsonMap> tasks, JsonMap record) {
  if (tasks.isEmpty) {
    return record['received'] == true
        ? record['historyOnly'] == true
              ? '已收到 · 仅历史'
              : '剪贴板已写入'
        : '仅本机';
  }
  var saved = 0;
  var written = 0;
  var pending = 0;
  var failed = 0;
  for (final task in tasks) {
    final status = task['status'];
    if (['received', 'written', 'writeFailed'].contains(status)) saved++;
    if (status == 'written') written++;
    if (status == 'pending') pending++;
    if (['writeFailed', 'expired', 'revoked', 'notAccepted'].contains(status)) {
      failed++;
    }
  }
  return [
    '$saved/${tasks.length} 台已保存',
    if (written > 0) '$written 台已写入',
    if (pending > 0) '$pending 台等待',
    if (failed > 0) '$failed 台异常',
  ].join(' · ');
}

/// 按需加载完整正文，选择变更后才重新读取。
class _RecordDetail extends StatefulWidget {
  /// 创建选中记录的详情；标题说明与复制按钮可由外层固定区提供。
  const _RecordDetail({
    required this.controller,
    required this.record,
    this.floating = false,
    this.showBodyLabel = true,
    this.showCopyButton = true,
    this.onCopy,
  });
  final ZClipController controller;
  final JsonMap record;
  final bool floating;

  /// 是否显示“内容预览”小标题；预览弹窗的标题由固定头部提供。
  final bool showBodyLabel;

  /// 是否显示底部复制按钮；预览弹窗复制按钮固定在滚动区之外。
  final bool showCopyButton;

  /// 统一复制入口；缺省直接执行复制。
  final Future<bool> Function(JsonMap record)? onCopy;

  /// 创建完整载荷的按需缓存。
  @override
  State<_RecordDetail> createState() => _RecordDetailState();
}

class _RecordDetailState extends State<_RecordDetail> {
  late Future<ClipboardContent> _content;

  /// 首次加载选中记录。
  @override
  void initState() {
    super.initState();
    _load();
  }

  /// 仅在选择其他事件时重新解密。
  @override
  void didUpdateWidget(covariant _RecordDetail oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.record['id'] != widget.record['id']) _load();
  }

  /// 从主核心获取一次完整内容。
  void _load() {
    _content = widget.controller
        .command('content', {'id': widget.record['id']})
        .then(
          (value) =>
              ClipboardContent.fromMap(Map<String, dynamic>.from(value as Map)),
        );
  }

  /// 展示正文、图片和逐目标真实结果；纵向滚动由外层唯一区域负责。
  @override
  Widget build(BuildContext context) {
    final record = widget.record;
    final c = widget.controller;
    final deliveries = _rows(c.state['tasks'])
        .where((t) => t['eventId'] == record['id'])
        .toList();
    return _Surface(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (widget.showBodyLabel) ...[
            const Text(
              '内容预览',
              style: TextStyle(fontSize: 11, letterSpacing: 1),
            ),
            const SizedBox(height: 16),
          ],
          Text(
            record['title'] as String,
            style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 14),
          FutureBuilder<ClipboardContent>(
            key: ValueKey(record['id']),
            future: _content,
            builder: (context, snapshot) {
              if (snapshot.hasError) return const Text('记录已清理或暂时无法解密');
              if (!snapshot.hasData) {
                return const Center(child: CircularProgressIndicator());
              }
              final content = snapshot.data!;
              if (content.kind == ContentKind.image) {
                return _ContentImage(bytes: content.png!, height: 220);
              }
              // 文本可选择但不拥有独立纵向滚动，不与外层滚动区域叠加。
              return SelectionArea(
                child: Text(
                  content.text,
                  style: const TextStyle(fontSize: 12, height: 1.9),
                ),
              );
            },
          ),
          const SizedBox(height: 16),
          if (widget.showCopyButton)
            FilledButton.icon(
              onPressed: () => unawaited(_copyFromDetail(context)),
              icon: const Icon(Icons.copy_outlined, size: 17),
              label: const Text('复制到本机'),
            ),
          const SizedBox(height: 12),
          Text(
            '${record['sourceName']} · ${_time(record['created'] as int)}',
            style: const TextStyle(fontSize: 11),
          ),
          if (record['received'] == true)
            Padding(
              padding: const EdgeInsets.only(top: 14),
              child: _Badge(
                record['historyOnly'] == true ? '仅历史 · 可手动取用' : '已写入剪贴板',
              ),
            ),
          if (deliveries.isNotEmpty) ...[
            const SizedBox(height: 24),
            const Text('逐设备投递', style: TextStyle(fontSize: 11)),
            for (final task in deliveries)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      _rows(c.state['members'])
                                  .where((m) => m['id'] == task['target'])
                                  .firstOrNull?['name']
                              as String? ??
                          '已移除设备',
                      style: const TextStyle(fontSize: 12),
                    ),
                    const SizedBox(height: 5),
                    _Badge(
                      _deliveryText(task),
                      connected: [
                        'received',
                        'written',
                      ].contains(task['status']),
                      warning: [
                        'pending',
                        'expired',
                        'notAccepted',
                        'writeFailed',
                      ].contains(task['status']),
                    ),
                  ],
                ),
              ),
          ],
        ],
      ),
    );
  }

  /// 详情复制按钮走统一入口，真实结果决定后续提示。
  Future<bool> _copyFromDetail(BuildContext context) async {
    final onCopy = widget.onCopy;
    if (onCopy != null) return onCopy(widget.record);
    final copied = await _execute(context, widget.controller, 'copy', {
      'id': widget.record['id'],
    });
    return copied == true;
  }
}

/// 两个预览入口按实际显示尺寸解码，复用原始字节和图像缓存键。
class _ContentImage extends StatelessWidget {
  /// 原始图片只用于显示缩略图，复制与发送仍使用完整载荷。
  const _ContentImage({required this.bytes, required this.height});
  final Uint8List bytes;
  final double height;

  /// 保持宽高比并限制解码像素，避免小预览分配整幅高分辨率图像。
  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final ratio = MediaQuery.devicePixelRatioOf(context);
      final width = constraints.hasBoundedWidth ? constraints.maxWidth : 560.0;
      return Image(
        image: ResizeImage(
          MemoryImage(bytes),
          width: (width * ratio).ceil().clamp(1, 4096),
          height: (height * ratio).ceil().clamp(1, 2048),
          policy: ResizeImagePolicy.fit,
        ),
        height: height,
        fit: BoxFit.contain,
        errorBuilder: (_, _, _) => const Text('图片无法预览，原始内容仍可手动取用'),
      );
    },
  );
}

/// 独立浮窗的可交互内容，不运行第二个同步核心。
class FloatingDesktop extends StatelessWidget {
  /// 使用主引擎代理控制器。
  const FloatingDesktop({required this.controller, super.key});

  /// 只代理用户操作和状态。
  final ZClipController controller;

  /// 构建紧凑列表、固定和设置入口。
  @override
  Widget build(BuildContext context) {
    final c = controller;
    final state = c.state;
    if (state['ready'] != true) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    final pinned = (state['settings'] as Map)['floatingPinned'] == true;
    return Scaffold(
      backgroundColor: Theme.of(context).scaffoldBackgroundColor,
      body: Column(
        children: [
          Expanded(child: _History(controller: c, floating: true)),
          Padding(
            padding: const EdgeInsets.fromLTRB(14, 6, 14, 10),
            child: Row(
              children: [
                const Expanded(child: SizedBox.shrink()),
                Text(
                  pinned ? '已固定' : '临时浮窗',
                  style: const TextStyle(fontSize: 10),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 显示逐目标事实，不将连接状态当作投递结果。
String _deliveryText(JsonMap task) => switch (task['status']) {
  'pending' => task['phase'] == 'backfill' ? '待发送 · 补发仅历史' : '待发送',
  'received' => task['historyOnly'] == true ? '目标已收到 · 仅历史' : '目标已收到',
  'written' => '剪贴板已写入',
  'writeFailed' => '已收到 · 剪贴板写入失败',
  'expired' => '过期未送达',
  'revoked' => '授权撤销，投递终止',
  'notAccepted' => '容量不足，投递未接纳',
  _ => '等待确认',
};

/// 将真实时间显示为简短本地日期。
String _time(int milliseconds) {
  final date = DateTime.fromMillisecondsSinceEpoch(milliseconds).toLocal();
  return '${date.month}/${date.day} ${date.hour.toString().padLeft(2, '0')}:${date.minute.toString().padLeft(2, '0')}';
}
