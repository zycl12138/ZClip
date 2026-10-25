import 'dart:async';
import 'dart:collection';

import 'package:zclip_core/zclip_core.dart';

/// 按发起顺序串行执行复制请求的有界队列；队列只保存记录标识。
class CopyRequestQueue {
  /// 使用真实复制入口和有界容量创建队列。
  CopyRequestQueue(this._execute, {this.capacity = 128}) : assert(capacity > 0);

  final Future<bool> Function(String id) _execute;
  final ListQueue<_CopyRequest> _pending = ListQueue<_CopyRequest>();
  Completer<void>? _idle;
  bool _draining = false;
  int _accepted = 0;

  /// 允许同时接纳的最大请求数，包含正在执行的一项。
  final int capacity;

  /// 提交一次复制请求；超出容量时返回受控繁忙错误，不无限排队。
  Future<bool> submit(String id) {
    if (_accepted >= capacity) {
      return Future<bool>.error(const ZClipException('busy', '复制请求过多，请稍后重试'));
    }
    _accepted++;
    final request = _CopyRequest(id);
    _pending.add(request);
    unawaited(_drain());
    return request.completer.future;
  }

  /// 逐个执行已接纳请求；单次失败不阻断后续请求。
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_pending.isNotEmpty) {
        final request = _pending.removeFirst();
        var result = false;
        try {
          result = await _execute(request.id);
        } catch (_) {
          result = false;
        }
        _accepted--;
        if (!request.completer.isCompleted) request.completer.complete(result);
      }
    } finally {
      _draining = false;
      _completeIdleIfNeeded();
    }
  }

  /// 等待全部已接纳请求落定；空闲时立即完成，不使用零延迟轮询。
  Future<void> awaitIdle() {
    if (_accepted == 0 && !_draining) return Future<void>.value();
    final idle = _idle ??= Completer<void>();
    return idle.future;
  }

  /// 队列完全空闲后通知所有等待者，并释放等待对象。
  void _completeIdleIfNeeded() {
    if (_accepted != 0 || _draining) return;
    final idle = _idle;
    _idle = null;
    if (idle != null && !idle.isCompleted) idle.complete();
  }
}

/// 单个排队请求及真实结果回调。
class _CopyRequest {
  /// 创建待执行记录标识。
  _CopyRequest(this.id);

  /// 目标历史记录标识。
  final String id;

  /// 真实剪贴板写入结果。
  final Completer<bool> completer = Completer<bool>();
}
