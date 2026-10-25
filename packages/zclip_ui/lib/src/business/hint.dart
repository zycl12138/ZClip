import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

/// 提示文字与测量共用的默认样式，覆盖 macOS 与测试环境。
const TextStyle _defaultHintTextStyle = TextStyle(
  fontFamily: '.AppleSystemUIFont',
  fontSize: 12,
  fontWeight: FontWeight.w400,
  height: 1.35,
);

/// 鼠标锚点的固定偏移。
const Offset _pointerOffset = Offset(12, 18);

/// 与可用区域保留的最小间距。
const double _hintMargin = 8;

/// 提示最大宽度，长说明换行。
const double _hintMaxWidth = 280;

/// 提示容器横向与纵向内边距，测量与渲染共用。
const EdgeInsets _hintPadding = EdgeInsets.symmetric(
  horizontal: 9,
  vertical: 5,
);

/// 一次提示的窗口位置与文字。
@immutable
class HintLayout {
  /// 创建已定位的提示。
  const HintLayout({
    required this.message,
    required this.left,
    required this.top,
    required this.maxWidth,
  });

  /// 说明文字。
  final String message;

  /// 相对窗口左上角的位置，统一使用逻辑坐标。
  final double left;

  /// 纵向位置，同样相对窗口左上角。
  final double top;

  /// 文字可用的最大宽度。
  final double maxWidth;
}

/// 窗口级提示控制器：事件驱动定位，合并到绘制帧，不轮询指针。
class HintController extends ChangeNotifier {
  /// 创建窗口级提示控制器；平台可注入系统字体样式。
  HintController({this.textStyle = _defaultHintTextStyle});

  /// 进入目标后统一等待的时间。
  static const Duration delay = Duration(milliseconds: 500);

  /// 测量与实际渲染共用的文字样式。
  final TextStyle textStyle;

  HintLayout? _layout;
  Timer? _timer;
  Object? _target;
  String _message = '';
  Offset? _pointer;
  Rect? _bounds;
  Size _windowSize = Size.zero;

  /// 当前显示中的提示；空值表示没有提示。
  HintLayout? get layout => _layout;

  /// 鼠标进入或移动：同一目标内跟随鼠标，不重新开始等待。
  // ignore: public_member_api_docs
  void hoverMouse(
    Object target,
    String message,
    Offset globalPosition,
    Size windowSize,
  ) {
    _windowSize = windowSize;
    if (!identical(_target, target)) {
      // 切换目标立即关闭旧提示，为新目标重新计时。
      _hide();
      _target = target;
      _message = message;
      _bounds = null;
      _pointer = globalPosition;
      _schedule();
      return;
    }
    _message = message;
    _pointer = globalPosition;
    if (_layout != null) {
      // 已显示的提示在目标内跟随鼠标移动。
      _apply();
      notifyListeners();
    }
  }

  /// 鼠标离开目标。
  void exitMouse(Object target) {
    if (identical(_target, target)) _hide();
  }

  /// 键盘焦点进入：以控件边界为锚点，不依赖鼠标位置。
  void focusTarget(
    Object target,
    String message,
    Rect bounds,
    Size windowSize,
  ) {
    _windowSize = windowSize;
    if (identical(_target, target) && _layout != null) return;
    _hide();
    _target = target;
    _message = message;
    _pointer = null;
    _bounds = bounds;
    _schedule();
  }

  /// 键盘焦点离开。
  void blurTarget(Object target) {
    if (identical(_target, target)) _hide();
  }

  /// 滚动、点击、拖动、打开模态或隐藏窗口时立即关闭。
  void hide() => _hide();

  /// 安排延迟显示，等待期间不产生布局。
  void _schedule() {
    _timer?.cancel();
    _timer = Timer(delay, () {
      _timer = null;
      if (_target == null) return;
      _apply();
      notifyListeners();
    });
  }

  /// 计算当前锚点对应的位置并更新布局。
  void _apply() {
    final window = _windowSize;
    if (window == Size.zero) return;
    final pointer = _pointer;
    final bounds = _bounds;
    final size = _measure(_message);
    if (pointer != null) {
      var left = pointer.dx + _pointerOffset.dx;
      var top = pointer.dy + _pointerOffset.dy;
      // 右侧或底部空间不足时翻转，并与指针保持对称间距。
      if (left + size.width > window.width - _hintMargin) {
        left = pointer.dx - _pointerOffset.dx - size.width;
      }
      if (top + size.height > window.height - _hintMargin) {
        top = pointer.dy - _pointerOffset.dy - size.height;
      }
      _layout = _bounded(left, top, size, window);
    } else if (bounds != null) {
      var left = bounds.left;
      var top = bounds.bottom + _hintMargin;
      if (top + size.height > window.height - _hintMargin) {
        top = bounds.top - _hintMargin - size.height;
      }
      _layout = _bounded(left, top, size, window);
    }
  }

  /// 将位置限制在窗口可用区域内。
  HintLayout _bounded(double left, double top, Size size, Size window) {
    final maxWidth = math.min(_hintMaxWidth, window.width - _hintMargin * 2);
    left = left.clamp(
      _hintMargin,
      math.max(_hintMargin, window.width - _hintMargin - size.width),
    );
    top = top.clamp(
      _hintMargin,
      math.max(_hintMargin, window.height - _hintMargin - size.height),
    );
    return HintLayout(
      message: _message,
      left: left,
      top: top,
      maxWidth: maxWidth,
    );
  }

  /// 按渲染样式测量提示：文本按容器内容宽度布局，尺寸包含实际内边距，
  /// 换行高度与翻转判断均与真实渲染一致。
  Size _measure(String message) {
    final containerMax = math.min(
      _hintMaxWidth,
      math.max(1, _windowSize.width - _hintMargin * 2),
    );
    final painter = TextPainter(
      text: TextSpan(text: message, style: textStyle),
      textDirection: TextDirection.ltr,
    );
    painter.layout(maxWidth: containerMax - _hintPadding.horizontal);
    final size = Size(
      painter.width + _hintPadding.horizontal,
      painter.height + _hintPadding.vertical,
    );
    painter.dispose();
    return size;
  }

  /// 关闭提示并取消尚未到期的等待。
  void _hide() {
    _timer?.cancel();
    _timer = null;
    _target = null;
    _pointer = null;
    _bounds = null;
    if (_layout != null) {
      _layout = null;
      notifyListeners();
    }
  }

  /// 隐藏窗口或销毁宿主时不保留计时任务。
  @override
  void dispose() {
    _timer?.cancel();
    _timer = null;
    super.dispose();
  }
}

/// 向子树提供窗口唯一的提示控制器。
class HintScope extends InheritedWidget {
  /// 使用宿主控制器创建作用域。
  const HintScope({required this.controller, required super.child, super.key});

  /// 窗口级提示控制器。
  final HintController controller;

  /// 获取最近的控制器。
  static HintController of(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<HintScope>()!.controller;

  @override
  bool updateShouldNotify(HintScope oldWidget) =>
      !identical(controller, oldWidget.controller);
}

/// 统一的悬停说明区域：鼠标跟随、可选键盘锚点，替代默认 Tooltip。
class HintRegion extends StatefulWidget {
  /// 创建说明区域；focusAnchor 为真时键盘焦点也触发提示。
  const HintRegion({
    required this.message,
    required this.child,
    this.focusAnchor = false,
    super.key,
  });

  /// 说明文字，同时保留为无障碍描述。
  final String message;

  /// 被说明的内容。
  final Widget child;

  /// 键盘焦点进入时以控件边界为锚点显示提示。
  final bool focusAnchor;

  /// 创建独立的悬停状态。
  @override
  State<HintRegion> createState() => _HintRegionState();
}

class _HintRegionState extends State<HintRegion> {
  final Object _self = Object();
  final FocusNode _focusNode = FocusNode();

  /// 释放焦点监听节点。
  @override
  void dispose() {
    _focusNode.dispose();
    super.dispose();
  }

  /// 鼠标事件已是全局坐标，直接交给控制器。
  void _hover(PointerEvent event) {
    HintScope.of(context).hoverMouse(
      _self,
      widget.message,
      event.position,
      MediaQuery.sizeOf(context),
    );
  }

  /// 控件边界作为键盘锚点。
  void _focusChanged(bool focused) {
    final scope = HintScope.of(context);
    if (focused) {
      final box = context.findRenderObject();
      if (box is! RenderBox || !box.hasSize) return;
      final topLeft = box.localToGlobal(Offset.zero);
      scope.focusTarget(
        _self,
        widget.message,
        topLeft & box.size,
        MediaQuery.sizeOf(context),
      );
    } else {
      scope.blurTarget(_self);
    }
  }

  /// 组合鼠标跟随与可选的焦点锚点；监听节点自身不参与焦点遍历，子按钮照常聚焦。
  @override
  Widget build(BuildContext context) {
    Widget region = MouseRegion(
      onHover: _hover,
      onExit: (_) => HintScope.of(context).exitMouse(_self),
      child: Semantics(tooltip: widget.message, child: widget.child),
    );
    if (!widget.focusAnchor) return region;
    _focusNode.canRequestFocus = false;
    return Focus(
      focusNode: _focusNode,
      skipTraversal: true,
      onFocusChange: _focusChanged,
      child: region,
    );
  }
}

/// 每个窗口复用一个提示宿主，通过局部覆盖层更新位置，不重建页面。
class HintHost extends StatefulWidget {
  /// 使用独立控制器包裹窗口内容。
  const HintHost({required this.controller, required this.child, super.key});

  /// 窗口级提示控制器。
  final HintController controller;

  /// 窗口正文。
  final Widget child;

  /// 创建提示覆盖层。
  @override
  State<HintHost> createState() => _HintHostState();
}

class _HintHostState extends State<HintHost> {
  /// 纯悬停移动不关闭；按下或拖动（带按键）立即关闭提示。
  bool _pointerInteracted(PointerEvent event) {
    if (event is PointerDownEvent ||
        (event is PointerMoveEvent && event.buttons != 0)) {
      widget.controller.hide();
    }
    return false;
  }

  /// 组装正文与被动提示层。
  @override
  Widget build(BuildContext context) {
    return HintScope(
      controller: widget.controller,
      child: Listener(
        onPointerDown: _pointerInteracted,
        onPointerMove: _pointerInteracted,
        child: NotificationListener<ScrollUpdateNotification>(
          onNotification: (_) {
            widget.controller.hide();
            return false;
          },
          child: Stack(
            children: [
              Positioned.fill(child: widget.child),
              // 提示层在所有路由之上，但不接收鼠标、不取得焦点。
              ListenableBuilder(
                listenable: widget.controller,
                builder: (context, _) {
                  final layout = widget.controller.layout;
                  if (layout == null) return const SizedBox.shrink();
                  final dark = Theme.of(context).brightness == Brightness.dark;
                  final highContrast = MediaQuery.highContrastOf(context);
                  final radius = BorderRadius.circular(6);
                  return Positioned(
                    left: layout.left,
                    top: layout.top,
                    child: IgnorePointer(
                      child: Container(
                        constraints: BoxConstraints(maxWidth: layout.maxWidth),
                        padding: _hintPadding,
                        decoration: BoxDecoration(
                          color: Color(dark ? 0xff303032 : 0xfff6f6f6)
                              .withValues(alpha: highContrast ? 1 : 0.98),
                          borderRadius: radius,
                          boxShadow: [
                            BoxShadow(
                              color: Colors.black.withValues(
                                alpha: dark ? 0.3 : 0.16,
                              ),
                              blurRadius: 14,
                              offset: const Offset(0, 3),
                            ),
                          ],
                        ),
                        // 前景细边框不参与内边距，避免改变测量尺寸和边缘避让。
                        foregroundDecoration: BoxDecoration(
                          borderRadius: radius,
                          border: Border.all(
                            color: (dark ? Colors.white : Colors.black)
                                .withValues(
                                  alpha: highContrast
                                      ? 0.5
                                      : dark
                                      ? 0.16
                                      : 0.12,
                                ),
                            width: highContrast ? 1 : 0.5,
                          ),
                        ),
                        child: Text(
                          layout.message,
                          style: widget.controller.textStyle.copyWith(
                            color: Color(dark ? 0xfff5f5f7 : 0xff1d1d1f),
                          ),
                        ),
                      ),
                    ),
                  );
                },
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// 模态路由出现时关闭提示，避免说明停留在被遮挡内容上。
class HintRouteObserver extends NavigatorObserver {
  /// 绑定窗口级控制器。
  HintRouteObserver(this._controller);

  final HintController _controller;

  /// 路由压入时关闭。
  @override
  void didPush(Route<dynamic> route, Route<dynamic>? previousRoute) =>
      _controller.hide();

  /// 路由弹出时同样清理遗留提示。
  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) =>
      _controller.hide();
}
