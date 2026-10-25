import 'package:flutter/foundation.dart';
import 'package:zclip_core/zclip_core.dart';

/// 窗口共享的业务控制器；界面只提交命令和展示已提交状态。
abstract class ZClipController extends ChangeNotifier {
  /// 当前窗口可展示的状态，不包含完整正文或私钥。
  JsonMap get state;

  /// 提交用户命令并返回真实结果，失败时抛出受控错误。
  Future<dynamic> command(String name, [JsonMap arguments = const {}]);
}
