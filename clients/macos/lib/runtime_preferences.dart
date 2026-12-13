import 'package:zclip_desktop/zclip_desktop.dart';

/// 每个 macOS 界面引擎复用共享有界图片缓存预算，保留当前图片并避免累计大量预览。
void configureImageBudget() => configureDesktopImageBudget();
