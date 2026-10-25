/// 标识应用宿主平台，不代表实际能力或成员管理权限。
enum ClientPlatform {
  /// Windows 桌面客户端。
  windows,

  /// macOS 桌面客户端。
  macos,

  /// Android 移动客户端。
  android,

  /// iOS 移动客户端。
  ios;

  /// 当前平台是否采用桌面布局。
  bool get isDesktop => this == windows || this == macos;

  /// 用于界面展示的平台名称。
  String get displayName => switch (this) {
    windows => 'Windows',
    macos => 'macOS',
    android => 'Android',
    ios => 'iOS',
  };
}
