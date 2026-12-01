# zclip_ui

四端共用的最小应用外壳：剪贴板、设备、设置三页，浅深主题与导航。四端默认进入剪贴板；桌面使用侧栏，移动端统一使用底部导航。颜色与字体方向遵循更新后的 `doc/prototype/README.md`。

入口为 `ZClipApp(platform: ClientPlatform..., controller: ...)`。桌面端（macOS、Windows）通过注入 `ZClipController` 已接入真实的历史、设备、设置三页、发送弹窗与独立浮窗界面；未注入控制器的移动端（Android、iOS）仍保持最小应用外壳，只有导航与会话内主题选择可操作，不载入原型的虚构数据，不宣称已连接、已加密或已投递。

页面放在 `lib/src/pages`，组件放在 `lib/src/widgets`，主题放在 `lib/src/theme`。内部 `PageFrame` 复用页面滚动、最大宽度、标题与间距，不从包入口导出。后续界面通过业务核心和平台边界获取真实状态，不直接实现协议、密钥或原生操作。

在本包运行 `flutter test --no-pub`，验证四端默认首页、导航、浅色/深色/跟随系统切换及窄屏滚动；测试不访问系统剪贴板、数据库或远程服务。
