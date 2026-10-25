import Cocoa
import FlutterMacOS
import ZClipNative

/// 在原生窗口中承载 Flutter 控制器。
class MainFlutterWindow: NSWindow {
  /// 原生桥接与主引擎必须跟随进程存活。
  private var bridge: NativeBridge?
  /// 从界面资源加载窗口后初始化 Flutter 视图和插件。
  override func awakeFromNib() {
    let engine = FlutterEngine(name: "zclip.main", project: nil, allowHeadlessExecution: true)
    let flutterViewController = FlutterViewController(engine: engine, nibName: nil, bundle: nil)
    styleMask.insert(.fullSizeContentView)
    titleVisibility = .hidden
    titlebarAppearsTransparent = true
    isMovableByWindowBackground = false
    isOpaque = false
    backgroundColor = .clear
    let windowFrame = self.frame
    flutterViewController.backgroundColor = .clear
    self.contentViewController = WindowSurfaceController(content: flutterViewController)
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    let bridge = NativeBridge(engine: engine, window: self)
    self.bridge = bridge
    (NSApp.delegate as? AppDelegate)?.bridge = bridge
    minSize = NSSize(width: 680, height: 520)
    setContentSize(NSSize(width: 1160, height: 800))
    center()
    engine.run(withEntrypoint: "main")

    super.awakeFromNib()
  }
}
