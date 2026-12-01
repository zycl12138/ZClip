import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';
import 'package:zclip_windows/main.dart' as application;
import 'package:zclip_windows/platform/windows_services.dart';

const _sample = 'ZClip 本机验收 中文 😀\n第二行';
const _bootstrap = 'ZClip 验收启动内容';

/// 保留与正式应用相同的纯界面副引擎入口。
@pragma('vm:entry-point')
void floatingMain() => application.floatingMain();

/// 显式运行真实原生集成验收；只输出结果，不输出剪贴板正文或密钥。
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final output = Platform.environment['ZCLIP_QA_OUTPUT'];
  if (!Platform.isWindows || output == null) {
    throw StateError('验收程序必须显式指定 Windows 本机结果目录');
  }
  configureDesktopImageBudget();
  // 启动采集前先写入生成内容，避免导入用户既有剪贴板。
  await Clipboard.setData(const ClipboardData(text: _bootstrap));
  final services = WindowsServices();
  final controller = WindowsController(services);
  final boundary = GlobalKey();
  runApp(
    RepaintBoundary(
      key: boundary,
      child: ZClipApp(platform: ClientPlatform.windows, controller: controller),
    ),
  );
  final report = <String, dynamic>{'status': 'running'};
  final directory = Directory(output)..createSync(recursive: true);
  final reportFile = File('$output/result.json');
  var stage = '初始化';
  try {
    await controller.initialize();
    if (controller.state['error'] != null) {
      report['initialization_error'] = controller.state['error'];
    }
    _check(controller.state['ready'] == true, '本机服务未就绪');
    if (Platform.environment['ZCLIP_QA_PHASE'] == 'restart') {
      stage = '重启恢复';
      final previous = jsonDecode(
        await File('$output/first-run.json').readAsString(),
      ) as Map;
      _check(
        (await controller.engine.content(previous['text_id'] as String)).text ==
            _sample,
        '文本未恢复',
      );
      _check(
        (await controller.engine.content(previous['image_id'] as String))
                .kind ==
            ContentKind.image,
        '图片未恢复',
      );
      report['restart_restores_text_and_image'] = true;
      for (final id in List<String>.from(previous['created_ids'] as List)) {
        await controller.command('delete', {'id': id});
      }
      final bootstrapIds = controller.engine.history
          .where((row) => row['title'] == _bootstrap)
          .map((row) => row['id'] as String)
          .toList();
      for (final id in bootstrapIds) {
        await controller.command('delete', {'id': id});
      }
      report['deleted_generated_records'] = true;
    } else {
      stage = '文本采集与复制';
      final created = <String>[];
      final previousRun = File('$output/first-run.json');
      final previousIds = previousRun.existsSync()
          ? List<String>.from(
              (jsonDecode(await previousRun.readAsString())
                      as Map)['created_ids']
                  as List,
            )
          : <String>[];
      for (final text in [
        _sample,
        'https://example.com/zclip-qa',
        'https://',
      ]) {
        final existing = controller.engine.history
            .map((row) => row['id'])
            .toSet();
        final changed = Completer<JsonMap>();

        /// 观察内存摘要，避免为等待采集反复查询数据库。
        void observed() {
          for (final row in controller.engine.history) {
            if (row['title'] == text.split('\n').first &&
                !existing.contains(row['id']) &&
                !changed.isCompleted) {
              changed.complete(row);
            }
          }
        }

        controller.addListener(observed);
        late JsonMap row;
        try {
          await Clipboard.setData(ClipboardData(text: text));
          observed();
          row = await changed.future.timeout(const Duration(seconds: 10));
        } finally {
          controller.removeListener(observed);
        }
        final id = row['id'] as String;
        created.add(id);
        _check((await controller.engine.content(id)).text == text, '采集文本不一致');
        _check(
          row['kind'] ==
              (text.startsWith('https://example.') ? 'link' : 'text'),
          '分类不一致',
        );
        _check(await controller.command('copy', {'id': id}) == true, '复制未成功');
        _check(
          (await Clipboard.getData('text/plain'))?.text == text,
          '系统回读不一致',
        );
      }
      report['text_link_capture_copy'] = true;
      report['text_id'] = created.first;
      stage = '图片复制与浮窗循环';
      final recorder = ui.PictureRecorder();
      Canvas(recorder).drawRect(
        const Rect.fromLTWH(0, 0, 32, 32),
        Paint()..color = const Color(0x80ff0000),
      );
      final picture = recorder.endRecording();
      final image = await picture.toImage(64, 64);
      final bytes = (await image.toByteData(
        format: ui.ImageByteFormat.rawStraightRgba,
      ))!;
      final rgba = bytes.buffer.asUint8List(
        bytes.offsetInBytes,
        bytes.lengthInBytes,
      );
      final dib = Uint8List(124 + rgba.length);
      final header = ByteData.view(dib.buffer);
      header.setUint32(0, 124, Endian.little);
      header.setInt32(4, 64, Endian.little);
      header.setInt32(8, -64, Endian.little);
      header.setUint16(12, 1, Endian.little);
      header.setUint16(14, 32, Endian.little);
      header.setUint32(16, 3, Endian.little);
      header.setUint32(20, rgba.length, Endian.little);
      header.setUint32(40, 0x00ff0000, Endian.little);
      header.setUint32(44, 0x0000ff00, Endian.little);
      header.setUint32(48, 0x000000ff, Endian.little);
      header.setUint32(52, 0xff000000, Endian.little);
      header.setUint32(56, 0x73524742, Endian.little);
      for (var offset = 0; offset < rgba.length; offset += 4) {
        dib[124 + offset] = rgba[offset + 2];
        dib[125 + offset] = rgba[offset + 1];
        dib[126 + offset] = rgba[offset];
        dib[127 + offset] = rgba[offset + 3];
      }
      image.dispose();
      picture.dispose();
      final existingImages = controller.engine.history
          .map((row) => row['id'])
          .toSet();
      final captured = Completer<String>();

      /// 只接纳写入无来源标记的系统图片后新产生的记录。
      void observedImage() {
        for (final row in controller.engine.history) {
          if (row['kind'] == 'image' &&
              !existingImages.contains(row['id']) &&
              !captured.isCompleted) {
            captured.complete(row['id'] as String);
          }
        }
      }

      controller.addListener(observedImage);
      late String imageId;
      try {
        await _writeImageClipboard(dib);
        imageId = await captured.future.timeout(const Duration(seconds: 10));
      } finally {
        controller.removeListener(observedImage);
      }
      _check(
        (await controller.engine.content(imageId)).kind == ContentKind.image,
        '系统图片未采集',
      );
      report['native_dib_capture'] = true;
      await controller.command('toggleSync');
      created.add(imageId);
      report['image_id'] = imageId;
      report['created_ids'] = {...previousIds, ...created}.toList();
      for (var index = 0; index < 100; index++) {
        await controller.command('desktop', {'action': 'toggle'});
        _check(
          await controller.command('copy', {'id': imageId}) == true,
          '图片复制失败',
        );
        await Future<void>.delayed(const Duration(milliseconds: 60));
        await controller.command('desktop', {'action': 'close'});
      }
      report['image_copy_and_floating_cycles'] = 100;
      stage = '设置、主题与预览';
      for (final theme in ['light', 'dark', 'system']) {
        await controller.command('settings', {'theme': theme});
        _check(controller.engine.settings['theme'] == theme, '主题未保存');
      }
      await controller.command('settings', {'floatingPinned': true});
      await controller.command('settings', {'floatingPinned': false});
      await controller.command('appearancePreview', {
        'sessionId': 'qa-preview',
        'mainWindowTranslucency': 40,
      });
      await controller.command('appearancePreviewEnd', {
        'sessionId': 'qa-preview',
      });
      report['settings_and_appearance'] = true;
      final found = await controller.command('search', {'query': 'ZClip 本机验收'});
      _check((found as List).isNotEmpty, '搜索未找到测试内容');
      report['search'] = true;
      stage = '窗口渲染';
      await Future<void>.delayed(const Duration(milliseconds: 800));
      await WidgetsBinding.instance.endOfFrame;
      final render =
          boundary.currentContext!.findRenderObject()! as RenderRepaintBoundary;
      final screenshot = await render.toImage();
      final encoded = (await screenshot.toByteData(
        format: ui.ImageByteFormat.png,
      ))!;
      await File('${directory.path}/application.png').writeAsBytes(
        encoded.buffer.asUint8List(
          encoded.offsetInBytes,
          encoded.lengthInBytes,
        ),
      );
      screenshot.dispose();
      report['rendered_window'] = true;
      await File('$output/first-run.json').writeAsString(jsonEncode(report));
      stage = '暂停空闲观察';
      _check(!controller.engine.enabled, '暂停未生效');
      // 观察期间暂停采集，避免收集用户在其他应用中复制的内容。
      final seconds =
          int.tryParse(Platform.environment['ZCLIP_QA_IDLE_SECONDS'] ?? '') ??
          600;
      await Future<void>.delayed(Duration(seconds: seconds));
      await controller.command('toggleSync');
      _check(controller.engine.enabled, '恢复未生效');
      report['paused_idle_seconds'] = seconds;
      report['pause_resume'] = true;
    }
    report['status'] = 'pass';
  } catch (error) {
    report['status'] = 'fail';
    report['stage'] = stage;
    report['error_type'] = error.runtimeType.toString();
    if (error is StateError) report['detail'] = error.message;
  } finally {
    await reportFile.writeAsString(
      const JsonEncoder.withIndent('  ').convert(report),
    );
    try {
      await controller.command('quit');
    } catch (_) {
      await services.call('desktop.quit');
    }
  }
}

/// 断言本机执行结果，错误说明不包含敏感内容。
void _check(bool condition, String message) {
  if (!condition) throw StateError(message);
}

/// 向系统剪贴板放入无来源标记的生成 DIBV5，验证真实监听与图片采集链路。
Future<void> _writeImageClipboard(Uint8List dib) async {
  final kernel = ffi.DynamicLibrary.open('kernel32.dll');
  final user = ffi.DynamicLibrary.open('user32.dll');
  final allocate = kernel
      .lookupFunction<
        ffi.Pointer<ffi.Void> Function(ffi.Uint32, ffi.IntPtr),
        ffi.Pointer<ffi.Void> Function(int, int)
      >('GlobalAlloc');
  final lock = kernel
      .lookupFunction<
        ffi.Pointer<ffi.Void> Function(ffi.Pointer<ffi.Void>),
        ffi.Pointer<ffi.Void> Function(ffi.Pointer<ffi.Void>)
      >('GlobalLock');
  final unlock = kernel
      .lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Void>),
        int Function(ffi.Pointer<ffi.Void>)
      >('GlobalUnlock');
  final free = kernel
      .lookupFunction<
        ffi.Pointer<ffi.Void> Function(ffi.Pointer<ffi.Void>),
        ffi.Pointer<ffi.Void> Function(ffi.Pointer<ffi.Void>)
      >('GlobalFree');
  final open = user
      .lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Void>),
        int Function(ffi.Pointer<ffi.Void>)
      >('OpenClipboard');
  final empty = user.lookupFunction<ffi.Int32 Function(), int Function()>(
    'EmptyClipboard',
  );
  final close = user.lookupFunction<ffi.Int32 Function(), int Function()>(
    'CloseClipboard',
  );
  final findWindow = user
      .lookupFunction<
        ffi.Pointer<ffi.Void> Function(
          ffi.Pointer<ffi.Uint16>,
          ffi.Pointer<ffi.Uint16>,
        ),
        ffi.Pointer<ffi.Void> Function(
          ffi.Pointer<ffi.Uint16>,
          ffi.Pointer<ffi.Uint16>,
        )
      >('FindWindowW');
  final set = user
      .lookupFunction<
        ffi.Pointer<ffi.Void> Function(ffi.Uint32, ffi.Pointer<ffi.Void>),
        ffi.Pointer<ffi.Void> Function(int, ffi.Pointer<ffi.Void>)
      >('SetClipboardData');
  final memory = allocate(2, dib.length);
  _check(memory.address != 0, '无法分配生成图片');
  var opened = false;
  var transferred = false;
  ffi.Pointer<ffi.Void> className = ffi.nullptr;
  try {
    final characters = 'ZClipMainWindow\u0000'.codeUnits;
    className = allocate(0, characters.length * 2);
    _check(className.address != 0, '无法分配窗口类名称');
    className
        .cast<ffi.Uint16>()
        .asTypedList(characters.length)
        .setAll(0, characters);
    final owner = findWindow(className.cast<ffi.Uint16>(), ffi.nullptr);
    _check(owner.address != 0, '验收主窗口不存在');
    final target = lock(memory);
    _check(target.address != 0, '无法锁定生成图片');
    target.cast<ffi.Uint8>().asTypedList(dib.length).setAll(0, dib);
    unlock(memory);
    for (var attempt = 0; attempt < 20 && !opened; attempt++) {
      opened = open(owner) != 0;
      if (!opened) await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    _check(opened && empty() != 0, '系统剪贴板被占用');
    // CF_DIBV5=17；成功后内存归系统所有，不能再由测试代码释放。
    transferred = set(17, memory).address != 0;
    _check(transferred, '系统图片写入失败');
  } finally {
    if (opened) close();
    if (!transferred) free(memory);
    if (className.address != 0) free(className);
  }
}
