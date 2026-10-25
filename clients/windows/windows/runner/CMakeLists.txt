cmake_minimum_required(VERSION 3.14)
project(runner LANGUAGES CXX)

# 定义应用构建目标。重命名时应修改顶层文件中的 BINARY_NAME，
# 而不是这里的值，否则 flutter run
# 将无法正常工作。
#
# 新增的应用源文件应在这里列出。
add_executable(${BINARY_NAME} WIN32
  "app_host.cpp"
  "desktop_service.cpp"
  "flutter_window.cpp"
  "main.cpp"
  "native_bridge.cpp"
  "utils.cpp"
  "win32_window.cpp"
  "${FLUTTER_MANAGED_DIR}/generated_plugin_registrant.cc"
  "Runner.rc"
  "runner.exe.manifest"
)

# 运行器启用异常和 UTF-8，便于在原生边界报告受控错误。
target_compile_features(${BINARY_NAME} PRIVATE cxx_std_17)
target_compile_options(${BINARY_NAME} PRIVATE /W4 /utf-8 /EHsc /wd"4100")
target_compile_definitions(${BINARY_NAME} PRIVATE NOMINMAX _HAS_EXCEPTIONS=1
  _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
target_compile_definitions(${BINARY_NAME} PRIVATE "$<$<CONFIG:Debug>:_DEBUG>")

# 添加构建版本对应的预处理器定义。
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION=\"${FLUTTER_VERSION}\"")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_BUILD=${FLUTTER_VERSION_BUILD}")

# 禁用与 C++ 标准库函数冲突的 Windows 宏。
target_compile_definitions(${BINARY_NAME} PRIVATE "NOMINMAX")

# 添加依赖库和头文件目录。应用专属的
# 依赖也应在这里声明。
target_link_libraries(${BINARY_NAME} PRIVATE flutter flutter_wrapper_app)
target_link_libraries(${BINARY_NAME} PRIVATE zclip_native)
target_link_libraries(${BINARY_NAME} PRIVATE
  "dwmapi.lib" "imm32.lib" "comctl32.lib" "ole32.lib" "oleaut32.lib"
  "shlwapi.lib" "windowscodecs.lib" "wbemuuid.lib" "ws2_32.lib"
  "iphlpapi.lib" "crypt32.lib" "bcrypt.lib" "userenv.lib" "advapi32.lib"
  "shell32.lib")
target_include_directories(${BINARY_NAME} PRIVATE "${CMAKE_SOURCE_DIR}")

# 执行 Flutter 工具的构建步骤，不应移除此依赖。
add_dependencies(${BINARY_NAME} flutter_assemble)

# Release/Profile 链接期若混入 msvcrtd.lib，MSVC 只报 LNK4098 告警并静默产出
# 依赖调试运行库的 exe；候选包必须只链接发布 CRT，因此这里直接拒绝调试
# defaultlib。真有调试 CRT 符号被引用时改为链接期未解析报错，比打包后才发现便宜。
target_link_options(${BINARY_NAME} PRIVATE
  "$<$<OR:$<CONFIG:Release>,$<CONFIG:Profile>>:/NODEFAULTLIB:MSVCRTD>")
