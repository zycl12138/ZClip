cmake_minimum_required(VERSION 3.20)

# 独立原生测试使用 clients/windows/vcpkg.json 的锁定依赖。
if(NOT DEFINED VCPKG_MANIFEST_DIR AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../vcpkg.json")
  set(VCPKG_MANIFEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "Windows vcpkg manifest")
endif()

project(zclip_native LANGUAGES CXX)
enable_language(C)

# 随仓库嵌入的 mDNS 实现；mdns.c 自带演示入口，重命名后仅复用库函数。
add_library(zclip_mdns STATIC
  "third_party/mdns/mdns.c"
)
target_compile_definitions(zclip_mdns PRIVATE
  NOMINMAX
  _CRT_SECURE_NO_WARNINGS
  main=zclip_mdns_demo_main
)
target_include_directories(zclip_mdns PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mdns"
)

# 原生服务保持 C++17，静态链接密码、SQLite 与 JSON 依赖。
add_library(zclip_native STATIC
  "src/clipboard_service.cpp"
  "src/clipboard_formats.cpp"
  "src/copy_feedback_state.cpp"
  "src/crypto_service.cpp"
  "src/encrypted_store.cpp"
  "src/floating_state.cpp"
  "src/frame_decoder.cpp"
  "src/json_util.cpp"
  "src/liquid_shell.cpp"
  "src/main_thread_tasks.cpp"
  "src/network_service.cpp"
  "src/network_address.cpp"
  "src/network_wait.cpp"
  "src/platform_identity.cpp"
  "src/platform_util.cpp"
  "src/secret_vault.cpp"
  "src/translucency_preview.cpp"
)

target_compile_features(zclip_native PUBLIC cxx_std_17)
target_compile_options(zclip_native PRIVATE /W4 /utf-8 /EHsc)
target_compile_definitions(zclip_native PRIVATE
  NOMINMAX
  _WIN32_WINNT=0x0A00
  _CRT_SECURE_NO_WARNINGS
  _HAS_EXCEPTIONS=1
)
target_include_directories(zclip_native PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mdns"
)

find_package(OpenSSL 3.5 CONFIG REQUIRED)
# 锁定 vcpkg 的 sqlite3 端口自带 unofficial-sqlite3 配置包，直接采用它给出的明确导入目标。
# 不用 FindSQLite3 模块：它在部分 triplet 上只解析出单个 debug/lib/sqlite3.lib，
# 曾让 ARM64 的 Release 配置链接到调试库。
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)

set(ZCLIP_SQLITE3_TARGET unofficial::sqlite3::sqlite3)
if(NOT TARGET ${ZCLIP_SQLITE3_TARGET})
  message(FATAL_ERROR
    "unofficial-sqlite3 配置包未提供 ${ZCLIP_SQLITE3_TARGET}；"
    "请核对 clients/windows/vcpkg.json 与 vcpkg-configuration.json 锁定的 sqlite3 版本。")
endif()

# Release 链接混入调试 CRT 只表现为 LNK4098 告警，导入库路径是唯一可提前定位的证据。
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ZClipImportedLibrary.cmake")
zclip_assert_imported_library(${ZCLIP_SQLITE3_TARGET})
zclip_assert_imported_library(OpenSSL::SSL)
zclip_assert_imported_library(OpenSSL::Crypto)

target_link_libraries(zclip_native PUBLIC
  zclip_mdns
  OpenSSL::SSL
  OpenSSL::Crypto
  ${ZCLIP_SQLITE3_TARGET}
  nlohmann_json::nlohmann_json
  Threads::Threads
  ws2_32
  iphlpapi
  crypt32
  bcrypt
  userenv
  advapi32
  ole32
  oleaut32
  wbemuuid
  shlwapi
  windowscodecs
  winhttp
  imm32
  comctl32
  shell32
)

include(CTest)
if(BUILD_TESTING)
  find_package(GTest CONFIG REQUIRED)
  add_executable(zclip_native_tests
    "tests/frame_decoder_test.cpp"
    "tests/floating_state_test.cpp"
    "tests/copy_feedback_test.cpp"
    "tests/crypto_service_test.cpp"
    "tests/encrypted_store_test.cpp"
    "tests/secret_vault_test.cpp"
    "tests/liquid_shell_test.cpp"
    "tests/main_thread_tasks_test.cpp"
    "tests/network_wait_test.cpp"
    "tests/network_address_test.cpp"
    "tests/clipboard_formats_test.cpp"
    "tests/clipboard_image_test.cpp"
    "tests/translucency_preview_test.cpp"
  )
  target_compile_features(zclip_native_tests PRIVATE cxx_std_17)
  target_compile_options(zclip_native_tests PRIVATE /W4 /utf-8 /EHsc)
  target_compile_definitions(zclip_native_tests PRIVATE
    NOMINMAX
    _WIN32_WINNT=0x0A00
    _CRT_SECURE_NO_WARNINGS
    _HAS_EXCEPTIONS=1
  )
  target_link_libraries(zclip_native_tests PRIVATE zclip_native GTest::gtest_main)
  include(GoogleTest)
  gtest_discover_tests(zclip_native_tests)

  add_executable(zclip_network_idle_probe
    "tests/network_idle_probe.cpp"
  )
  target_compile_features(zclip_network_idle_probe PRIVATE cxx_std_17)
  target_compile_options(zclip_network_idle_probe PRIVATE /W4 /utf-8 /EHsc)
  target_compile_definitions(zclip_network_idle_probe PRIVATE
    NOMINMAX
    _WIN32_WINNT=0x0A00
    _CRT_SECURE_NO_WARNINGS
    _HAS_EXCEPTIONS=1
  )
  target_link_libraries(zclip_network_idle_probe PRIVATE zclip_native)

  # 显式运行的集成探针使用真实回环网络；不作为不绑定端口的单元测试执行。
  add_executable(zclip_network_integration_probe "tests/network_integration_probe.cpp")
  target_compile_features(zclip_network_integration_probe PRIVATE cxx_std_17)
  target_compile_options(zclip_network_integration_probe PRIVATE /W4 /utf-8 /EHsc)
  target_compile_definitions(zclip_network_integration_probe PRIVATE NOMINMAX _WIN32_WINNT=0x0A00)
  target_link_libraries(zclip_network_integration_probe PRIVATE zclip_native)
endif()
