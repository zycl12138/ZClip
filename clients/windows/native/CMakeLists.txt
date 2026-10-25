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
  "src/copy_feedback_state.cpp"
  "src/crypto_service.cpp"
  "src/encrypted_store.cpp"
  "src/floating_state.cpp"
  "src/frame_decoder.cpp"
  "src/json_util.cpp"
  "src/liquid_shell.cpp"
  "src/network_service.cpp"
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
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)

# CMake 4 起 SQLite::SQLite3 已弃用；保留旧名兼容低版本 FindSQLite3。
if(TARGET SQLite3::SQLite3)
  set(ZCLIP_SQLITE3_TARGET SQLite3::SQLite3)
else()
  set(ZCLIP_SQLITE3_TARGET SQLite::SQLite3)
endif()

# Release 链接混入调试 CRT 只表现为 LNK4098 告警，导入库路径是唯一可提前定位的证据。
# 多配置生成器下 IMPORTED_LOCATION 通常为空，必须读按配置拆分的属性。
function(zclip_report_imported_library TARGET)
  if(NOT TARGET ${TARGET})
    return()
  endif()
  foreach(config RELEASE DEBUG)
    get_target_property(_location ${TARGET} IMPORTED_LOCATION_${config})
    if(NOT _location)
      get_target_property(_location ${TARGET} IMPORTED_LOCATION)
    endif()
    message(STATUS "ZClip 依赖 ${TARGET} ${config}: ${_location}")
    if(config STREQUAL "RELEASE" AND _location AND _location MATCHES "/debug/")
      message(FATAL_ERROR
        "${TARGET} 的 Release 导入库解析到 vcpkg debug 目录，Release 包会混入调试运行库。")
    endif()
  endforeach()
endfunction()
zclip_report_imported_library(${ZCLIP_SQLITE3_TARGET})
zclip_report_imported_library(OpenSSL::SSL)
zclip_report_imported_library(OpenSSL::Crypto)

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
    "tests/secret_vault_test.cpp"
    "tests/liquid_shell_test.cpp"
    "tests/network_wait_test.cpp"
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
endif()
