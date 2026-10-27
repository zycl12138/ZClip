# 导入库守卫的 fixture 工程。
#
# 只做 CMake 配置，不编译任何代码、不链接、不打开 SQLite 数据库，也不依赖真实
# Windows 环境：按 -DZCLIP_FIXTURE_CASE 构造一个假的导入目标，再调用真实守卫函数，
# 用 configure 的成败和机器错误标识断言配置映射规则。
#
# 所有用例都显式把目标平台设为 Windows（CMAKE_SYSTEM_NAME），
# 让 CMake 的生成期链接选择和守卫使用同一套 DLL/导入库语义；否则守卫可能按
# Windows 分支取导入库，而 CMake 仍按宿主平台选择另一份链接输入。
cmake_minimum_required(VERSION 3.20)

# 生成期表达式必须有确定的配置上下文：单配置生成器按 Release 取值。
set(CMAKE_BUILD_TYPE "Release" CACHE STRING "fixture 的构建配置上下文")
set(ZCLIP_FIXTURE_CASE "" CACHE STRING "fixture 用例名")
set(ZCLIP_FIXTURE_TRIPLET "x64-windows-static-md" CACHE STRING "fixture 的目标 triplet")
set(ZCLIP_FIXTURE_INSTALLED_ROOT
  "D:/a/ZClip/ZClip/build/windows-native-x64-windows-static-md/vcpkg_installed"
  CACHE PATH "fixture 模拟的 vcpkg 安装根目录")

# 明确目标平台：交叉编译语义下 CMake 自身也按 Windows 选择导入库。
set(CMAKE_SYSTEM_NAME Windows)

project(zclip_sqlite_guard_fixture LANGUAGES NONE)

# 守卫按 VCPKG_TARGET_TRIPLET 判断依赖属于哪个架构，也用它识别 Windows 目标平台。
set(VCPKG_TARGET_TRIPLET "${ZCLIP_FIXTURE_TRIPLET}")

include("${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/ZClipImportedLibrary.cmake")

set(_target_name "zclip::fixture::sqlite3")
set(_triplet "${ZCLIP_FIXTURE_TRIPLET}")
set(_root "${ZCLIP_FIXTURE_INSTALLED_ROOT}")
set(_release_lib "${_root}/${_triplet}/lib/sqlite3.lib")
set(_debug_lib "${_root}/${_triplet}/debug/lib/sqlite3.lib")
set(_alt_release_lib "${_root}/${_triplet}/lib/sqlite3-alt.lib")
set(_release_dll "${_root}/${_triplet}/bin/sqlite3.dll")
set(_debug_dll "${_root}/${_triplet}/debug/bin/sqlite3.dll")

# 用例声明：目标类型、各自声明的属性、显式映射、以及按 CMake 规则应有的链接输入。
set(_type STATIC)
set(_location "")
set(_release_location "")
set(_debug_location "")
set(_release_implib "")
set(_debug_implib "")
set(_release_mapping_set 0)
set(_release_mapping "")
set(_debug_mapping_set 0)
set(_debug_mapping "")
set(_expected_release "")
set(_expected_debug "")

if(ZCLIP_FIXTURE_CASE STREQUAL "release-ok")
  # 正确配置：静态库按配置声明库文件，Release 与 Debug 同属目标 triplet。
  set(_release_location "${_release_lib}")
  set(_debug_location "${_debug_lib}")
  set(_expected_release "${_release_lib}")
  set(_expected_debug "${_debug_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "openssl-unknown-location")
  # 模拟 FindOpenSSL 的 UNKNOWN IMPORTED 目标：只有 LOCATION 的按配置属性，没有 IMPLIB。
  # Release 链接输入就是 IMPORTED_LOCATION_RELEASE，守卫必须允许。
  set(_type UNKNOWN)
  set(_release_location "${_release_lib}")
  set(_debug_location "${_debug_lib}")
  set(_expected_release "${_release_lib}")
  set(_expected_debug "${_debug_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "implib-release-ok")
  # Windows 动态库：DLL 与导入库分别声明，实际链接输入是导入库。
  set(_type SHARED)
  set(_release_location "${_release_dll}")
  set(_debug_location "${_debug_dll}")
  set(_release_implib "${_release_lib}")
  set(_debug_implib "${_debug_lib}")
  set(_expected_release "${_release_lib}")
  set(_expected_debug "${_debug_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "release-ok-config-independent")
  # 未配置映射且只有配置无关属性时，Release 与 Debug 都采用它。
  set(_location "${_release_lib}")
  set(_expected_release "${_release_lib}")
  set(_expected_debug "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-config-release")
  # 只安装 Release 库，Debug 显式映射到 Release，属于必须保留的合法配置。
  set(_release_location "${_release_lib}")
  set(_debug_mapping_set 1)
  set(_debug_mapping "RELEASE")
  set(_expected_release "${_release_lib}")
  set(_expected_debug "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-multi-skip-missing")
  # 映射列表首个配置目标并未提供，必须跳过后采用 RELEASE。
  set(_release_location "${_release_lib}")
  set(_debug_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "NOTPROVIDED;RELEASE")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-config-independent")
  # 尾部空元素：映射的空元素表示配置无关属性，必须优先于同名按配置属性被采用。
  set(_location "${_release_lib}")
  set(_release_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "NOTPROVIDED;")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-empty-overall")
  # 显式整体为空的映射：只有配置无关属性可用，同名 Release 属性不得抢先。
  set(_location "${_release_lib}")
  set(_release_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-empty-leading")
  # 首部空元素：配置无关属性排在 RELEASE 之前，必须优先采用。
  set(_location "${_release_lib}")
  set(_release_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping ";RELEASE")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-empty-middle")
  # 中间空元素：跳过不存在的 NOTPROVIDED 后先遇到空元素，采用配置无关属性。
  set(_location "${_release_lib}")
  set(_release_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "NOTPROVIDED;;RELEASE")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-release-before-empty")
  # 顺序用例：前面的 RELEASE 已经可用，不能跳过它去采用后面的空元素。
  set(_location "${_alt_release_lib}")
  set(_release_location "${_release_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "RELEASE;")
  set(_expected_release "${_release_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "release-missing")
  # 只声明了 Debug 库，Release 链接输入无法解析。
  set(_debug_location "${_debug_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-config-missing")
  # 显式映射到不存在的配置：Release 属性齐备也不得被采用。
  set(_release_location "${_release_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "NOTPROVIDED")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-release-to-debug")
  # 两套库都声明，但映射让 Release 实际链接 Debug 库。
  set(_release_location "${_release_lib}")
  set(_debug_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "DEBUG")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "mapped-multi-first-available")
  # 多个可用映射配置时按列表顺序取第一个，即 DEBUG。
  set(_release_location "${_release_lib}")
  set(_debug_location "${_debug_lib}")
  set(_release_mapping_set 1)
  set(_release_mapping "DEBUG;RELEASE")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "implib-release-points-to-debug")
  # DLL 正常但 Release 导入库指向 debug/lib：实际链接输入仍是调试库。
  set(_type SHARED)
  set(_release_location "${_release_dll}")
  set(_release_implib "${_debug_lib}")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "triplet-mismatch")
  # Release 与 Debug 来自不同架构目录。
  set(_release_location "${_release_lib}")
  set(_debug_location "${_root}/arm64-windows-static-md/debug/lib/sqlite3.lib")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "release-triplet-off-target")
  # 两者都属于 arm64，整体借用了另一架构的依赖。
  set(_release_location "${_root}/arm64-windows-static-md/lib/sqlite3.lib")
  set(_debug_location "${_root}/arm64-windows-static-md/debug/lib/sqlite3.lib")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "deep-long-path-debug")
  # 超长路径、深层目录下的调试布局，只能按机器标识判定。
  set(_release_location
    "${_root}/a-very-long-install-root-name-used-to-force-line-wrapping/${_triplet}/debug/lib/sqlite3.lib")
elseif(ZCLIP_FIXTURE_CASE STREQUAL "missing-target")
  # 目标不存在，守卫必须在入口处报错。
  set(_target_name "zclip::fixture::absent")
else()
  message(FATAL_ERROR
    "[ZCLIP_FIXTURE_UNKNOWN] 未知的 fixture 用例：${ZCLIP_FIXTURE_CASE}")
endif()

if(NOT ZCLIP_FIXTURE_CASE STREQUAL "missing-target")
  add_library(${_target_name} ${_type} IMPORTED)
  if(_location)
    set_target_properties(${_target_name} PROPERTIES IMPORTED_LOCATION "${_location}")
  endif()
  if(_release_location)
    set_target_properties(${_target_name} PROPERTIES IMPORTED_LOCATION_RELEASE "${_release_location}")
  endif()
  if(_debug_location)
    set_target_properties(${_target_name} PROPERTIES IMPORTED_LOCATION_DEBUG "${_debug_location}")
  endif()
  if(_release_implib)
    set_target_properties(${_target_name} PROPERTIES IMPORTED_IMPLIB_RELEASE "${_release_implib}")
  endif()
  if(_debug_implib)
    set_target_properties(${_target_name} PROPERTIES IMPORTED_IMPLIB_DEBUG "${_debug_implib}")
  endif()

  # 与真实包一致地声明目标提供的配置集合。
  set(_imported_configurations "")
  if(_release_location OR _release_implib)
    list(APPEND _imported_configurations RELEASE)
  endif()
  if(_debug_location OR _debug_implib)
    list(APPEND _imported_configurations DEBUG)
  endif()
  if(_imported_configurations)
    set_target_properties(${_target_name} PROPERTIES
      IMPORTED_CONFIGURATIONS "${_imported_configurations}")
  endif()

  if(_release_mapping_set)
    set_target_properties(${_target_name} PROPERTIES
      MAP_IMPORTED_CONFIG_RELEASE "${_release_mapping}")
  endif()
  if(_debug_mapping_set)
    set_target_properties(${_target_name} PROPERTIES
      MAP_IMPORTED_CONFIG_DEBUG "${_debug_mapping}")
  endif()
endif()

# 调用被测守卫：映射非法时 configure 以 FATAL_ERROR 结束，驱动脚本据退出码与标识断言。
zclip_assert_imported_library(${_target_name})

# 允许的配置分支必须与用例按 CMake 规则写下的期望输入一致，
# 用声明的期望值核对守卫的结论，而不是只比较守卫自己计算的结果。
if(_expected_release)
  zclip_resolve_imported_library("${_target_name}" RELEASE _actual_release)
  if(NOT _actual_release STREQUAL _expected_release)
    message(FATAL_ERROR
      "[ZCLIP_FIXTURE_EXPECTATION] Release 链接输入与用例声明不一致："
      "实际=${_actual_release}，期望=${_expected_release}")
  endif()
endif()
if(_expected_debug)
  zclip_resolve_imported_library("${_target_name}" DEBUG _actual_debug)
  if(NOT _actual_debug STREQUAL _expected_debug)
    message(FATAL_ERROR
      "[ZCLIP_FIXTURE_EXPECTATION] Debug 链接输入与用例声明不一致："
      "实际=${_actual_debug}，期望=${_expected_debug}")
  endif()
endif()

# 正向用例再用 CMake 自身的生成期选择独立核对一次：$<TARGET_LINKER_FILE> 给出
# CMake 认定的链接输入——Windows 动态库取导入库，UNKNOWN 与静态库取
# IMPORTED_LOCATION，与守卫的 Release 结论一起写入结果文件。
# 文件名带 $<CONFIG>，多配置生成器下也能取到明确的 Release 结果。
if(_expected_release)
  file(GENERATE
    OUTPUT "${CMAKE_BINARY_DIR}/cmake-selected-linker-check-$<CONFIG>.txt"
    CONTENT "$<IF:$<STREQUAL:$<TARGET_LINKER_FILE:${_target_name}>,${_actual_release}>,MATCH,MISMATCH>\n")
endif()

message(STATUS "ZCLIP_FIXTURE_RESULT=pass")
