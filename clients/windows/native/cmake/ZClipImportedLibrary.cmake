# 校验 vcpkg 导入目标在各构建配置下真正参与链接的库路径。
#
# Release 混入调试 CRT 在链接期只表现为 LNK4098 告警，产物照常生成，
# 要到运行时才暴露；实际链接输入是配置阶段唯一能提前定位的证据，
# 因此这里只做只读检查，一旦映射错误就让 configure 直接失败。
#
# 每个失败分支在中文诊断前带一个无空格的机器标识（形如 [ZCLIP_IMPORT_*]）：
# CMake 会按终端宽度折行中文消息，按整行中文子串匹配并不可靠。

# 判断目标的链接输入是否来自 Windows 导入库。
#
# 只有真正的动态库才在 Windows 上通过 IMPORTED_IMPLIB 链接；静态库和 UNKNOWN
# 目标都按 CMake 的库语义读取 IMPORTED_LOCATION 及其按配置拆分的属性。
# UNKNOWN 只表示“项目外部的库文件”（FindOpenSSL 提供的 OpenSSL::Crypto /
# OpenSSL::SSL 就是 UNKNOWN IMPORTED），不能凭 Windows 平台或 triplet 推断它
# 必须使用 IMPLIB，否则会去读目标根本没有设置的属性并误报链接输入缺失。
#
# 平台用 vcpkg triplet 判定而不只看 WIN32，否则在非 Windows 宿主上运行 fixture
# 无法覆盖 Windows 动态库分支；triplet 直接编码目标操作系统。
function(zclip_import_links_via_implib TARGET OUT_VARIABLE)
  get_target_property(_type "${TARGET}" TYPE)
  set(_via_implib 0)
  if(_type STREQUAL "SHARED_LIBRARY")
    set(_windows 0)
    if(WIN32)
      set(_windows 1)
    elseif(DEFINED VCPKG_TARGET_TRIPLET AND VCPKG_TARGET_TRIPLET MATCHES "windows")
      set(_windows 1)
    endif()
    if(_windows)
      set(_via_implib 1)
    endif()
  endif()
  set("${OUT_VARIABLE}" "${_via_implib}" PARENT_SCOPE)
endfunction()

# 按 CMake 导入目标的配置映射规则，读取某个基属性在指定配置下的取值。
#
# 设置了 MAP_IMPORTED_CONFIG_<CONFIG> 时，按列表顺序取第一个由目标提供的配置；
# 空元素表示配置无关属性，映射全部失效即视为不可用，绝不回头采用同名配置。
# 显式映射整体为空串表示“映射只包含配置无关属性”，需要单独处理；
# 遍历显式映射必须用 IN LISTS：未引用的 ${_mapping} 展开会丢弃空元素，
# 而空元素出现在首部、中间和尾部时都必须按原顺序参与选择。
# 未设置映射时先用同名的按配置属性，再回退配置无关属性，与 CMake 默认查找一致。
#
# PROPERTY_BASE 取 IMPORTED_LOCATION 或 IMPORTED_IMPLIB。
# OUT_CONFIG 为选中的导入配置名，采用配置无关属性时为空串。
function(zclip_resolve_imported_property TARGET CONFIG PROPERTY_BASE OUT_VALUE OUT_CONFIG)
  string(TOUPPER "${CONFIG}" _config_upper)
  set(_mapping_property "MAP_IMPORTED_CONFIG_${_config_upper}")
  set(_value "")
  set(_selected_config "")

  # get_property(... SET) 能区分“未设置映射”和“显式设置了映射”。
  get_property(_mapping_is_set TARGET "${TARGET}" PROPERTY "${_mapping_property}" SET)
  if(_mapping_is_set)
    get_target_property(_mapping "${TARGET}" "${_mapping_property}")
    if("${_mapping}" STREQUAL "")
      # 显式整体为空的映射：只采用配置无关属性，不能改用同名按配置属性。
      get_target_property(_candidate "${TARGET}" "${PROPERTY_BASE}")
      if(_candidate)
        set(_value "${_candidate}")
        set(_selected_config "")
      endif()
    else()
      # IN LISTS 保留空元素；foreach(${_mapping}) 会静默丢弃它们，
      # 使“配置无关属性”的映射分支永远无法命中。
      foreach(_mapped_config IN LISTS _mapping)
        if("${_mapped_config}" STREQUAL "")
          # 空元素：使用配置无关属性。
          get_target_property(_candidate "${TARGET}" "${PROPERTY_BASE}")
          if(_candidate)
            set(_value "${_candidate}")
            set(_selected_config "")
            break()
          endif()
        else()
          string(TOUPPER "${_mapped_config}" _mapped_upper)
          get_target_property(_candidate "${TARGET}" "${PROPERTY_BASE}_${_mapped_upper}")
          if(_candidate)
            set(_value "${_candidate}")
            set(_selected_config "${_mapped_upper}")
            break()
          endif()
        endif()
      endforeach()
    endif()
  else()
    get_target_property(_candidate "${TARGET}" "${PROPERTY_BASE}_${_config_upper}")
    if(_candidate)
      set(_value "${_candidate}")
      set(_selected_config "${_config_upper}")
    else()
      get_target_property(_candidate "${TARGET}" "${PROPERTY_BASE}")
      if(_candidate)
        set(_value "${_candidate}")
      endif()
    endif()
  endif()

  set("${OUT_VALUE}" "${_value}" PARENT_SCOPE)
  set("${OUT_CONFIG}" "${_selected_config}" PARENT_SCOPE)
endfunction()

# 读取目标在指定配置下真正参与链接的库路径。
#
# 静态库和 UNKNOWN 目标链接 IMPORTED_LOCATION，Windows 动态库链接 IMPORTED_IMPLIB：
# 两类目标按 CMake 语义分别取实际链接输入，而不是固定按属性顺序试探，
# 否则一份正常的 DLL 路径会遮蔽错误的导入库路径。
#
# 三个参数即可调用；以下是可选诊断输出：
#   ARGV3 选中的导入配置名
#   ARGV4 实际使用的属性基名
#   ARGV5 显式映射存在但无可用配置时为 1
function(zclip_resolve_imported_library TARGET CONFIG OUT_VALUE)
  zclip_import_links_via_implib("${TARGET}" _via_implib)
  if(_via_implib)
    set(_property_base "IMPORTED_IMPLIB")
  else()
    set(_property_base "IMPORTED_LOCATION")
  endif()

  zclip_resolve_imported_property("${TARGET}" "${CONFIG}" "${_property_base}"
    _resolved _selected_config)

  # 显式映射却无可用配置时与“属性完全没设”分开，便于按类别报错。
  set(_mapping_gap 0)
  if(NOT _resolved)
    string(TOUPPER "${CONFIG}" _config_upper)
    get_property(_mapping_is_set TARGET "${TARGET}"
      PROPERTY "MAP_IMPORTED_CONFIG_${_config_upper}" SET)
    if(_mapping_is_set)
      set(_mapping_gap 1)
    endif()
  endif()

  set("${OUT_VALUE}" "${_resolved}" PARENT_SCOPE)
  if(ARGC GREATER 3)
    set("${ARGV3}" "${_selected_config}" PARENT_SCOPE)
  endif()
  if(ARGC GREATER 4)
    set("${ARGV4}" "${_property_base}" PARENT_SCOPE)
  endif()
  if(ARGC GREATER 5)
    set("${ARGV5}" "${_mapping_gap}" PARENT_SCOPE)
  endif()
endfunction()

# 解析 vcpkg 安装路径中的 triplet，以及它是否属于 debug 布局。
# vcpkg 固定布局为 <installed>/<triplet>/[debug/]lib/<文件名>，
# 因此从右侧锚定匹配，避免把 build/windows-native-<triplet> 一类目录误当成 triplet。
# 第三个参数可省略：只关心 triplet 的调用方无需接收布局标记。
function(zclip_parse_vcpkg_library_path LIBRARY_PATH OUT_TRIPLET)
  set(_normalized "${LIBRARY_PATH}")
  string(REPLACE "\\" "/" _normalized "${_normalized}")
  set(_triplet "")
  set(_debug_layout 0)
  if(_normalized MATCHES "/([^/]+)/(debug/)?lib/[^/]+$")
    set(_triplet "${CMAKE_MATCH_1}")
  endif()
  # 单独判定 debug 布局，不依赖可选捕获组是否被清空。
  if(_normalized MATCHES "/[^/]+/debug/lib/[^/]+$")
    set(_debug_layout 1)
  endif()
  set("${OUT_TRIPLET}" "${_triplet}" PARENT_SCOPE)
  if(ARGC GREATER 2)
    set("${ARGV2}" "${_debug_layout}" PARENT_SCOPE)
  endif()
endfunction()

# 校验目标的 Release/Debug 链接输入。
# 四条硬性规则：Release 必须解析出链接输入、Release 不得来自调试布局、
# Release 与 Debug 必须同属一个 triplet、Release 必须属于目标 triplet。
function(zclip_assert_imported_library TARGET)
  if(NOT TARGET "${TARGET}")
    message(FATAL_ERROR
      "[ZCLIP_IMPORT_TARGET_MISSING] ${TARGET} 不是有效的导入目标，无法校验链接输入。")
  endif()

  zclip_resolve_imported_library("${TARGET}" RELEASE _release_library
    _release_config _release_base _release_mapping_gap)
  zclip_resolve_imported_library("${TARGET}" DEBUG _debug_library
    _debug_config _debug_base)

  message(STATUS
    "ZClip 依赖 ${TARGET} RELEASE 链接输入（${_release_base}，导入配置 ${_release_config}）：${_release_library}")
  message(STATUS
    "ZClip 依赖 ${TARGET} DEBUG 链接输入（${_debug_base}，导入配置 ${_debug_config}）：${_debug_library}")

  if(NOT _release_library)
    if(_release_mapping_gap)
      get_target_property(_release_mapping "${TARGET}" MAP_IMPORTED_CONFIG_RELEASE)
      message(FATAL_ERROR
        "[ZCLIP_IMPORT_MAPPING_UNRESOLVED] ${TARGET} 的 MAP_IMPORTED_CONFIG_RELEASE"
        "（${_release_mapping}）没有任何可用的导入配置，Release 链接输入无法确定。")
    else()
      message(FATAL_ERROR
        "[ZCLIP_IMPORT_RELEASE_MISSING] ${TARGET} 未解析出 Release 链接输入"
        "（${_release_base} 及其按配置拆分的属性均为空），无法证明 Release 候选包不含调试运行库。")
    endif()
  endif()

  zclip_parse_vcpkg_library_path("${_release_library}" _release_triplet _release_is_debug)
  # Debug 允许落在 release 布局（只安装 Release 库时用 MAP_IMPORTED_CONFIG_DEBUG 映射），
  # 因此这里只取 triplet 做同源校验，不约束它的 debug/release 布局。
  zclip_parse_vcpkg_library_path("${_debug_library}" _debug_triplet)

  string(REPLACE "\\" "/" _release_normalized "${_release_library}")
  if(_release_is_debug OR _release_normalized MATCHES "/debug/")
    message(FATAL_ERROR
      "[ZCLIP_IMPORT_RELEASE_DEBUG] ${TARGET} 的 Release 链接输入指向调试布局：${_release_library}")
  endif()

  if(_debug_library AND _release_triplet AND _debug_triplet
     AND NOT _release_triplet STREQUAL _debug_triplet)
    message(FATAL_ERROR
      "[ZCLIP_IMPORT_TRIPLET_MISMATCH] ${TARGET} 的 Release 与 Debug 链接输入来自不同 triplet 目录："
      "Release=${_release_triplet}，Debug=${_debug_triplet}。")
  endif()

  if(DEFINED VCPKG_TARGET_TRIPLET AND _release_triplet
     AND NOT _release_triplet STREQUAL "${VCPKG_TARGET_TRIPLET}")
    message(FATAL_ERROR
      "[ZCLIP_IMPORT_TRIPLET_OFF_TARGET] ${TARGET} 的 Release 链接输入属于 triplet ${_release_triplet}，"
      "与目标 triplet ${VCPKG_TARGET_TRIPLET} 不一致。")
  endif()
endfunction()
