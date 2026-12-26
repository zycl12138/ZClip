# ZClip v2 Android JNI 胶水库构建脚本
#
# 说明：
# - 需先使用 `cargo ndk` 编译生成对应 ABI 的 `libzclip_ffi.so` 并放置于
#   `../jniLibs/${ANDROID_ABI}/libzclip_ffi.so`（或通过 `-DZCLIP_FFI_LIB_DIR=...` 指定）；
# - 编译产物为 `libzclip_ffi_jni.so`，由 `ZClipNativeFfi` 通过 `System.loadLibrary("zclip_ffi_jni")` 加载。

cmake_minimum_required(VERSION 3.22.1)
project(zclip_ffi_jni LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# 允许 Gradle/外部构建覆盖 Rust 预编译共享库目录，默认读取同级 jniLibs/<ANDROID_ABI>。
if(NOT DEFINED ZCLIP_FFI_LIB_DIR)
    set(ZCLIP_FFI_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}")
endif()

add_library(zclip_ffi SHARED IMPORTED)
set_target_properties(
    zclip_ffi
    PROPERTIES
        IMPORTED_LOCATION "${ZCLIP_FFI_LIB_DIR}/libzclip_ffi.so"
)

add_library(
    zclip_ffi_jni
    SHARED
        zclip_ffi_jni.c
)

target_include_directories(
    zclip_ffi_jni
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../../c-include"
)

target_compile_options(
    zclip_ffi_jni
    PRIVATE
        -Wall
        -Wextra
        -fvisibility=hidden
)

target_link_libraries(
    zclip_ffi_jni
    PRIVATE
        zclip_ffi
)
