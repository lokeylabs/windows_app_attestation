cmake_minimum_required(VERSION 3.14)
project(windows_app_attestation LANGUAGES CXX)

set(PLUGIN_NAME windows_app_attestation_plugin)
add_library(${PLUGIN_NAME} SHARED
  windows_app_attestation_plugin.cpp
  host_possession_sign.cpp
)
apply_standard_settings(${PLUGIN_NAME})
target_compile_features(${PLUGIN_NAME} PRIVATE cxx_std_17)
target_compile_definitions(${PLUGIN_NAME} PRIVATE FLUTTER_PLUGIN_IMPL)
target_include_directories(${PLUGIN_NAME} INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(${PLUGIN_NAME} PRIVATE flutter flutter_wrapper_plugin)

set(windows_app_attestation_bundled_libraries "" PARENT_SCOPE)
