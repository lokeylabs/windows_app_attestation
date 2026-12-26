# Standalone check, built only in CI. It is not part of the plugin build.
cmake_minimum_required(VERSION 3.14)
project(enclave_api_test LANGUAGES CXX)

enable_testing()
add_executable(enclave_api_test enclave_api_test.cpp)
target_compile_features(enclave_api_test PRIVATE cxx_std_17)
target_compile_options(enclave_api_test PRIVATE /W4 /WX /EHsc)
target_compile_definitions(enclave_api_test PRIVATE NOMINMAX UNICODE _UNICODE)
target_include_directories(enclave_api_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../windows")
add_test(NAME enclave_api_test COMMAND enclave_api_test)
