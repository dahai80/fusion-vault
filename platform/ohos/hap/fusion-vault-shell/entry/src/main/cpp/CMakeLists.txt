cmake_minimum_required(VERSION 3.5.0)
project(vault_spawn)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

add_library(vault_spawn SHARED vault_spawn.cpp)
target_link_libraries(vault_spawn PUBLIC libace_napi.z.so)
