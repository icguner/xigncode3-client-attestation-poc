cmake_minimum_required(VERSION 3.21)
project(x3_readonly_probe CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Non-weaponized diagnostic probe: user32/kernel32 only, no external libraries.
add_executable(x3_readonly_probe src/x3_readonly_probe.cpp)

if(MSVC)
    target_compile_options(x3_readonly_probe PRIVATE /W4 /permissive- /utf-8)
endif()
