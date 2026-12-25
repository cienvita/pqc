cmake_minimum_required(VERSION 3.20)
project(pqc C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif()

add_library(pqc STATIC src/shake.c src/mldsa.c)
target_include_directories(pqc PUBLIC include)

add_executable(pqc-harness harness/harness.c)
target_link_libraries(pqc-harness PRIVATE pqc)
target_include_directories(pqc-harness PRIVATE src)

enable_testing()
add_executable(roundtrip test/roundtrip.c)
target_link_libraries(roundtrip PRIVATE pqc)
add_test(NAME roundtrip COMMAND roundtrip)

add_executable(malformed test/malformed.c)
target_link_libraries(malformed PRIVATE pqc)
add_test(NAME malformed COMMAND malformed)

# Takes in src/mldsa.c to reach its static functions, so it does not link the library.
add_executable(arithmetic test/arithmetic.c src/shake.c)
target_include_directories(arithmetic PRIVATE include src)
add_test(NAME arithmetic COMMAND arithmetic)

# Not a test: see timing/README.md. Takes in src/mldsa.c like the arithmetic test.
add_executable(pqc-timing timing/timing.c src/shake.c)
target_include_directories(pqc-timing PRIVATE include src)
if(NOT MSVC)
  target_link_libraries(pqc-timing PRIVATE m)
endif()
