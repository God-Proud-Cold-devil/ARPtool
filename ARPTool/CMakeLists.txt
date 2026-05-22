cmake_minimum_required(VERSION 3.15)
project(ARPTool VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra")

include_directories(${CMAKE_SOURCE_DIR}/include)

find_package(Threads REQUIRED)

if(WIN32)
    add_definitions(-D_CRT_SECURE_NO_WARNINGS -D_WINSOCK_DEPRECATED_NO_WARNINGS)
    set(PLATFORM_LIBS ws2_32)
else()
    set(PLATFORM_LIBS pthread)
endif()

add_executable(arptool
    src/main.cpp
    src/arp.cpp
    src/scanner.cpp
    src/spoof.cpp
    src/sniffer.cpp
)

target_link_libraries(arptool ${PLATFORM_LIBS} Threads::Threads)

if(WIN32)
    target_compile_options(arptool PRIVATE /EHsc /W4)
endif()

install(TARGETS arptool DESTINATION bin)