cmake_minimum_required(VERSION 3.15.0)

project(6travel)


set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O1 -ggdb3 -Wall -Wextra -pedantic")

# 查找并链接pcap库
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

include_directories(${PCAP_INCLUDE_DIRS})
link_directories(${PCAP_LIBRARY_DIRS})
add_definitions(${PCAP_CFLAGS_OTHER})

# 主程序
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

set(SOURCES_COMMON
    capture.cpp
    cmdline.cpp
    conf.cpp
    context.cpp
    controller.cpp
    prober.cpp
    utils.cpp
    modules/module.cpp
    modules/icmpv6.cpp
    modules/tcp6.cpp
    modules/udp6.cpp
    modules/ipv6ext.cpp
    modules/ctl.cpp
)

add_executable(${PROJECT_NAME} 6travel.cpp ${SOURCES_COMMON})
target_link_libraries(${PROJECT_NAME} ${PCAP_LIBRARIES} pthread)

add_executable(6trace 6trace.cpp ${SOURCES_COMMON})
target_link_libraries(6trace ${PCAP_LIBRARIES} pthread)
