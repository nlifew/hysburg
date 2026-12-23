
include_directories(..)

add_executable(http_test http_test.cpp)
target_link_libraries(http_test runtime)

add_executable(tls_test tls_test.cpp)
target_link_libraries(tls_test runtime)

add_executable(socks5_test socks5_test.cpp)
target_link_libraries(socks5_test runtime)

add_executable(mitm_test mitm_test.cpp)
target_link_libraries(mitm_test runtime)

add_executable(udp_test udp_test.cpp)
target_link_libraries(udp_test runtime)

add_executable(proxy_test proxy_test.cpp)
target_link_libraries(proxy_test runtime)

add_executable(core_test core_test.cpp)
target_link_libraries(core_test runtime)
add_test(NAME core_test COMMAND core_test)
set_tests_properties(core_test PROPERTIES TIMEOUT 15)
