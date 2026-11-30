cmake_minimum_required(VERSION 3.20)
project(AntiRAT VERSION 1.2.0 LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)

add_executable(antirat
    src/main.cpp
    src/utils.cpp
    src/pe_trust.cpp
    src/yara_lite.cpp
    src/structural_detector.cpp
    src/mem_scanner.cpp
    src/hvnc_ipc_scanner.cpp
    src/net_scanner.cpp
    src/persistence_scanner.cpp
    src/bootkit_scanner.cpp
    src/remediator.cpp
    src/selftest.cpp
    src/antirat.rc
)

target_include_directories(antirat PRIVATE src)

target_compile_options(antirat PRIVATE
    -O2
    -Wall
    -Wextra
    -Wno-missing-field-initializers
)

target_link_libraries(antirat PRIVATE
    wintrust
    crypt32
    bcrypt
    psapi
    advapi32
    user32
    ole32
    oleaut32
    wbemuuid
    iphlpapi
    winhttp
    shlwapi
    ws2_32
    ntdll
)

target_link_options(antirat PRIVATE
    -static -static-libgcc -static-libstdc++
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
)

add_executable(antirat_gui WIN32
    src/gui_launcher.cpp
    src/antirat.rc
)
target_compile_options(antirat_gui PRIVATE -O2 -Wall -Wextra)
target_link_libraries(antirat_gui PRIVATE winhttp wintrust bcrypt advapi32 user32 shell32)
target_link_options(antirat_gui PRIVATE
    -static -static-libgcc -static-libstdc++ -municode
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
)

add_executable(antirat_installer_stub WIN32
    src/installer_stub.cpp
    src/antirat.rc
)
target_compile_options(antirat_installer_stub PRIVATE -O2 -Wall -Wextra)
target_link_libraries(antirat_installer_stub PRIVATE
    cabinet
    bcrypt
    dwmapi
    gdi32
    shell32
    ole32
    uuid
    advapi32
    user32
)
target_link_options(antirat_installer_stub PRIVATE
    -static -static-libgcc -static-libstdc++ -municode
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
)

add_executable(antirat_uninstaller WIN32
    src/uninstaller.cpp
    src/antirat.rc
)
target_compile_options(antirat_uninstaller PRIVATE -O2 -Wall -Wextra)
target_link_libraries(antirat_uninstaller PRIVATE
    bcrypt
    shell32
    advapi32
    user32
)
target_link_options(antirat_uninstaller PRIVATE
    -static -static-libgcc -static-libstdc++ -municode
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
)

