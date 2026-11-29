cmake_minimum_required(VERSION 3.20)
project(spig_watcher C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_SOURCE_DIR}/../bin")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE "${PROJECT_SOURCE_DIR}/../bin")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG "${PROJECT_SOURCE_DIR}/../bin")

# ── spig_watcher.exe ─────────────────────────────────────────────────────────
add_executable(spig_watcher
    watcher.c
    watcher.h
)

target_compile_definitions(spig_watcher PRIVATE
    _UNICODE
    UNICODE
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)

# NOTE: /WX (warnings as errors) is intentionally not used with MSVC: this code was verified
# with MinGW (-Wall -Werror) but not under MSVC /W4, and a stray warning must not stop the build.
if(MSVC)
    target_compile_options(spig_watcher PRIVATE
        /W4 /O2 /GS /sdl
    )
    target_link_options(spig_watcher PRIVATE /GUARD:CF)
    set_target_properties(spig_watcher PROPERTIES LINK_FLAGS "/ENTRY:wmainCRTStartup")
else()
    target_compile_options(spig_watcher PRIVATE
        -Wall -Werror -O2 -municode -fstack-protector-strong
    )
endif()

target_link_libraries(spig_watcher PRIVATE
    kernel32 advapi32 bcrypt ntdll
)

# ── quarantine.exe ───────────────────────────────────────────────────────────
add_executable(quarantine
    quarantine.c
)

target_compile_definitions(quarantine PRIVATE
    _UNICODE
    UNICODE
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(quarantine PRIVATE /W4 /O2 /GS /sdl)
    target_link_options(quarantine PRIVATE /GUARD:CF)
    set_target_properties(quarantine PROPERTIES LINK_FLAGS "/ENTRY:wmainCRTStartup")
else()
    target_compile_options(quarantine PRIVATE
        -Wall -Werror -O2 -municode -fstack-protector-strong
    )
endif()

target_link_libraries(quarantine PRIVATE
    kernel32 advapi32 bcrypt)
