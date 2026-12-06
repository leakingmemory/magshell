# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

cmake_minimum_required(VERSION 3.20)
project(magshell VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)
find_package(Threads REQUIRED)

find_package(nlohmann_json 3.10 QUIET)
if(NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
    FetchContent_MakeAvailable(nlohmann_json)
endif()

# Embed the remote agent into the binary. Re-runs configure when agent.py changes.
set(AGENT_PY ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${AGENT_PY})
file(READ ${AGENT_PY} MAGSHELL_AGENT_SOURCE)
set(TTY_GLUE_PY ${CMAKE_CURRENT_SOURCE_DIR}/agent/tty_glue.py)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${TTY_GLUE_PY})
file(READ ${TTY_GLUE_PY} MAGSHELL_TTY_GLUE_SOURCE)
configure_file(src/AgentSource.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/AgentSource.h @ONLY)

# Embed the application icon; wxWidgets renders it at each size needed.
set(ICON_SVG ${CMAKE_CURRENT_SOURCE_DIR}/assets/magshell.svg)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${ICON_SVG})
file(READ ${ICON_SVG} MAGSHELL_ICON_SVG)
configure_file(src/AppIcon.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/AppIcon.h @ONLY)

# Everything that doesn't need wxWidgets, so it can be tested on its own.
add_library(magshell_core STATIC src/ChildProcess.cpp src/Inventory.cpp src/Connection.cpp src/AuthorizedKeys.cpp src/SshAudit.cpp src/InventoryEditor.cpp src/SshAgent.cpp src/KeyScan.cpp src/AgentProxy.cpp src/AccountAudit.cpp src/Storage.cpp src/Containers.cpp src/Network.cpp src/Gluster.cpp)
target_include_directories(magshell_core
    PUBLIC src
    PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(magshell_core PUBLIC nlohmann_json::nlohmann_json Threads::Threads)
target_compile_definitions(magshell_core PRIVATE MAGSHELL_LIBEXECDIR="${CMAKE_INSTALL_FULL_LIBEXECDIR}")

# Reads ~/.ssh for magshell and reports public information only, so magshell
# itself can be denied access to the directory (e.g. by AppArmor).
add_executable(magshell-keys src/keys_helper.cpp)
target_link_libraries(magshell-keys PRIVATE magshell_core)
target_compile_options(magshell-keys PRIVATE -Wall -Wextra)
target_compile_options(magshell_core PRIVATE -Wall -Wextra)

find_package(wxWidgets 3.2 REQUIRED COMPONENTS aui core base)
include(${wxWidgets_USE_FILE})

# Terminal emulation (screen state, escape sequences, keyboard encoding).
if(WIN32)
    # MSYS2's pkg-config reports MSYS-style paths (/ucrt64/include) that CMake
    # can't use; the headers and library are on the compiler's paths anyway.
    find_path(VTERM_INCLUDE_DIR vterm.h REQUIRED)
    find_library(VTERM_LIBRARY vterm REQUIRED)
    add_library(magshell_vterm INTERFACE)
    target_include_directories(magshell_vterm INTERFACE ${VTERM_INCLUDE_DIR})
    target_link_libraries(magshell_vterm INTERFACE ${VTERM_LIBRARY})
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(VTERM REQUIRED IMPORTED_TARGET vterm>=0.3)
    add_library(magshell_vterm INTERFACE)
    target_link_libraries(magshell_vterm INTERFACE PkgConfig::VTERM)
endif()

set(MAGSHELL_WIN32_SOURCES)
if(WIN32)
    set(MAGSHELL_ICO ${CMAKE_CURRENT_SOURCE_DIR}/assets/magshell.ico)
    configure_file(src/magshell.rc.in ${CMAKE_CURRENT_BINARY_DIR}/generated/magshell.rc @ONLY)
    set(MAGSHELL_WIN32_SOURCES ${CMAKE_CURRENT_BINARY_DIR}/generated/magshell.rc)
endif()
add_executable(magshell WIN32 ${MAGSHELL_WIN32_SOURCES} src/App.cpp src/MainFrame.cpp src/TerminalView.cpp src/KeysDialog.cpp src/SshAuditDialog.cpp src/InventoryDialogs.cpp src/AgentKeysDialog.cpp src/Pkcs11Dialog.cpp src/AccountsDialog.cpp src/StorageDialog.cpp src/ContainersDialog.cpp src/NetworkDialog.cpp src/GlusterDialog.cpp src/BrickInspectDialog.cpp src/BrickCopyDialog.cpp)
target_link_libraries(magshell PRIVATE magshell_core ${wxWidgets_LIBRARIES} magshell_vterm)
target_include_directories(magshell PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
add_dependencies(magshell magshell-keys)
target_compile_options(magshell PRIVATE -Wall -Wextra)

install(TARGETS magshell RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS magshell-keys RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/magshell)
install(FILES assets/magshell.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES assets/magshell.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
# GTK and GNOME Shell trust icon-theme.cache as long as the theme's top
# directory is unchanged, so a new icon stays invisible until the cache is
# rebuilt. Packagers (DESTDIR set) leave this to the package manager.
install(CODE [[
    if(NOT "$ENV{DESTDIR}")
        find_program(GTK_UPDATE_ICON_CACHE NAMES gtk-update-icon-cache gtk4-update-icon-cache)
        set(theme "${CMAKE_INSTALL_PREFIX}/share/icons/hicolor")
        if(GTK_UPDATE_ICON_CACHE AND EXISTS "${theme}/index.theme")
            execute_process(COMMAND "${GTK_UPDATE_ICON_CACHE}" -f -t -q "${theme}")
        endif()
        find_program(UPDATE_DESKTOP_DATABASE update-desktop-database)
        if(UPDATE_DESKTOP_DATABASE)
            execute_process(COMMAND "${UPDATE_DESKTOP_DATABASE}" -q "${CMAKE_INSTALL_PREFIX}/share/applications")
        endif()
    endif()
]])

include(CTest)
# The tests drive Unix tools (/bin/sh, fake sudo/su, Unix sockets).
if(BUILD_TESTING AND NOT WIN32)
    add_executable(inventory_test tests/inventory_test.cpp)
    target_link_libraries(inventory_test PRIVATE magshell_core)
    add_test(NAME inventory_test COMMAND inventory_test)

    add_executable(inventory_editor_test tests/inventory_editor_test.cpp)
    target_link_libraries(inventory_editor_test PRIVATE magshell_core)
    add_test(NAME inventory_editor_test COMMAND inventory_editor_test)

    add_executable(key_scan_test tests/key_scan_test.cpp)
    target_link_libraries(key_scan_test PRIVATE magshell_core)
    add_dependencies(key_scan_test magshell-keys)
    add_test(NAME key_scan_test COMMAND key_scan_test)

    # The agent's listing of every account's keys, with a fake password database.
    add_test(NAME agent_keys_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_keys_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py ${CMAKE_CURRENT_BINARY_DIR})

    # The agent's login account audit, with fake account databases.
    add_test(NAME agent_accounts_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_accounts_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py ${CMAKE_CURRENT_BINARY_DIR})

    # Storage: the agent's parsing, and the hierarchy built from it.
    add_test(NAME agent_storage_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_storage_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py)
    add_executable(storage_test tests/storage_test.cpp)
    target_link_libraries(storage_test PRIVATE magshell_core)
    add_test(NAME storage_test COMMAND storage_test)

    # Containers: the agent's listing, and the shell and log commands.
    add_test(NAME agent_containers_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_containers_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py)
    add_executable(containers_test tests/containers_test.cpp)
    target_link_libraries(containers_test PRIVATE magshell_core)
    add_test(NAME containers_test COMMAND containers_test)

    # Network: the agent's interfaces (Linux, FreeBSD, OVS, WireGuard), and the hierarchy.
    add_test(NAME agent_network_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_network_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py)
    add_executable(network_test tests/network_test.cpp)
    target_link_libraries(network_test PRIVATE magshell_core)
    add_test(NAME network_test COMMAND network_test)

    # GlusterFS: the agent's parsing of the gluster CLI, and the cluster view across hosts.
    add_test(NAME agent_glusterfs_test
             COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/agent_glusterfs_test.py
                     ${CMAKE_CURRENT_SOURCE_DIR}/agent/agent.py ${CMAKE_CURRENT_BINARY_DIR})
    add_executable(gluster_test tests/gluster_test.cpp)
    target_link_libraries(gluster_test PRIVATE magshell_core)
    add_test(NAME gluster_test COMMAND gluster_test)

    add_executable(account_audit_test tests/account_audit_test.cpp)
    target_link_libraries(account_audit_test PRIVATE magshell_core)
    add_test(NAME account_audit_test COMMAND account_audit_test)

    add_executable(ssh_agent_test tests/ssh_agent_test.cpp)
    target_link_libraries(ssh_agent_test PRIVATE magshell_core)
    # Stands in for ssh-agent in ssh_agent_test.
    add_executable(fake_ssh_agent tests/fake_ssh_agent.cpp)
    add_dependencies(ssh_agent_test fake_ssh_agent)
    add_test(NAME ssh_agent_test COMMAND ssh_agent_test)

    add_executable(authorized_keys_test tests/authorized_keys_test.cpp)
    target_link_libraries(authorized_keys_test PRIVATE magshell_core)
    add_test(NAME authorized_keys_test COMMAND authorized_keys_test)

    add_executable(ssh_audit_test tests/ssh_audit_test.cpp)
    target_link_libraries(ssh_audit_test PRIVATE magshell_core)
    add_test(NAME ssh_audit_test COMMAND ssh_audit_test)

    # Runs the real bootstrap + agent through a local /bin/sh (needs python3 >= 3.6).
    add_executable(connection_test tests/connection_test.cpp)
    target_link_libraries(connection_test PRIVATE magshell_core)
    # Stands in for sudo/su in the become tests.
    add_executable(fake_become tests/fake_become.cpp)
    add_dependencies(connection_test fake_become)
    add_test(NAME connection_test COMMAND connection_test)
endif()
