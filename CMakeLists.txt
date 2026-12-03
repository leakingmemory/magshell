cmake_minimum_required(VERSION 3.20)
project(magshell VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# The inventory parser has no wx dependency so it can be tested on its own.
add_library(inventory STATIC src/Inventory.cpp)
target_include_directories(inventory PUBLIC src)
target_compile_options(inventory PRIVATE -Wall -Wextra)

find_package(wxWidgets 3.2 REQUIRED COMPONENTS core base)
include(${wxWidgets_USE_FILE})

add_executable(magshell src/App.cpp src/MainFrame.cpp)
target_link_libraries(magshell PRIVATE inventory ${wxWidgets_LIBRARIES})
target_compile_options(magshell PRIVATE -Wall -Wextra)

include(CTest)
if(BUILD_TESTING)
    add_executable(inventory_test tests/inventory_test.cpp)
    target_link_libraries(inventory_test PRIVATE inventory)
    add_test(NAME inventory_test COMMAND inventory_test)
endif()
