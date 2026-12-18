cmake_minimum_required(VERSION 3.21)
project(agent-secret-approver LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 Test)

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB approver_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM approver_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(approver_core STATIC ${approver_sources})
target_include_directories(approver_core PUBLIC src)
target_link_libraries(approver_core PUBLIC Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2)
target_compile_options(approver_core PUBLIC -Wall -Wextra)

add_executable(agent-secret-approver src/main.cpp src/resources.qrc)
target_link_libraries(agent-secret-approver PRIVATE approver_core)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(approver_tests tests/approver_tests.cpp src/resources.qrc)
target_link_libraries(approver_tests PRIVATE approver_core Qt6::Test)
add_test(NAME approver_tests COMMAND approver_tests)
set_tests_properties(approver_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# agent-secret looks for the approver next to its own executable first, then
# in /usr/bin, so a package installs both into the same bin directory.
include(GNUInstallDirs)
install(TARGETS agent-secret-approver RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
