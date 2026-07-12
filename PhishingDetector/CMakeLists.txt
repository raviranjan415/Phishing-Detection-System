cmake_minimum_required(VERSION 3.10)

project(PhishingDetector VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

# Find Qt
find_package(Qt6 COMPONENTS Widgets QUIET)
if(NOT Qt6_FOUND)
    find_package(Qt5 COMPONENTS Widgets REQUIRED)
endif()

# Source files
set(SOURCES
    src/main.cpp
    src/MainWindow.cpp
    src/MainWindow.h
    src/Analyzer.cpp
    src/Analyzer.h
    src/URLChecks.cpp
    src/URLChecks.h
    src/KeywordScanner.cpp
    src/KeywordScanner.h
    src/ScoreEngine.cpp
    src/ScoreEngine.h
    src/Utils.h
)

add_executable(PhishingDetector ${SOURCES})

if(Qt6_FOUND)
    target_link_libraries(PhishingDetector PRIVATE Qt6::Widgets)
else()
    target_link_libraries(PhishingDetector PRIVATE Qt5::Widgets)
endif()

# Compile options for security (Defensive Programming)
if(MSVC)
    target_compile_options(PhishingDetector PRIVATE /W4 /WX)
else()
    target_compile_options(PhishingDetector PRIVATE -Wall -Wextra -pedantic)
endif()


