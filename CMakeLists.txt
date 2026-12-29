cmake_minimum_required(VERSION 3.16)
project(cerbEDR LANGUAGES CXX)

# Use C++17 (or C++20 if you want .contains())
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Define the sensor executable with your source files
add_executable(cerb_sensor
    src/sensor/sensor.cpp
    src/sensor/set.cpp
    src/sensor/transport.cpp
    src/sensor/features.cpp
    src/sensor/PE.cpp
)

# Tell CMake where to find your header files (sensor.h, set.h, transport.h, nlohmann/json.hpp)
target_include_directories(cerb_sensor PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/Include
)

# Link required Windows libraries
target_link_libraries(cerb_sensor PRIVATE
    kernel32
    psapi
)