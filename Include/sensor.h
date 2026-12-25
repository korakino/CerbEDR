#pragma once
#include <iostream>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <unordered_set>
#include <unordered_map>
#include <ctime>
#include <winternl.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <string>
#include <stdbool.h>


#include "./nlohmann/json.hpp"
using json = nlohmann::json;


typedef struct ProcessInfo {
    std::string name;
    DWORD ppid;
}ProcessInfo;