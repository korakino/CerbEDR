#pragma once
#include <fstream>
#include <windows.h>
#include <string>
#include <vector>
#include <map>

struct PEInfo {
    bool is_valid_pe = false;
    double entropy = 0.0;
    std::map<std::string, std::vector<std::string>> imports;
};

PEInfo analyze_pe(const std::string& path);