#include "../../Include/sensor.h"
#include "../../Include/set.h"
#include "../../Include/transport.h"

// compilation : x86_64-w64-mingw32-g++ file.cpp -o cerb_sensor.exe -lkernel32 -lpsapi

int main()
{
    char path[MAX_PATH];
    std::string fullPath;
    DWORD size = MAX_PATH;
    HANDLE hProcess = nullptr;
    // python pipe connexion
    HANDLE hPipe = CreateFileA(
        "\\\\.\\pipe\\EngineListener",
        GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);

    // make sets to monitor PIDs
    std::unordered_set<DWORD> previous_pids;

    if (hPipe == INVALID_HANDLE_VALUE)
    {
        return 1;
    }
    while (true)
    {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }
        std::unordered_set<DWORD> current_pids;
        std::unordered_map<DWORD, ProcessInfo> current_info;
        // current_pids =

        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(hSnapshot, &pe32))
        {
            do
            {
                current_pids.insert(pe32.th32ProcessID);
                current_info[pe32.th32ProcessID] = {pe32.szExeFile, pe32.th32ParentProcessID};

            } while (Process32Next(hSnapshot, &pe32));
        }

        setDiff diff = compareSet(previous_pids, current_pids);

        for (DWORD pid : diff.new_pids)
        {
            hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (hProcess != nullptr)
            {
                size = MAX_PATH;
                if (QueryFullProcessImageNameA(hProcess, 0, path, &size))
                {
                    fullPath = path;
                }
                else
                {
                    fullPath = "[CANNOT READ PATH]";
                }
                CloseHandle(hProcess);
            }
            else{
                fullPath = "[ACCESS DENIED]";
            }

            sendJson(hPipe, "process_create", pid, current_info[pid].ppid, current_info[pid].name, fullPath);
        }
        for (DWORD pid : diff.terminated_pids)
        {
            sendJson(hPipe, "process_terminate", pid);
        }
        previous_pids = std::move(current_pids);
        
        CloseHandle(hSnapshot);Sleep(1000);
    }
    CloseHandle(hPipe);
    return 0;
}