#include "sensor.h"

// compilation : x86_64-w64-mingw32-g++ ton_fichier.cpp -o cerb_sensor.exe -lkernel32 -lpsapi

int main()
{
    char path[MAX_PATH];
    DWORD size = MAX_PATH;
    char character[MAX_PATH];
    HANDLE hProcess = nullptr;
    while (true)
    {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        // python pipe connexion
        HANDLE hPipe = CreateFileA(
            "\\\\.\\pipe\\EngineListener",
            GENERIC_WRITE,
            0, NULL, OPEN_EXISTING, 0, NULL);
        if (hPipe == INVALID_HANDLE_VALUE)
        {
            CloseHandle(hSnapshot);
            return 1;
        }

        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(hSnapshot, &pe32))
        {
            do
            {
                // print PID and Name of the process
                std::string message = "PID: " + std::to_string(pe32.th32ProcessID) +
                                      " \t Name: " + pe32.szExeFile;
                hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe32.th32ProcessID);
                if (hProcess != nullptr)
                {
                    size = MAX_PATH;
                    if (QueryFullProcessImageNameA(hProcess, 0, path, &size))
                    {
                        message += " \t Path: ";
                        message += path;
                    }
                    else
                    {
                        message += " \t Path: [CANNOT READ PATH]";
                    }
                    CloseHandle(hProcess);
                }
                else
                {
                    message += " \t Path: [ACCESS DENIED]";
                }
                message += "\n";
                DWORD bytesWritten;
                WriteFile(hPipe, message.c_str(), message.length(), &bytesWritten, NULL);
            } while (Process32Next(hSnapshot, &pe32));
        }
    }
    CloseHandle(hSnapshot);
    CloseHandle(hPipe);
    return 0;
}