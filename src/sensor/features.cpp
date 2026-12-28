#include "../../Include/features.h"

std::string get_command_line(DWORD pid)
{
    HANDLE hprocess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hprocess)
    {
        return "ACCESS DENIED";
    }

    static pNtQueryInformationProcess NtQueryInfo = ((pNtQueryInformationProcess)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                                                         "NtQueryInformationProcess"));
    if (!NtQueryInfo)
    {
        CloseHandle(hprocess);
        return "Error NtQueryInfo";
    }

    ULONG size = 0;

    NtQueryInfo(hprocess, ProcessCommandLineInformation, nullptr, 0, &size);
    if (size == 0)
    {
        CloseHandle(hprocess);
        return "size = 0";
    }

    std::vector<BYTE> buffer(size);
    NTSTATUS status = NtQueryInfo(hprocess, ProcessCommandLineInformation, buffer.data(), size, &size);
    CloseHandle(hprocess);
    if (status != 0)
        return "";

    UNICODE_STRING *cmdLine = reinterpret_cast<UNICODE_STRING *>(buffer.data());
    if (!cmdLine->Buffer || cmdLine->Length == 0)
        return "Error in cmdLine";

    int len = cmdLine->Length / sizeof(wchar_t);
    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, cmdLine->Buffer, len, nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 0) return "";
    std::string result(utf8Len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, cmdLine->Buffer, len, &result[0], utf8Len, nullptr, nullptr);
    return result;
}