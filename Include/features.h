#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>

#ifndef ProcessCommandLineInformation
#define ProcessCommandLineInformation (PROCESSINFOCLASS)60
#endif

//Alias : 
typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

std::string get_command_line(DWORD pid);
//claim the command line if executed

