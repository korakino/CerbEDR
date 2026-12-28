#include "../../Include/transport.h"
#include "../../Include/features.h"

void sendJson(HANDLE hPipe,
              const std::string &eventType,
              DWORD pid,
              DWORD ppid,
              const std::string &name,
              const std::string &path)
{
    // Populate fields common to all process events
    json payload;
    payload["event"] = eventType;
    payload["pid"] = pid;
    payload["timestamp"] = std::time(nullptr);

    // Append process metadata only when a new process is created
    if (eventType == "process_create")
    {
        payload["ppid"] = ppid;
        payload["name"] = name;
        payload["path"] = path;
        payload["command_line"] = get_command_line(pid);
    }

    // Serialize JSON to string and append a newline delimiter (NDJSON format)
    std::string message = payload.dump() + "\n";

    // Write the serialized event to the Named Pipe
    DWORD bytesWritten;
    WriteFile(hPipe, message.c_str(), message.length(), &bytesWritten, NULL);
}
