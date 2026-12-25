#ifndef TRANSPORT
#define TRANSPORT
#include "sensor.h"


/**
 * @brief Serializes a process event into NDJSON format and sends it through the Named Pipe.
 *
 * Builds a JSON object containing the common event fields (event type, PID, timestamp).
 * For "process_create" events, additional metadata (PPID, executable name, full path)
 * is appended before sending.
 *
 * @param hPipe     Handle to the open Windows Named Pipe connected to the Python engine.
 * @param eventType Type of event (e.g., "process_create" or "process_terminate").
 * @param pid       Target process ID.
 * @param ppid      Parent process ID (optional, used only for "process_create").
 * @param name      Process executable name (optional, used only for "process_create").
 * @param path      Full executable path (optional, used only for "process_create").
 */
void sendJson(HANDLE hPipe,
              const std::string& eventType,
              DWORD pid,
              DWORD ppid = 0,
              const std::string& name = "",
              const std::string& path = "");



#endif TRANSPORT