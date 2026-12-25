# cerbEDR

A lightweight Windows EDR (Endpoint Detection and Response) prototype built with a **C++ sensor** and a **Python analysis engine**. It monitors real-time process creation and termination and streams events over a Windows Named Pipe using **NDJSON** (Newline Delimited JSON).

## Architecture

- **Sensor (`src/sensor/`)**: C++ executable using the Windows Toolhelp32 API (`CreateToolhelp32Snapshot`) to poll running processes every second, compute snapshot diffs (`compareSet`), resolve executable paths (`QueryFullProcessImageNameA`), and stream serialized events via `nlohmann/json`.
- **IPC Transport**: Windows Named Pipe (`\\.\pipe\EngineListener`) carrying one JSON object per line (NDJSON).
- **Engine (`src/engine/main.py`)**: Python listener that parses incoming NDJSON events and runs basic heuristic checks.

## Project Structure

```text
cerbEDR/
├── Include/
│   ├── nlohmann/
│   │   └── json.hpp
│   ├── sensor.h
│   ├── set.h
│   └── transport.h
├── src/
│   ├── engine/
│   │   └── main.py
│   └── sensor/
│       ├── sensor.cpp
│       ├── set.cpp
│       └── transport.cpp
├── CMakeLists.txt
├── requirements.txt
└── README.md
```

## Event Format (NDJSON)

Events are sent as single-line JSON payloads separated by `\n`.

**Process creation (`process_create`):**
```json
{"event":"process_create","name":"notepad.exe","path":"C:\\Windows\\System32\\notepad.exe","pid":1234,"ppid":5678,"timestamp":1798213419}
```

**Process termination (`process_terminate`):**
```json
{"event":"process_terminate","pid":1234,"timestamp":1798213425}
```

## Prerequisites

- **Windows**
- **MinGW-w64** & **CMake** (for building the C++ sensor)
- **Python 3** with `pywin32`

## Build & Setup

### 1. Build the C++ Sensor
From the repository root:
```powershell
cmake -B build -G "MinGW Makefiles"
cmake --build build
```
This generates `build\cerb_sensor.exe`.

### 2. Install Python Dependencies
```powershell
python -m pip install -r requirements.txt
```

## Usage

1. Start the **Python engine** first so it creates the Named Pipe:
   ```powershell
   python src/engine/main.py
   ```
2. In a second terminal, launch the **C++ sensor**:
   ```powershell
   .\build\cerb_sensor.exe
   ```

## Current Detection Rules

The Python engine currently flags:
- **Critical process impersonation**: `svchost.exe`, `lsass.exe`, `csrss.exe`, `winlogon.exe`, or `explorer.exe` running outside `windows\system32` / `windows\explorer.exe`.
- **Suspicious execution paths**: Processes launched from `appdata\local\temp`, `downloads`, or `documents`.
- Protected system processes returning `[ACCESS DENIED]` are ignored.