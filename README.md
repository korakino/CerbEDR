# cerbEDR

A lightweight, educational Endpoint Detection and Response (EDR) prototype built for Windows. It combines a C++ telemetry sensor with a Python detection engine connected via a Windows Named Pipe.

## Features

- **C++ Sensor (`cerb_sensor`)**:
  - Monitors process creation and termination events via Windows APIs.
  - Collects process metadata (`pid`, `ppid`, `name`, `path`, `timestamp`).
  - Extracts process command lines using `NtQueryInformationProcess`.
  - Streams events in **NDJSON** (newline-delimited JSON) format over a Named Pipe using `nlohmann/json`.
  - Static PE analysis module (`PE.h` / `PE.cpp`) to validate 64-bit Portable Executables, parse the **Import Address Table (IAT)** (DLLs and imported functions), and compute **Shannon entropy** (to help flag packed or encrypted binaries).

- **Python Detection Engine (`src/engine`)**:
  - Receives real-time JSON events from the C++ sensor.
  - Persists process lifecycle data and alerts in a local **SQLite** database (`db/Event.db`).
  - Rule-based analysis (`rules.py`) with normalized risk scoring (`0.0` to `1.0`) covering:
    - Critical system process impersonation (e.g., `svchost.exe`, `lsass.exe`, `csrss.exe`).
    - Execution from risky user directories (`Temp`, `Downloads`, `Documents`, `Users\Public`).
    - Command-line detection for obfuscated PowerShell, LOLBins (`certutil`, `bitsadmin`, `mshta`, `rundll32`, `regsvr32`, `wmic`), ransomware indicators (`vssadmin`, `wbadmin`, `bcdedit`), and reconnaissance (`whoami`, `net`, `nltest`, `reg save`).
    - Optional suspicious parent-child process relationships (e.g., Office apps spawning `cmd.exe` or `powershell.exe`).

## Project Structure

```text
cerbEDR/
├── CMakeLists.txt
├── Include/
│   ├── features.h
│   ├── PE.h
│   └── transport.h
├── src/
│   ├── sensor/
│   │   ├── main.cpp
│   │   ├── features.cpp
│   │   ├── PE.cpp
│   │   └── transport.cpp
│   └── engine/
│       ├── main.py
│       ├── database.py
│       └── rules.py
├── ia/
│   ├── data/
│   ├── Include/
│   │   ├── dataset.h
│   │   ├── mlp.h
│   │   └── perceptron.h
│   └── src/
│       ├── dataset.c
│       ├── main.c
│       ├── mlp.c
│       └── perceptron.c
└── db/
    └── Event.db        # Generated automatically at runtime
```[cite: 2]

Et si tu veux aussi une ligne dans la section **Features** (en anglais, pour coller au reste du README) :

```markdown
- **AI Module (`ia/`, C)**:
  - Experimental C implementation of a `perceptron` and Multi-Layer Perceptron (`mlp`) with custom `dataset` loading.
```[cite: 2]
```

## Prerequisites

- **OS**: Windows (64-bit)
- **C++**: CMake + MinGW-w64 (or MSVC)
- **Python**: Python 3.x (uses standard library `sqlite3`, `re`, `pathlib`, `datetime`)

## Build & Run

1. **Build the C++ sensor**:
   ```powershell
   cmake -B build -G "MinGW Makefiles"
   cmake --build build
   ```

2. **Start the Python engine first** (creates the Named Pipe and SQLite DB):
   ```powershell
   python -u src/engine/main.py
   ```

3. **Run the C++ sensor** (in another terminal):
   ```powershell
   .\build\cerb_sensor.exe
   ```

## Database Schema

`db/Event.db` contains two tables:

- **`processes`**: `id`, `pid`, `ppid`, `name`, `path`, `created_at`, `terminated_at`, `status`, `command_line`
- **`alerts`**: `id`, `pid`, `name`, `path`, `severity`, `cause`, `score`, `detected_at`, `command_line`

## Roadmap

- Integrate `analyze_pe` (IAT + Shannon entropy) into the JSON payload sent to the Python engine.
- Add 32-bit PE support to the parser.
- Track active PIDs in the Python engine to enable real-time parent-child correlation (`parent_name`).
- Expand detection rules and improve handling of short-lived/protected processes.

## Disclaimer

This project is built strictly for educational purposes and security research on systems you own or have explicit permission to monitor.