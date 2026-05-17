# 🛡️ CerbEDR
*The Three-Headed Guard for Windows Endpoint Security.*

**cerbEDR** is a Research & Development project focused on building a modular **EDR (Endpoint Detection and Response)**. This project marks my transition to a **Purple Team** approach: after designing offensive tools (**NyxC2**), I am now developing my own detection mechanisms to understand and counter threats in real-time.

---

## 🧠 What This Project Taught Me

This section documents the continuous technical and strategic growth achieved throughout the development of **cerbEDR**.

### 1. Detection Strategy & Defensive Mindset
* **Purple Team Methodology:** Understanding the attack lifecycle (MITRE ATT&CK) to build effective detection heuristics.
* **Hybrid Architecture Design:** Implementing a high-performance **C++ Sensor** for telemetry collection and a **Python Engine** for complex logic and behavioral scoring.
* **Heuristics vs. Signatures:** Developing detection rules based on process behavior rather than static file hashes.
* **Real-Time Data Pipelines:** Utilizing Python Generators (`yield`) to create a continuous, memory-efficient streaming pipeline that parses and analyzes sensor telemetry on the fly.

### 2. Windows Internal & Win32 API
* **Process Telemetry:** Mastering system snapshots and enumeration using `CreateToolhelp32Snapshot` and the `tlhelp32` library.
* **Access Control & Privileges:** Managing process handles and security descriptors with `OpenProcess` and specific access flags (`PROCESS_QUERY_LIMITED_INFORMATION`).
* **System Forensics:** Extracting runtime metadata such as full image paths via `QueryFullProcessImageNameA` to detect Masquerading and Path Anomalies.
* **Stealthy Inter-Process Communication (IPC):** Designing memory-only communication channels using Windows Named Pipes (`CreateNamedPipe`, `WriteFile`, `ReadFile`) to securely transmit data between the sensor and engine without touching the disk.

### 3. Professional Engineering Environment
* **Toolchain Orchestration:** Configuring cross-platform build tools (MinGW-w64, MSYS2) and managing system environment variables.
* **Advanced IDE Workflows:** Utilizing **CLion** (JetBrains) and **CMake** to manage multi-language builds and professional-grade C++ development.
* **Cross-Language Communication:** Architecting data flow between low-level binaries and high-level analysis scripts.

### 4. Modern C++ Development
* Transitioning from procedural C to object-oriented and modern C++ practices.
* Managing system resources (Handles, Buffers) and leveraging the C++ Standard Library (STL).

---

## 🚀 Project Evolution

* [x] Project naming and conceptual architecture.
* [x] Full development environment setup (CLion, CMake, MinGW).
* [x] Basic process enumeration and metadata extraction module.
* [x] **Inter-Process Communication (IPC):** Linking Sensor and Engine via Windows Named Pipes.
* [x] **Heuristic Engine V1:** Implementing baseline rules for masquerading and path anomaly detection.
* [ ] **Behavioral Scoring Engine:** Implementing real-time danger calculation and threat scoring.
* [ ] **Network Connectivity Tracking:** Correlating processes with active TCP/UDP sockets.

---

> [!TIP]
> **Related Project:** This project is the defensive counterpart to [NyxC2](https://github.com/korakino/NyxC2), my asynchronous Command & Control framework.
