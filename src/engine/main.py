import json
import win32pipe
import win32file

# Name : EngineListener
def listener(Name):
    pipe_name = fr"\\.\pipe\{Name}"
    pipe = win32pipe.CreateNamedPipe(
        pipe_name,
        win32pipe.PIPE_ACCESS_INBOUND,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1,
        65536,
        65536,
        0,
        None
    )

    buffer = ""
    try:
        print("waiting for connexion")
        win32pipe.ConnectNamedPipe(pipe, None)
        print("sensor connected!")
        while True:
            _, data = win32file.ReadFile(pipe, 4096)
            buffer += data.decode('utf-8', errors='replace')

            # Split on newline to handle NDJSON messages cleanly
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    print(f"[!] Invalid JSON received: {line}")
    except Exception:
        print("The sensor has finished its report and disconnected.")
    finally:
        win32file.CloseHandle(pipe)


def process_analyser(process_data):
    critical_process = ["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "explorer.exe"]
    suspicious_file = ["appdata\\local\\temp", "downloads", "documents"]

    name = process_data.get("name", "unknown").lower()
    path = process_data.get("path", "unknown").lower()

    if path == "[access denied]":
        return {"status": "ignore", "cause": "system process protected"}

    if name in critical_process:
        if "windows\\system32" not in path and "windows\\explorer.exe" not in path:
            return {"status": "danger", "cause": f"Impersonation! {name} is running outside of System32."}

    for case in suspicious_file:
        if case in path:
            return {"status": "suspicious", "cause": f"Execution from a high-risk folder ({case})"}

    return {"status": "safe", "cause": "nothing detected"}


def main():
    for event in listener("EngineListener"):
        event_type = event.get("event")
        pid = event.get("pid")

        if event_type == "process_terminate":
            print(f"[-] TERMINATED (PID: {pid})")
            continue

        if event_type == "process_create":
            result = process_analyser(event)
            name = event.get("name")
            path = event.get("path")

            if result["status"] == "ignore":
                continue
            elif result["status"] == "safe":
                print(f"[+] [OK] {name} (PID: {pid}, PPID: {event.get('ppid')})")
            elif result["status"] == "suspicious":
                print(f"[!] warning : {name} (PID: {pid})")
                print(f"    cause : {result['cause']}")
                print(f"    Path : {path}")
            elif result["status"] == "danger":
                print(f"[!!!] critical warning : {name} (PID: {pid})")
                print(f"      cause : {result['cause']}")
                print(f"      Path : {path}")


if __name__ == "__main__":
    main()