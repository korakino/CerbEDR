import json

import win32file
import win32pipe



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