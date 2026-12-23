import win32pipe
import win32file

# Name : EngineListener
def listener(Name):
    pipe_name = fr"\\.\pipe\{Name}"
    pipe = win32pipe.CreateNamedPipe(pipe_name,
                                     win32pipe.PIPE_ACCESS_INBOUND,
                                     win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                                     1,
                                     65536,
                                     65536,
                                     0,
                                     None)

    try:
        print("waiting for connexion")
        win32pipe.ConnectNamedPipe(pipe, None)
        while True:

            error,data = win32file.ReadFile(pipe, 4096)
            print(data.decode('utf-8'))

            part = data.decode('utf-8').strip().split("\t")
            processed_data = {}
            if len(part) == 3:
                for elem in part:
                    value = elem.strip().split(":", 1)
                    processed_data[value[0].strip()] = value[1].strip()
                yield processed_data
    except:
        print("The sensor has finished its report and disconnected.")
    finally:
        win32file.CloseHandle(pipe)




    return

def process_analyser(process_data):

    critical_process = ["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "explorer.exe"]
    suspicious_file = ["appdata\\local\\temp", "downloads", "documents"]

    name = process_data.get("Name", "not name found").lower()
    path = process_data.get("Path", "not path found").lower()
    pid = process_data.get("PID", "not path found")

    if path == "[access denied]":
        return {"status": "ignore", "cause": "system process protected"}


    if name in critical_process:
        if "windows\\system32" not in path and "windows\\explorer.exe" not in path:
            return {"status": "danger", "cause": f"Impersonation! {name} is running outside of System32."}


    for case in suspicious_file:
        if case in path:
            return {"status": "suspicious", "cause": f"Execution from a high-risk file ({case})"}
    return {"status": "safe", "cause": f"nothing detected"}



def main():


    for process_data in listener("EngineListener"):

        result = process_analyser(process_data)

        if result["status"] == "ignore":
            continue

        elif result["status"] == "safe":
            print(f"[OK] {process_data.get('Name')} (PID: {process_data.get('PID')})")

        elif result["status"] == "suspicious":
            print(f"[!] warning : {process_data.get('Name')} (PID: {process_data.get('PID')})")
            print(f"    cause : {result['cause']}")
            print(f"    Path : {process_data.get('Path')}")

        elif result["status"] == "danger":
            print(f"[!!!]   critical warning : {process_data.get('Name')} (PID: {process_data.get('PID')})")
            print(f"      cause : {result['cause']}")
            print(f"      Path : {process_data.get('Path')}")


    return