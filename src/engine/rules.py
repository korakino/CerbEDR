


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

