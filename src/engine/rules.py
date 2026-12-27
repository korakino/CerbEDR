from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
WHITELIST_PATHS = {
    str(BASE_DIR / "build" / "cerb_sensor.exe").lower(),
    str(BASE_DIR / "cerb_sensor.exe").lower(),
}
critical_process = ["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "explorer.exe"]
suspicious_file = ["appdata\\local\\temp", "downloads", "documents"]


def process_analyser(process_data):
    name = process_data.get("name", "unknown").lower()
    path = process_data.get("path", "unknown").lower()

    # 1. Exclusions (on sort tout de suite)
    if path in WHITELIST_PATHS or path == "[access denied]":
        return {"status": "ignore", "cause": "whitelisted or access denied", "score": 0.0}

    # dangerous process
    if check_impersonation(name, path):
        return {
            "status": "danger",
            "rule_name": "critical_impersonation",
            "cause": f"Critical process impersonation: {name} from {path}",
            "score": 1.0,
        }
        
    #suspicious process
    if check_risky_path(path):
        return {
            "status": "suspicious",
            "rule_name": "risky_path",
            "cause": f"Execution from suspicious path: {path}",
            "score": 0.5,
        }
        
        
    return {"status": "safe", "cause": "nothing detected", "score": 0.0}


def check_risky_path(path):
    for case in suspicious_file:
            if case in path:
                return True
    return False
    
    

def check_impersonation(name, path):
    if name in critical_process and ("windows\\system32" not in path and "windows\\explorer.exe" not in path):
            return True
    return False