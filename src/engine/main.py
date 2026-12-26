from database import *
from listener import *
from rules import *


# Name : EngineListener
db = Database()



def main():
    try : 
        for event in listener("EngineListener"):
            event_type = event.get("event")
            pid = event.get("pid")

            if event_type == "process_terminate":
                print(f"[-] TERMINATED (PID: {pid})")
                db.mark_terminated(pid, event.get("timestamp"))
                continue

            if event_type == "process_create":
                db.save_process(event)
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
                    db.save_alert(pid, name, path, "suspicious", result['cause'], format_timestamp(event.get("timestamp")))
                elif result["status"] == "danger":
                    print(f"[!!!] critical warning : {name} (PID: {pid})")
                    print(f"      cause : {result['cause']}")
                    print(f"      Path : {path}")
                    db.save_alert(pid, name, path, "suspicious", result['cause'], format_timestamp(event.get("timestamp")))
    finally : db.close()


if __name__ == "__main__":
    main()