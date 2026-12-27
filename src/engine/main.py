from database import Database, format_timestamp
from listener import listener
from rules import process_analyser

# Name : EngineListener
db = Database()


def main():
    try:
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
                status = result["status"]

                if status == "ignore":
                    continue
                elif status == "safe":
                    print(f"[+] [OK] {name} (PID: {pid}, PPID: {event.get('ppid')})")
                elif status in ("suspicious", "danger"):
                    tag = "[!!!] critical warning" if status == "danger" else "[!] warning"
                    print(f"{tag} : {name} (PID: {pid})")
                    print(f"    cause : {result['cause']}")
                    print(f"    Path : {path}")
                    db.save_alert(
                        pid,
                        name,
                        path,
                        status,
                        result["cause"],
                        format_timestamp(event.get("timestamp")),
                        result["score"],
                    )
    finally:
        db.close()


if __name__ == "__main__":
    main()