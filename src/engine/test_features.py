from database import Database
from features import extract_features
from rules import process_analyser
from csv_operations import *


def run_test():
    db = Database()
    try:
        rows_db = db.extract_all_data("processes")
    finally:
        db.close()

    dataset = []
    counts = {0: 0, 1: 0}
    ignored = 0

    print(f"Total rows in database: {len(rows_db)}\n")
    print("--- Preview of first 10 vectors ---")

    for row in rows_db:
        # row = (id, pid, ppid, name, path, created_at, terminated_at, status)
        process_data = {"name": row[3], "path": row[4]}

        result = process_analyser(process_data)
        if result["status"] == "ignore":
            ignored += 1
            continue

        label = 1 if result["status"] in ("suspicious", "danger") else 0
        vector = extract_features(process_data, label=label)

        dataset.append(vector)
        counts[label] += 1

        if len(dataset) <= 10:
            print(f"{process_data['name']:<30} -> {vector}")

    print("\n--- Summary ---")
    print(f"Kept: {len(dataset)} (benign=0: {counts[0]}, suspicious=1: {counts[1]})")
    print(f"Ignored (whitelist / [ACCESS DENIED]): {ignored}")

    if dataset:
        export(dataset)
        print("CSV export complete!")


if __name__ == "__main__":
    run_test()