import csv
from pathlib import Path

DEFAULT_CSV_PATH = Path(__file__).resolve().parent.parent.parent / "ia" / "data" / "Event.csv"


def export(data, output_path=DEFAULT_CSV_PATH):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter=",")
        writer.writerows(data)