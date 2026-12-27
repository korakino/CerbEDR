import math
from collections import Counter

SYSTEM_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\explorer.exe",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

USER_PREFIXES = ("c:\\users\\",)
USER_KEYWORDS = (
    "\\appdata\\",
    "\\downloads\\",
    "\\documents\\",
    "\\desktop\\",
    "\\temp\\",
)


def normalize_path(path):
    if not path:
        return ""
    return path.lower().replace("/", "\\").strip()


def is_system_path(path):
    return 1 if path.startswith(SYSTEM_PREFIXES) else 0


def is_user_path(path):
    if path.startswith(USER_PREFIXES):
        return 1
    return 1 if any(kw in path for kw in USER_KEYWORDS) else 0


def get_path_depth(path):
    if not path or path == "[access denied]":
        return 0
    return path.count("\\")


def get_name_length(name):
    return len(name)


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_features(process_data, label=0):
    name = (process_data.get("name") or "").lower().strip()
    path = normalize_path(process_data.get("path"))
    base_name = name[:-4] if name.endswith(".exe") else name

    features = [
        is_system_path(path),
        is_user_path(path),
        get_path_depth(path),
        get_name_length(name),
        round(shannon_entropy(base_name), 4),
    ]


    features.append(label)

    return features