import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
WHITELIST_PATHS = {
    str(BASE_DIR / "build" / "cerb_sensor.exe").lower(),
    str(BASE_DIR / "cerb_sensor.exe").lower(),
}

CRITICAL_PROCESS = {
    "svchost.exe": "windows\\system32\\svchost.exe",
    "lsass.exe": "windows\\system32\\lsass.exe",
    "csrss.exe": "windows\\system32\\csrss.exe",
    "winlogon.exe": "windows\\system32\\winlogon.exe",
    "explorer.exe": "windows\\explorer.exe",
}

SUSPICIOUS_PATHS = ["appdata\\local\\temp", "downloads", "documents", "users\\public"]

# (rule_name, regex, score between 0.0 and 1.0, description)
CMDLINE_RULES = [
    # Obfuscation / in-memory execution
    ("ps_encoded_command", r"(?i)powershell.*-(e|ec|en|enc|enco|encod|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", 0.8, "PowerShell EncodedCommand"),
    ("ps_evasion_flags", r"(?i)powershell.*(bypass|hidden|noninteractive|noprofile.*-w\s+hidden)", 0.5, "PowerShell evasion flags"),
    ("ps_download_exec", r"(?i)powershell.*(iex|invoke-expression|downloadstring|downloadfile|net\.webclient)", 0.75, "PowerShell download & execute"),
    ("in_memory_payload", r"(?i)(frombase64string|reflection\.assembly|virtualalloc)", 0.65, "In-memory / reflection payload indicator"),

    # LOLBins & ransomware indicators
    ("certutil_abuse", r"(?i)certutil.*(-urlcache|-split|-decode|-decodehex)", 0.7, "Certutil download or decode"),
    ("bitsadmin_transfer", r"(?i)bitsadmin.*/transfer", 0.6, "Bitsadmin file transfer"),
    ("mshta_exec", r"(?i)mshta.*(http|https|javascript:|vbscript:)", 0.75, "Mshta remote/script execution"),
    ("rundll32_abuse", r"(?i)rundll32.*(javascript:|url\.dll|comsvcs\.dll|minidump)", 0.7, "Rundll32 suspicious execution / dump"),
    ("regsvr32_squiblydoo", r"(?i)regsvr32.*/s.*/i:(http|https)", 0.75, "Regsvr32 remote scriptlet"),
    ("wmic_process_create", r"(?i)wmic.*process\s+call\s+create", 0.55, "WMIC process creation"),
    ("shadow_copy_delete", r"(?i)vssadmin.*delete\s+shadows", 0.9, "Shadow copy deletion (ransomware)"),
    ("backup_catalog_delete", r"(?i)wbadmin.*delete\s+catalog", 0.9, "Backup catalog deletion (ransomware)"),
    ("boot_recovery_disabled", r"(?i)bcdedit.*/set.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", 0.85, "Boot recovery disabled (ransomware)"),

    # Reconnaissance & credential theft
    ("whoami_recon", r"(?i)whoami\s*/(all|priv|groups)", 0.35, "Privileged reconnaissance (whoami)"),
    ("net_discovery", r"(?i)net\s+(user|localgroup\s+administrators|group\s+\"domain admins\")", 0.45, "Account/Admin discovery (net)"),
    ("nltest_recon", r"(?i)nltest\s*/(dclist|domain_trusts)", 0.45, "AD trust/DC discovery (nltest)"),
    ("registry_hive_dump", r"(?i)reg\s+save\s+hklm\\(sam|system|security)", 0.9, "Registry hive dump (credential theft)"),
]

SUSPICIOUS_PARENT_CHILD = {
    ("winword.exe", "cmd.exe"),
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "wscript.exe"),
    ("winword.exe", "mshta.exe"),
    ("excel.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "wscript.exe"),
    ("excel.exe", "mshta.exe"),
    ("powerpnt.exe", "cmd.exe"),
    ("powerpnt.exe", "powershell.exe"),
    ("acrord32.exe", "cmd.exe"),
    ("acrord32.exe", "powershell.exe"),
    ("outlook.exe", "powershell.exe"),
    ("outlook.exe", "cmd.exe"),
}


def process_analyser(process_data, parent_name=None):
    name = (process_data.get("name") or "unknown").lower()
    path = (process_data.get("path") or "unknown").lower()
    cmd = process_data.get("command_line") or ""

    # 1. Exclusions (exit immediately)
    if path in WHITELIST_PATHS or path == "[access denied]":
        return {"status": "ignore", "cause": "whitelisted or access denied", "score": 0.0}

    score = 0.0
    causes = []
    rule_names = []

    # 2. Critical process impersonation
    if check_impersonation(name, path):
        score += 1.0
        rule_names.append("critical_impersonation")
        causes.append(f"Critical process impersonation: {name} from {path}")

    # 3. Execution from a risky directory
    if check_risky_path(path):
        score += 0.5
        rule_names.append("risky_path")
        causes.append(f"Execution from suspicious path: {path}")

    # 4. Command-line analysis
    cmd_rule, cmd_score, cmd_causes = check_cmdline(cmd)
    if cmd_score > 0:
        score += cmd_score
        rule_names.extend(cmd_rule)
        causes.extend(cmd_causes)

    # 5. Parent -> Child relationship (optional)
    if parent_name:
        p_name = parent_name.lower()
        if (p_name, name) in SUSPICIOUS_PARENT_CHILD:
            score += 0.7
            rule_names.append("suspicious_parent_child")
            causes.append(f"Suspicious parent-child: {p_name} -> {name}")
        elif name == "svchost.exe" and p_name != "services.exe":
            score += 0.8
            rule_names.append("invalid_svchost_parent")
            causes.append(f"Unusual parent for svchost.exe: {p_name}")

    # Final verdict
    final_score = min(score, 1.0)
    if final_score >= 0.7:
        status = "danger"
    elif final_score >= 0.35:
        status = "suspicious"
    else:
        return {"status": "safe", "cause": "nothing detected", "score": 0.0}

    return {
        "status": status,
        "rule_name": ",".join(rule_names),
        "cause": " | ".join(causes),
        "score": round(final_score, 2),
    }


def check_risky_path(path):
    return any(case in path for case in SUSPICIOUS_PATHS)


def check_impersonation(name, path):
    expected_suffix = CRITICAL_PROCESS.get(name)
    if expected_suffix and not path.endswith(expected_suffix):
        return True
    return False


def check_cmdline(cmd):
    if not cmd or cmd in ("[ACCESS DENIED]", "ACCESS DENIED", "size = 0"):
        return [], 0.0, []

    total_score = 0.0
    matched_rules = []
    causes = []

    for rule_name, pattern, rule_score, description in CMDLINE_RULES:
        if re.search(pattern, cmd):
            total_score += rule_score
            matched_rules.append(rule_name)
            causes.append(description)

    return matched_rules, total_score, causes