"""
classifier.py - Maps a Tenable vulnerability finding to one of 7 remediation patterns.

Pattern priority order (first match wins):
1. per_user_install   - C:/Users/ path in output
2. store_app          - AppX / Microsoft Store package signals
3. service_validation - solution/description mentions service enforcement
4. registry_hardening - solution/description mentions registry keys
5. file_removal       - solution says delete/remove a specific file (DLL, EXE etc.)
6. full_uninstall     - solution/synopsis says uninstall/remove the application
7. app_upgrade        - solution says upgrade, or vendor marks unsupported

Falls back to UNKNOWN if nothing matches.
"""

import re
from typing import Optional

from app.models.vulnerability import RemediationPattern


# --- Signal word sets (lowercase) ---

_SERVICE_SIGNALS = {
    "enable the service", "start the service", "ensure the service",
    "configure the service", "service is disabled", "service is stopped",
    "windows service", "enable service", "restart the service",
    "disable the service", "disable snmp", "snmp service",
    "disable the snmp", "filter incoming", "restrict access",
    "community string", "community name",
}

_REGISTRY_SIGNALS = {
    "registry", "hklm", "hkcu", "hkey_local_machine", "hkey_current_user",
    "reg key", "registry key", "registry value", "registry entry",
    "regedit", "reg add", "reg delete",
}

_FILE_REMOVAL_SIGNALS = {
    "delete the file", "remove the file", "delete the dll",
    "remove the dll", "delete the affected file", "remove the affected file",
    "remove the following file", "delete the following file",
}

_UNINSTALL_SIGNALS = {
    "uninstall", "remove the application", "remove the software",
    "remove the program", "remove the product", "deinstall",
}

_UPGRADE_SIGNALS = {
    "upgrade", "update to", "install the latest", "apply the patch",
    "apply the update", "install the update", "install the fix",
    "install the hotfix", "install a newer version",
}

# Store/AppX signals — Microsoft Store package detection
_STORE_APP_SIGNALS = {
    "microsoft store", "windows store", "appx", "appxpackage",
    "store app", "get-appxpackage", "msix",
}

# Windows per-user path pattern
_PER_USER_PATH = re.compile(r"C:\\Users\\", re.IGNORECASE)

# File extension pattern for file_removal detection
_FILE_EXT_PATTERN = re.compile(
    r"\b\w+\.(dll|exe|sys|ocx|ax|cpl|drv|scr)\b",
    re.IGNORECASE,
)


def classify(
    solution: Optional[str],
    synopsis: Optional[str],
    description: Optional[str],
    plugin_output: Optional[str],
    unsupported_by_vendor: bool = False,
) -> str:
    """
    Classify a vulnerability finding into one of 7 remediation patterns.

    Args:
        solution:              definition.solution from CSV
        synopsis:              definition.synopsis from CSV
        description:           definition.description from CSV
        plugin_output:         output field from CSV (raw)
        unsupported_by_vendor: definition.unsupported_by_vendor from CSV

    Returns:
        RemediationPattern enum value
    """
    sol  = (solution    or "").lower()
    syn  = (synopsis    or "").lower()
    desc = (description or "").lower()
    combined_text = f"{sol} {syn} {desc}"

    # 1. Per-user install — C:\Users\ path in plugin output
    if plugin_output and _PER_USER_PATH.search(plugin_output):
        return "per_user_install"

    # 2. Store/AppX app — Microsoft Store package
    if _any_signal(combined_text, _STORE_APP_SIGNALS):
        return "store_app"

    # 3. Service validation
    if _any_signal(combined_text, _SERVICE_SIGNALS):
        return "service_validation"

    # 4. Registry hardening
    if _any_signal(combined_text, _REGISTRY_SIGNALS):
        return "registry_hardening"

    # 5. File removal — explicit file delete signal + system file extension
    if _any_signal(sol, _FILE_REMOVAL_SIGNALS):
        if _FILE_EXT_PATTERN.search(sol) or _FILE_EXT_PATTERN.search(desc):
            return "file_removal"

    # 6. Full uninstall — uninstall signal without upgrade signal
    if _any_signal(combined_text, _UNINSTALL_SIGNALS):
        if not _any_signal(combined_text, _UPGRADE_SIGNALS):
            return "full_uninstall"

    # 7. App upgrade — upgrade signal or vendor EOL
    if _any_signal(combined_text, _UPGRADE_SIGNALS) or unsupported_by_vendor:
        return "app_upgrade"

    return "unknown"


def _any_signal(text: str, signals: set) -> bool:
    return any(signal in text for signal in signals)
