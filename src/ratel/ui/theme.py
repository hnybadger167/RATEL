"""Token desain semantik untuk Shell pratinjau R.A.T.E.L.

Seluruh token mengikuti RATEL_SOC_TUI_UX_BLUEPRINT.md bagian 3.
Confidence dan verification hanya memiliki satu nilai: NOT PROVIDED,
karena kontrak Go api.Finding tidak menyediakan keduanya.

Modul ini tidak mengimpor production service.
"""

from __future__ import annotations

SEVERITY_STYLES: dict[str, str] = {
    "CRITICAL": "bold bright_red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "blue",
    "INFO": "dim",
}

CONFIDENCE_STYLES: dict[str, str] = {
    "NOT PROVIDED": "dim",
}

VERIFICATION_STYLES: dict[str, str] = {
    "NOT PROVIDED": "dim",
}

BACKEND_STYLES: dict[str, str] = {
    "LIVE": "bold green",
    "MOCK": "dim italic",
    "DESIGN ONLY": "yellow",
    "NOT IMPLEMENTED": "bold red",
}

EXECUTION_STYLES: dict[str, str] = {
    "IDLE": "dim",
    "READY": "green",
    "RUNNING": "yellow bold",
    "DONE": "green",
    "BLOCKED": "bold red",
}

DEMO_STYLES: dict[str, str] = {
    "DEMO": "dim italic",
    "SAMPLE DATA": "dim",
    "MOCK": "dim italic",
}

ERROR_STYLE = "bold red"
WARNING_STYLE = "yellow"

# Token turunan
BORDER = "bright_black"
BORDER_FOCUS = "cyan"
TEXT = "white"
TEXT_SECONDARY = "dim"
HEADER = "bold green"
CURSOR = "bold cyan"

# Label tetap
MODE_LABEL = "MODE: MOCK / DEMO"
SECURITY_LABEL = "SECURITY: NOT IMPLEMENTED"
RAM_LABEL = "HOST METRIC — RAM"
NOT_PROVIDED = "NOT PROVIDED"
NOT_IMPLEMENTED = "NOT IMPLEMENTED"
DESIGN_ONLY = "DESIGN ONLY"
