"""
report.py
---------
Formatação de saída para humanos (texto) ou para integração com
outras ferramentas (JSON).
"""

from __future__ import annotations

import json
import sys

from . import CVE_ID, CVE_NAME, FIXED_COMMIT
from .detect import DetectionResult, Verdict

_COLOR = {
    Verdict.VULNERABLE: "\033[91m",   # vermelho
    Verdict.MITIGATED: "\033[93m",    # amarelo
    Verdict.FIXED: "\033[92m",        # verde
    Verdict.UNKNOWN: "\033[90m",      # cinza
}
_RESET = "\033[0m"


def _supports_color() -> bool:
    return sys.stdout.isatty()


def print_text(
    detection: DetectionResult,
    mitigation_dict: dict | None = None,
) -> None:
    color = _COLOR.get(detection.verdict, "") if _supports_color() else ""
    reset = _RESET if _supports_color() else ""

    print(f"== copyfail-guard :: {CVE_ID} ({CVE_NAME}) ==")
    print(f"Kernel em execução : {detection.kernel_release}")
    print(f"Distribuição        : {detection.distro} {detection.distro_version}")
    print(f"Módulo algif_aead   : carregado={detection.module_loaded} "
          f"disponível={detection.module_present} "
          f"bloqueado={detection.module_blacklisted}")
    if detection.changelog_mentions_fix is None:
        changelog_str = "não verificável"
    else:
        changelog_str = "sim" if detection.changelog_mentions_fix else "não"
    print(f"Patch no changelog  : {changelog_str} (commit de referência: {FIXED_COMMIT})")
    print(f"Veredito            : {color}{detection.verdict.value}{reset}")
    if detection.notes:
        print("Notas:")
        for note in detection.notes:
            print(f"  - {note}")

    if mitigation_dict is not None:
        print()
        print("== Mitigação ==")
        for key, value in mitigation_dict.items():
            print(f"{key}: {value}")


def print_json(
    detection: DetectionResult,
    mitigation_dict: dict | None = None,
) -> None:
    payload = {
        "cve": CVE_ID,
        "name": CVE_NAME,
        "fixed_commit_reference": FIXED_COMMIT,
        "detection": detection.to_dict(),
    }
    if mitigation_dict is not None:
        payload["mitigation"] = mitigation_dict
    print(json.dumps(payload, indent=2, ensure_ascii=False))
