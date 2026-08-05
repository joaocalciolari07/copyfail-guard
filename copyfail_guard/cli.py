"""
cli.py
------
Ponto de entrada de linha de comando do copyfail-guard.
"""

from __future__ import annotations

import argparse
import sys

from . import CVE_ID
from .detect import Verdict, run_detection
from .mitigate import NotRootError, apply_mitigation
from .report import print_json, print_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="copyfail-guard",
        description=(
            f"Detecção e mitigação defensiva para {CVE_ID} (\"Copy Fail\"). "
            "Não contém código de exploração."
        ),
    )
    parser.add_argument(
        "--check", action="store_true",
        help="Executa apenas a detecção (padrão se nenhuma flag for passada).",
    )
    parser.add_argument(
        "--mitigate", action="store_true",
        help="Aplica a mitigação (bloqueio do módulo algif_aead). Requer root.",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Com --mitigate, mostra o que seria feito sem alterar o sistema.",
    )
    parser.add_argument(
        "--report", choices=["text", "json"], default="text",
        help="Formato de saída (padrão: text).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    do_mitigate = args.mitigate
    do_check = args.check or not do_mitigate  # --check é o padrão

    detection = run_detection() if do_check or do_mitigate else None
    mitigation_dict = None
    exit_code = 0

    if do_mitigate:
        try:
            result = apply_mitigation(dry_run=args.dry_run)
            mitigation_dict = result.to_dict()
            if result.errors and not args.dry_run:
                exit_code = 1
            # reexecuta detecção para refletir o estado pós-mitigação
            if not args.dry_run:
                detection = run_detection()
        except NotRootError as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 2

    if args.report == "json":
        print_json(detection, mitigation_dict)
    else:
        print_text(detection, mitigation_dict)

    if detection is not None and detection.verdict == Verdict.VULNERABLE and not do_mitigate:
        exit_code = max(exit_code, 1)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
