"""
mitigate.py
-----------
Aplica a mitigação temporária recomendada pelos fornecedores para a
CVE-2026-31431 ("Copy Fail"): bloquear o carregamento do módulo
algif_aead até que o kernel corrigido seja instalado.

Esta mitigação NÃO substitui a atualização do kernel. Ela apenas
reduz a superfície de ataque impedindo que o módulo vulnerável seja
carregado.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass

MODPROBE_CONF_PATH = "/etc/modprobe.d/disable-algif-aead-cve-2026-31431.conf"
MODPROBE_CONF_CONTENT = (
    "# Mitigação temporária para CVE-2026-31431 (\"Copy Fail\")\n"
    "# Gerado por copyfail-guard. Remova este arquivo somente após\n"
    "# confirmar que o kernel em uso já contém a correção\n"
    "# (commit a664bf3d603d ou backport equivalente).\n"
    "install algif_aead /bin/false\n"
    "blacklist algif_aead\n"
)


@dataclass
class MitigationResult:
    applied: bool
    already_present: bool
    module_unloaded: bool
    config_path: str
    errors: list[str]

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class NotRootError(RuntimeError):
    pass


def _require_root() -> None:
    if os.geteuid() != 0:
        raise NotRootError(
            "A mitigação requer privilégios de root. Execute novamente "
            "com sudo."
        )


def _config_already_correct() -> bool:
    try:
        with open(MODPROBE_CONF_PATH, encoding="utf-8") as f:
            existing = f.read()
    except OSError:
        return False
    return "install algif_aead /bin/false" in existing and "blacklist algif_aead" in existing


def _write_config(errors: list[str]) -> bool:
    try:
        with open(MODPROBE_CONF_PATH, "w", encoding="utf-8") as f:
            f.write(MODPROBE_CONF_CONTENT)
        os.chmod(MODPROBE_CONF_PATH, 0o644)
        return True
    except OSError as exc:
        errors.append(f"Falha ao escrever {MODPROBE_CONF_PATH}: {exc}")
        return False


def _unload_module_if_loaded(errors: list[str]) -> bool:
    if shutil.which("lsmod") is None or shutil.which("rmmod") is None:
        errors.append("lsmod/rmmod não encontrados; não foi possível verificar/descarregar o módulo.")
        return False

    lsmod_out = subprocess.run(
        ["lsmod"], capture_output=True, text=True, check=False
    ).stdout
    loaded = any(
        line.split()[0] == "algif_aead"
        for line in lsmod_out.splitlines()
        if line.strip()
    )
    if not loaded:
        return True  # nada a fazer

    result = subprocess.run(
        ["rmmod", "algif_aead"], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        errors.append(
            "Não foi possível descarregar o módulo algif_aead "
            f"(pode estar em uso): {result.stderr.strip()}"
        )
        return False
    return True


def apply_mitigation(dry_run: bool = False) -> MitigationResult:
    """
    Aplica a mitigação de forma idempotente.

    Se dry_run=True, apenas reporta o que seria feito, sem alterar o
    sistema (útil para auditoria/CI sem privilégios de escrita).
    """
    errors: list[str] = []
    already = _config_already_correct()

    if dry_run:
        return MitigationResult(
            applied=False,
            already_present=already,
            module_unloaded=False,
            config_path=MODPROBE_CONF_PATH,
            errors=["dry-run: nenhuma alteração foi realizada"],
        )

    _require_root()

    wrote_ok = True
    if not already:
        wrote_ok = _write_config(errors)

    unloaded_ok = _unload_module_if_loaded(errors)

    return MitigationResult(
        applied=wrote_ok,
        already_present=already,
        module_unloaded=unloaded_ok,
        config_path=MODPROBE_CONF_PATH,
        errors=errors,
    )
