"""
detect.py
---------
Coleta evidências do sistema local relevantes para a CVE-2026-31431
("Copy Fail") e produz um veredito de exposição.

Nenhuma função aqui tenta explorar, acionar ou demonstrar a
vulnerabilidade. Toda a coleta é passiva: leitura de arquivos do
sistema, saída de comandos de inventário (uname, dpkg, rpm, zypper)
e listagem de módulos carregados.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    VULNERABLE = "VULNERAVEL"
    MITIGATED = "MITIGADO"
    FIXED = "CORRIGIDO"
    UNKNOWN = "INDETERMINADO"


@dataclass
class DetectionResult:
    kernel_release: str
    distro: str
    distro_version: str
    module_present: bool
    module_loaded: bool
    module_blacklisted: bool
    changelog_mentions_fix: bool | None  # None = não foi possível verificar
    verdict: Verdict
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["verdict"] = self.verdict.value
        return d


def _run(cmd: list[str]) -> str | None:
    """Executa um comando e retorna stdout, ou None se falhar/ausente."""
    if shutil.which(cmd[0]) is None:
        return None
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10, check=False
        )
        return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return None


def get_kernel_release() -> str:
    return platform.release()


def get_distro() -> tuple[str, str]:
    """Lê /etc/os-release e retorna (id, version)."""
    info: dict[str, str] = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                info[key] = value.strip('"')
    except OSError:
        return ("desconhecido", "desconhecido")
    return (info.get("ID", "desconhecido"), info.get("VERSION_ID", "desconhecido"))


def is_module_loaded(module: str = "algif_aead") -> bool:
    out = _run(["lsmod"])
    if out is None:
        return False
    return any(line.split()[0] == module for line in out.splitlines() if line.strip())


def is_module_available(module: str = "algif_aead") -> bool:
    """Verifica se o módulo poderia ser carregado (sem carregá-lo de fato)."""
    out = _run(["modprobe", "-n", "-v", module])
    if out is None:
        return False
    # Se modprobe retorna caminho de .ko ou mensagem de instalação normal,
    # o módulo está disponível para carga.
    return bool(out) and "not found" not in out.lower()


def is_module_blacklisted(module: str = "algif_aead") -> bool:
    """Verifica se já existe uma diretiva de bloqueio para o módulo."""
    candidates = [
        "/etc/modprobe.d/disable-algif-aead-cve-2026-31431.conf",
        "/etc/modprobe.d/blacklist.conf",
        "/etc/modprobe.d/blacklist-local.conf",
    ]
    pattern = re.compile(rf"^\s*(blacklist\s+{module}|install\s+{module}\s+/bin/false)")
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if pattern.match(line.strip()):
                        return True
        except OSError:
            continue
    return False


def changelog_mentions_fix(distro_id: str, kernel_release: str) -> bool | None:
    """
    Tenta localizar, no changelog do pacote de kernel instalado, uma
    referência à correção da CVE-2026-31431. Retorna None se não for
    possível determinar (ferramenta ausente, pacote não encontrado, etc.).
    """
    needles = ("31431", "copy fail", "copy_fail", "a664bf3d603d")

    if distro_id in ("ubuntu", "debian"):
        pkg = f"linux-image-{kernel_release}"
        out = _run(["apt-get", "changelog", pkg])
        if out is None:
            out = _run(["apt", "changelog", pkg])
        if out is None:
            return None
        low = out.lower()
        return any(n in low for n in needles)

    if distro_id in ("rhel", "centos", "almalinux", "rocky", "fedora"):
        pkg = f"kernel-{kernel_release}"
        out = _run(["rpm", "-q", "--changelog", pkg])
        if out is None:
            return None
        low = out.lower()
        return any(n in low for n in needles)

    if distro_id in ("sles", "opensuse", "opensuse-leap"):
        out = _run(["rpm", "-q", "--changelog", f"kernel-default-{kernel_release}"])
        if out is None:
            return None
        low = out.lower()
        return any(n in low for n in needles)

    return None


def run_detection() -> DetectionResult:
    kernel_release = get_kernel_release()
    distro_id, distro_version = get_distro()

    loaded = is_module_loaded()
    available = is_module_available()
    blacklisted = is_module_blacklisted()
    fix_in_changelog = changelog_mentions_fix(distro_id, kernel_release)

    notes: list[str] = []
    verdict: Verdict

    if fix_in_changelog is True:
        verdict = Verdict.FIXED
        notes.append(
            "O changelog do pacote de kernel instalado referencia a "
            "correção da CVE-2026-31431."
        )
    elif blacklisted and not loaded:
        verdict = Verdict.MITIGATED
        notes.append(
            "O módulo algif_aead está bloqueado via modprobe.d e não "
            "está carregado em memória. Mitigação ativa."
        )
    elif loaded or available:
        verdict = Verdict.VULNERABLE
        notes.append(
            "O módulo algif_aead está carregado ou disponível para "
            "carga, e não há evidência de que o patch tenha sido "
            "aplicado. Recomenda-se mitigação imediata e atualização "
            "do kernel."
        )
    else:
        verdict = Verdict.UNKNOWN
        notes.append(
            "Não foi possível confirmar a presença do módulo nem "
            "localizar informação de changelog. Verifique manualmente."
        )

    if fix_in_changelog is None and verdict != Verdict.FIXED:
        notes.append(
            "Não foi possível consultar o changelog do pacote de kernel "
            "(ferramenta de gerenciamento de pacotes ausente ou pacote "
            "não encontrado). Confirme a versão corrigida junto ao "
            "fornecedor da distribuição."
        )

    return DetectionResult(
        kernel_release=kernel_release,
        distro=distro_id,
        distro_version=distro_version,
        module_present=available,
        module_loaded=loaded,
        module_blacklisted=blacklisted,
        changelog_mentions_fix=fix_in_changelog,
        verdict=verdict,
        notes=notes,
    )
