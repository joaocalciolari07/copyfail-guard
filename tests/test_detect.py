"""
Testes unitários para copyfail_guard.detect.

Focam nas funções puras / com dependências facilmente mockáveis,
sem exigir privilégios de root nem alterar o sistema.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from copyfail_guard.detect import (  # noqa: E402
    Verdict,
    is_module_loaded,
    run_detection,
)

LSMOD_WITH_MODULE = (
    "Module                  Size  Used by\n"
    "algif_aead             16384  1\n"
    "af_alg                 24576  6 algif_aead\n"
)
LSMOD_WITHOUT_MODULE = (
    "Module                  Size  Used by\n"
    "af_alg                 24576  0\n"
)


def test_is_module_loaded_true():
    with patch("copyfail_guard.detect._run", return_value=LSMOD_WITH_MODULE):
        assert is_module_loaded("algif_aead") is True


def test_is_module_loaded_false():
    with patch("copyfail_guard.detect._run", return_value=LSMOD_WITHOUT_MODULE):
        assert is_module_loaded("algif_aead") is False


def test_run_detection_fixed_when_changelog_confirms_patch():
    with patch("copyfail_guard.detect.get_kernel_release", return_value="6.12.0-fixed"), \
         patch("copyfail_guard.detect.get_distro", return_value=("ubuntu", "24.04")), \
         patch("copyfail_guard.detect.is_module_loaded", return_value=False), \
         patch("copyfail_guard.detect.is_module_available", return_value=True), \
         patch("copyfail_guard.detect.is_module_blacklisted", return_value=False), \
         patch("copyfail_guard.detect.changelog_mentions_fix", return_value=True):
        result = run_detection()
        assert result.verdict == Verdict.FIXED


def test_run_detection_mitigated_when_blacklisted_and_not_loaded():
    with patch("copyfail_guard.detect.get_kernel_release", return_value="6.8.0-old"), \
         patch("copyfail_guard.detect.get_distro", return_value=("ubuntu", "24.04")), \
         patch("copyfail_guard.detect.is_module_loaded", return_value=False), \
         patch("copyfail_guard.detect.is_module_available", return_value=True), \
         patch("copyfail_guard.detect.is_module_blacklisted", return_value=True), \
         patch("copyfail_guard.detect.changelog_mentions_fix", return_value=False):
        result = run_detection()
        assert result.verdict == Verdict.MITIGATED


def test_run_detection_vulnerable_when_module_loaded_and_no_fix():
    with patch("copyfail_guard.detect.get_kernel_release", return_value="6.8.0-old"), \
         patch("copyfail_guard.detect.get_distro", return_value=("ubuntu", "24.04")), \
         patch("copyfail_guard.detect.is_module_loaded", return_value=True), \
         patch("copyfail_guard.detect.is_module_available", return_value=True), \
         patch("copyfail_guard.detect.is_module_blacklisted", return_value=False), \
         patch("copyfail_guard.detect.changelog_mentions_fix", return_value=False):
        result = run_detection()
        assert result.verdict == Verdict.VULNERABLE


def test_run_detection_unknown_when_no_evidence():
    with patch("copyfail_guard.detect.get_kernel_release", return_value="6.8.0-old"), \
         patch("copyfail_guard.detect.get_distro", return_value=("desconhecido", "desconhecido")), \
         patch("copyfail_guard.detect.is_module_loaded", return_value=False), \
         patch("copyfail_guard.detect.is_module_available", return_value=False), \
         patch("copyfail_guard.detect.is_module_blacklisted", return_value=False), \
         patch("copyfail_guard.detect.changelog_mentions_fix", return_value=None):
        result = run_detection()
        assert result.verdict == Verdict.UNKNOWN
