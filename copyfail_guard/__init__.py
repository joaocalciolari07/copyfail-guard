"""
copyfail_guard
==============

Ferramenta defensiva de detecção e mitigação para a CVE-2026-31431
("Copy Fail"), uma vulnerabilidade de escalada de privilégios local
no módulo algif_aead do kernel Linux.

Este pacote NÃO contém código de exploração. Ele apenas:
  * inspeciona o estado do sistema (kernel, módulos carregados, changelog)
  * aplica uma mitigação de configuração (bloqueio de módulo)
  * reporta o resultado em formato legível ou JSON
"""

__version__ = "1.0.0"
CVE_ID = "CVE-2026-31431"
CVE_NAME = "Copy Fail"
FIXED_COMMIT = "a664bf3d603d"
INTRODUCED_COMMIT = "72548b093ee3"
