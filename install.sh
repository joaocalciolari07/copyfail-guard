#!/usr/bin/env bash
#
# install.sh - instala copyfail-guard em /usr/local
#
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "Este instalador precisa de root (sudo ./install.sh)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
PREFIX="/usr/local"
LIB_DIR="${PREFIX}/lib/copyfail-guard"
BIN_DIR="${PREFIX}/bin"

mkdir -p "$LIB_DIR"
cp -r "$SCRIPT_DIR/copyfail_guard" "$LIB_DIR/"

cat > "${BIN_DIR}/copyfail-guard" <<EOF
#!/usr/bin/env bash
exec env PYTHONPATH="${LIB_DIR}:\${PYTHONPATH:-}" python3 -m copyfail_guard.cli "\$@"
EOF
chmod +x "${BIN_DIR}/copyfail-guard"

echo "Instalado em ${BIN_DIR}/copyfail-guard"
echo "Teste com: copyfail-guard --check"
