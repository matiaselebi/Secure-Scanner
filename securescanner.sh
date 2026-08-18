#!/usr/bin/env bash
# Secure-Scanner en Linux. El mismo menú que el .bat.
set -uo pipefail
CARPETA="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$CARPETA" || exit 1
PYTHON="$CARPETA/venv/bin/python"
URL="http://127.0.0.1:8894/"

if [[ ! -x "$PYTHON" ]]; then
    echo "Falta el venv. Corré una vez:  python3 -m venv venv && venv/bin/pip install -r requirements.txt"
    exit 1
fi

# arp-scan necesita root. En vez de pedir sudo para todo el menú, se pide solo
# para el escaneo, que es lo único que lo necesita. Un panel corriendo como
# root es superficie de más por comodidad.
escanear() {
    if command -v arp-scan >/dev/null 2>&1 && [[ $EUID -ne 0 ]]; then
        echo "arp-scan necesita root; te pido sudo solo para el escaneo."
        sudo -E "$PYTHON" scripts/escanear.py
    else
        "$PYTHON" scripts/escanear.py
    fi
}

# nmap sin root usa un escaneo `connect`: anda igual, un poco más lento y más
# visible del otro lado. Con sudo usa SYN. Se pide solo para esto, no para el
# menú entero.
escanear_puertos() {
    if ! command -v nmap >/dev/null 2>&1; then
        echo "No está nmap instalado:  sudo apt install nmap"
        return
    fi
    if [[ $EUID -ne 0 ]]; then
        echo "Sin root nmap usa escaneo connect. Con sudo usa SYN, que es más"
        echo "rápido y más discreto. Te pido sudo solo para esto."
        sudo -E "$PYTHON" scripts/escanear_puertos.py
    else
        "$PYTHON" scripts/escanear_puertos.py
    fi
}

while true; do
    clear
    cat <<FIN
================================================
  Secure-Scanner - qué hay conectado en tu red
================================================

 1. Escanear ahora (quién está conectado)
 2. Escanear puertos (una tanda de nmap)
 3. Ver qué rango usaría (sin tocar la red)
 4. Dejar el panel corriendo ($URL)
 5. Salir
FIN
    if ! command -v arp-scan >/dev/null 2>&1; then
        cat <<'FIN'

 AVISO: no tenés arp-scan instalado, así que se va a leer la tabla ARP del
 sistema. Eso solo muestra los equipos con los que esta máquina habló hace
 poco: un equipo prendido y callado NO va a aparecer.

     sudo apt install arp-scan
FIN
    fi
    echo
    read -r -p "Elegí una opción (1-5): " opcion
    echo
    case "$opcion" in
        1) escanear; read -r -p "Enter para volver..." _ ;;
        2) escanear_puertos; read -r -p "Enter para volver..." _ ;;
        3) "$PYTHON" scripts/escanear.py --probar; read -r -p "Enter para volver..." _ ;;
        4) "$PYTHON" scripts/run_scanner.py ;;
        5) exit 0 ;;
        *) ;;
    esac
done
