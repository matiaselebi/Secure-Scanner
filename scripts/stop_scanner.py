"""Detiene el panel de Secure-Scanner.

Se apaga por PID y no matando el puerto: si hay un escaneo de nmap corriendo,
matarlo a lo bruto deja el proceso hijo huérfano escaneando la red sin que
nadie lo esté esperando.
"""

import os
import platform
import signal
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
PID = RAIZ / "data" / "scanner.pid"


def main() -> int:
    if not PID.exists():
        print("[Secure-Scanner] no hay archivo de PID: ¿está corriendo?")
        return 1
    try:
        pid = int(PID.read_text().strip())
    except (OSError, ValueError):
        print("[Secure-Scanner] el archivo de PID está ilegible; lo borro")
        PID.unlink(missing_ok=True)
        return 1

    if platform.system() == "Windows":
        subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                       capture_output=True, text=True)
    else:
        try:
            # SIGTERM y no SIGKILL: le da a nmap la chance de terminar la
            # sonda que tenga a medias en vez de dejarla colgada.
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            print("[Secure-Scanner] ese proceso ya no existía")
        except PermissionError:
            print(f"[Secure-Scanner] sin permisos para detener el proceso {pid}")
            return 1

    PID.unlink(missing_ok=True)
    print(f"[Secure-Scanner] detenido (PID {pid}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
