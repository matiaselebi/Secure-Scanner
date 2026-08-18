"""Una tanda de escaneo de puertos con nmap.

    python scripts/escanear_puertos.py
    python scripts/escanear_puertos.py --probar   (dice a quién le tocaría)

Sin root nmap usa un escaneo `connect` en vez de SYN: funciona igual, es un
poco más lento y más visible para el otro lado. Con sudo usa SYN.
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import escaneo, nmap  # noqa: E402
from securescanner.config_loader import load_config  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Escanea puertos de los equipos del inventario")
    parser.add_argument("--probar", action="store_true",
                        help="dice a quién le tocaría y con qué comando, sin escanear")
    args = parser.parse_args()

    cfg = load_config()
    inventario = Inventario(str(cfg.resolve_path(cfg.base.ruta)))

    if not nmap.hay_nmap():
        print("[Secure-Scanner] no está nmap instalado (sudo apt install nmap). "
              "El inventario de la fase 2 sigue funcionando igual.")
        return 1

    if args.probar:
        import time

        ahora = time.time()
        candidatos = inventario.por_escanear_puertos(
            cfg.puertos.equipos_por_vuelta,
            vistos_desde=ahora - cfg.puertos.horas_de_actividad * 3600,
            cada_horas=cfg.puertos.horas_entre_escaneos, ahora=ahora)
        if not candidatos:
            print("[Secure-Scanner] no hay equipos a los que les toque ahora")
            return 0
        ips = [c["ip"] for c in candidatos]
        print(f"[Secure-Scanner] les tocaría a: {', '.join(ips)}")
        print("[Secure-Scanner] comando: " + " ".join(
            nmap.comando(ips, cfg.puertos.perfil, con_root=escaneo._somos_root())))
        return 0

    resultado = escaneo.vuelta_de_puertos(cfg, inventario)
    print(f"[Secure-Scanner] {resultado['detalle']}")
    for p in resultado.get("nuevos", []):
        producto = f"{p.get('producto', '')} {p.get('version', '')}".strip()
        print(f"[Secure-Scanner] PUERTO NUEVO: {p['ip']} {p['puerto']}/"
              f"{p['protocolo']} {p.get('servicio', '')} {producto}".rstrip())
    for c in resultado.get("cambiados", []):
        print(f"[Secure-Scanner] CAMBIÓ: {c['ip']} puerto {c['puerto']}: "
              f"{c['antes']} -> {c['ahora']}")
    return 0 if resultado["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
