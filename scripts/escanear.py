"""Un escaneo, a mano.

    python scripts/escanear.py
    python scripts/escanear.py --probar    (dice qué haría, sin tocar la red)

Sin sudo funciona igual, pero en modo degradado: se lee la tabla ARP en vez de
escanear. El resultado dice cuál de los dos se usó.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import escaneo, red  # noqa: E402
from securescanner.config_loader import load_config  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Escanea la red y actualiza el inventario")
    parser.add_argument("--probar", action="store_true",
                        help="dice qué rango usaría y con qué método, sin escanear")
    args = parser.parse_args()

    cfg = load_config()
    try:
        rango, de_donde = red.elegir_rango(cfg.red.rango, cfg.red.prefijo_minimo)
    except red.RangoInvalido as exc:
        print(f"[Secure-Scanner] no escaneo nada: {exc}")
        return 1

    if args.probar:
        from securescanner import descubrimiento

        print(f"[Secure-Scanner] rango: {rango} (de {de_donde})")
        print(f"[Secure-Scanner] {rango.num_addresses} direcciones")
        print("[Secure-Scanner] método: " + (
            "arp-scan" if descubrimiento.hay_arp_scan()
            else "tabla ARP del sistema (no encontré arp-scan)"))
        return 0

    inventario = Inventario(str(cfg.resolve_path(cfg.base.ruta)))
    resultado = escaneo.una_vuelta(cfg, inventario)
    print(f"[Secure-Scanner] {resultado['detalle']}")
    if resultado.get("aviso"):
        print(f"[Secure-Scanner] OJO: {resultado['aviso']}")
    for nuevo in resultado.get("nuevos", []):
        marca = " (MAC aleatoria: probablemente un celular)" if nuevo["aleatoria"] else ""
        print(f"[Secure-Scanner] NUEVO: {nuevo['ip']} {nuevo['mac']} "
              f"{nuevo['fabricante']}{marca}")
    return 0 if resultado["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
