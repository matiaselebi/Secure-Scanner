"""Deja el panel corriendo y escanea cada tanto."""

import os
import sys
import threading
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from securescanner import descubrimiento, escaneo, nmap, red  # noqa: E402
from securescanner.config_loader import load_config  # noqa: E402
from securescanner.dashboard import build_dashboard_server  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402

PID = RAIZ / "data" / "scanner.pid"


def main() -> int:
    cfg = load_config()
    inventario = Inventario(str(cfg.resolve_path(cfg.base.ruta)))
    cerrojo_escaneo = threading.Lock()

    # El rango se valida ANTES de levantar nada. Arrancar el panel con un
    # rango inválido sería mostrar un inventario que nunca se va a llenar.
    try:
        rango, de_donde = red.elegir_rango(cfg.red.rango, cfg.red.prefijo_minimo)
    except red.RangoInvalido as exc:
        print(f"[Secure-Scanner] no puedo arrancar: {exc}")
        return 1

    def una_vuelta():
        resultado = escaneo.sin_superponer(
            cerrojo_escaneo, lambda: escaneo.una_vuelta(cfg, inventario))
        print(f"[Secure-Scanner] {resultado['detalle']}")
        if resultado.get("aviso"):
            print(f"[Secure-Scanner] OJO: {resultado['aviso']}")
        return resultado

    def diagnostico():
        try:
            actual, origen = red.elegir_rango(cfg.red.rango, cfg.red.prefijo_minimo)
            rango_actual, error_rango = str(actual), ""
        except red.RangoInvalido as exc:
            rango_actual, origen, error_rango = "-", "", str(exc)
        nmap_disponible = nmap.hay_nmap()
        return {
            "rango": rango_actual,
            "origen": origen,
            "error_rango": error_rango,
            "descubrimiento": (descubrimiento.METODO_ARP_SCAN
                                if descubrimiento.hay_arp_scan()
                                else descubrimiento.METODO_BARRIDO),
            "nmap": nmap_disponible,
            "nmap_detalle": "disponible" if nmap_disponible else "no instalado",
            "nmap_ayuda": "" if nmap_disponible else nmap.mensaje_nmap_faltante(),
            "ocupado": cerrojo_escaneo.locked(),
        }

    servidor = build_dashboard_server(
        cfg.dashboard.host, cfg.dashboard.port, inventario,
        escanear=una_vuelta, diagnostico=diagnostico)

    PID.parent.mkdir(parents=True, exist_ok=True)
    PID.write_text(str(os.getpid()))

    print("=" * 60)
    print("  Secure-Scanner - qué hay conectado en tu red")
    print("=" * 60)
    print(f"  rango   : {rango} (de {de_donde})")
    print(f"  cada    : {cfg.escaneo.minutos_entre_escaneos} minutos")
    if cfg.puertos.habilitado:
        if nmap.hay_nmap():
            print(f"  puertos : perfil {cfg.puertos.perfil}, "
                  f"{cfg.puertos.equipos_por_vuelta} equipos por vuelta, "
                  f"cada {cfg.puertos.horas_entre_escaneos:.0f} h por equipo")
        else:
            # Se dice, no se calla: sin esto alguien creería que el escaneo de
            # puertos está funcionando y que su red no tiene ninguno abierto.
            print(f"  puertos : NO voy a escanear, {nmap.mensaje_nmap_faltante()}")
    print(f"  panel   : http://{cfg.dashboard.host}:{cfg.dashboard.port}/")
    print(f"  PID     : {os.getpid()}")
    print("=" * 60)

    def vuelta_de_puertos():
        """La tanda de nmap. Va en el MISMO bucle que el descubrimiento y no
        en un hilo aparte a propósito: los dos usan la red y correrlos juntos
        sería duplicar el ruido justo cuando se quiso que fuera bajo."""
        if not cfg.puertos.habilitado:
            return
        resultado = escaneo.sin_superponer(
            cerrojo_escaneo,
            lambda: escaneo.vuelta_de_puertos(cfg, inventario))
        # Solo se imprime cuando hay algo que decir. Una línea cada quince
        # minutos diciendo "no le toca a nadie" tapa la consola.
        if resultado.get("nuevos") or resultado.get("cambiados") or not resultado["ok"]:
            print(f"[Secure-Scanner] {resultado['detalle']}")
        for p in resultado.get("nuevos", []):
            print(f"[Secure-Scanner] PUERTO NUEVO: {p['ip']} {p['puerto']}/"
                  f"{p['protocolo']} {p.get('servicio', '')}")
        for c in resultado.get("cambiados", []):
            print(f"[Secure-Scanner] CAMBIÓ: {c['ip']} puerto {c['puerto']}: "
                  f"{c['antes']} -> {c['ahora']}")

    def bucle():
        if cfg.escaneo.escanear_al_arrancar:
            una_vuelta()
            vuelta_de_puertos()
        while True:
            time.sleep(max(60.0, cfg.escaneo.minutos_entre_escaneos * 60.0))
            try:
                una_vuelta()
                vuelta_de_puertos()
            except Exception as exc:  # noqa: BLE001
                print(f"[Secure-Scanner] el escaneo falló esta vuelta: {exc}")

    threading.Thread(target=bucle, daemon=True).start()
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\n[Secure-Scanner] deteniendo...")
    finally:
        servidor.shutdown()
        if PID.exists():
            PID.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
