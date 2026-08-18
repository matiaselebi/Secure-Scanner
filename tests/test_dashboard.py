"""El panel, con un servidor de verdad.

Las defensas se prueban mandando pedidos reales y no llamando a los métodos:
un `Host` falso o un `Origin` de otro sitio solo se ven mirando la respuesta
HTTP entera.
"""

import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner.dashboard import build_dashboard_server  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402


@pytest.fixture
def panel(tmp_path):
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar({"ok": True, "metodo": "arp-scan", "rango": "192.168.1.0/24",
                   "aviso": "", "equipos": [
                       {"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33",
                        "fabricante": "NETGEAR"},
                       {"ip": "192.168.1.55", "mac": "b2:11:22:33:44:55",
                        "fabricante": ""},
                   ]})
    servidor = build_dashboard_server("127.0.0.1", 0, inv)
    puerto = servidor.server_address[1]
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    time.sleep(0.1)
    yield f"http://127.0.0.1:{puerto}", inv
    servidor.shutdown()


def pedir(url, host=None, metodo="GET", datos=None, origen=None):
    pedido = urllib.request.Request(url, method=metodo,
                                    data=(datos.encode() if datos else None))
    if host:
        pedido.add_header("Host", host)
    if origen:
        pedido.add_header("Origin", origen)
    return urllib.request.urlopen(pedido, timeout=5)


def test_la_pagina_muestra_el_inventario(panel):
    url, _ = panel
    cuerpo = pedir(f"{url}/").read().decode()
    assert "3c:37:86:11:22:33" in cuerpo
    assert "NETGEAR" in cuerpo


def test_el_panel_muestra_el_diagnostico(tmp_path):
    inv = Inventario(str(tmp_path / "diagnostico.db"))
    servidor = build_dashboard_server(
        "127.0.0.1", 0, inv,
        diagnostico=lambda: {
            "rango": "192.168.0.0/24", "origen": "la ruta predeterminada",
            "descubrimiento": "barrido propio", "nmap": False,
            "nmap_detalle": "Nmap no instalado", "ocupado": True,
        })
    puerto = servidor.server_address[1]
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    try:
        cuerpo = pedir(f"http://127.0.0.1:{puerto}/").read().decode()
    finally:
        servidor.shutdown()
    assert "192.168.0.0/24" in cuerpo
    assert "barrido propio" in cuerpo
    assert "escaneando ahora" in cuerpo
    assert "Nmap no instalado" in cuerpo


def test_escanear_responde_sin_esperar_el_barrido(tmp_path):
    inv = Inventario(str(tmp_path / "asincrono.db"))
    empezo = threading.Event()
    liberar = threading.Event()

    def escaneo_lento():
        empezo.set()
        liberar.wait(timeout=2)

    servidor = build_dashboard_server("127.0.0.1", 0, inv,
                                      escanear=escaneo_lento)
    puerto = servidor.server_address[1]
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    try:
        inicio = time.monotonic()
        respuesta = pedir(
            f"http://127.0.0.1:{puerto}/escanear", metodo="POST", datos="",
            origen=f"http://127.0.0.1:{puerto}")
        assert respuesta.status in (200, 303)
        assert time.monotonic() - inicio < 1
        assert empezo.wait(timeout=1)
    finally:
        liberar.set()
        servidor.shutdown()


def test_el_boton_se_desactiva_mientras_escanea(tmp_path):
    inv = Inventario(str(tmp_path / "ocupado.db"))
    servidor = build_dashboard_server(
        "127.0.0.1", 0, inv,
        diagnostico=lambda: {"ocupado": True})
    puerto = servidor.server_address[1]
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    try:
        cuerpo = pedir(f"http://127.0.0.1:{puerto}/").read().decode()
    finally:
        servidor.shutdown()
    assert "Escaneo en curso" in cuerpo
    assert "action='/escanear'" not in cuerpo


def test_las_mac_aleatorias_salen_marcadas(panel):
    """Para que "apareció un equipo desconocido" signifique algo en vez de ser
    el ruido de fondo de los celulares de la casa."""
    url, _ = panel
    cuerpo = pedir(f"{url}/").read().decode()
    assert "aleatoria" in cuerpo


def test_un_host_ajeno_se_rechaza(panel):
    """DNS rebinding: un nombre que resuelve a 127.0.0.1 hace que el navegador
    trate al panel como mismo origen y pueda LEER el inventario de tu red."""
    url, _ = panel
    with pytest.raises(urllib.error.HTTPError) as exc:
        pedir(f"{url}/", host="malo.com")
    assert exc.value.code == 400


def test_una_accion_sin_origen_se_rechaza(panel):
    """Sin CSRF, cualquier web podría marcar como conocido al equipo que acaba
    de aparecer en tu red, que es justo la señal que este proyecto da."""
    url, _ = panel
    with pytest.raises(urllib.error.HTTPError) as exc:
        pedir(f"{url}/conocido", metodo="POST", datos="mac=3c:37:86:11:22:33&valor=1")
    assert exc.value.code == 403


def test_una_accion_desde_otro_sitio_se_rechaza(panel):
    url, _ = panel
    with pytest.raises(urllib.error.HTTPError) as exc:
        pedir(f"{url}/conocido", metodo="POST", datos="mac=x&valor=1",
              origen="http://malo.com")
    assert exc.value.code == 403


def test_una_accion_del_propio_panel_funciona(panel):
    url, inv = panel
    respuesta = pedir(f"{url}/conocido", metodo="POST",
                      datos="mac=3c:37:86:11:22:33&valor=1",
                      origen="http://127.0.0.1")
    assert respuesta.status in (200, 303)
    assert inv.equipo("3c:37:86:11:22:33")["conocido"] == 1


def test_el_alias_se_escapa_y_no_se_inyecta(panel):
    """Un alias lo escribe una persona, pero el panel lo muestra en HTML: sin
    escapar, un `<script>` en el nombre de un equipo se ejecuta al abrir."""
    url, inv = panel
    inv.poner_alias("3c:37:86:11:22:33", "<script>alert(1)</script>")
    cuerpo = pedir(f"{url}/").read().decode()
    assert "<script>alert(1)</script>" not in cuerpo
    assert "&lt;script&gt;" in cuerpo


def test_la_ficha_de_un_equipo_muestra_su_historial(panel):
    url, inv = panel
    inv.registrar({"ok": True, "metodo": "arp-scan", "rango": "x", "aviso": "",
                   "equipos": [{"ip": "192.168.1.99",
                                "mac": "3c:37:86:11:22:33", "fabricante": ""}]})
    cuerpo = pedir(f"{url}/equipo/3c:37:86:11:22:33").read().decode()
    assert "192.168.1.1" in cuerpo
    assert "192.168.1.99" in cuerpo


def test_un_equipo_que_no_existe_da_404(panel):
    url, _ = panel
    with pytest.raises(urllib.error.HTTPError) as exc:
        pedir(f"{url}/equipo/00:00:00:00:00:00")
    assert exc.value.code == 404
