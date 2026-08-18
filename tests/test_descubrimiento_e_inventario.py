"""Fases 1 y 2: descubrir y guardar.

Lo que más se prueba acá es que el inventario no invente equipos ni pierda
datos: los dos errores hacen que la señal de "apareció algo nuevo" deje de
servir, que es la única razón por la que este proyecto existe.
"""

import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import descubrimiento, escaneo  # noqa: E402
from securescanner.config_loader import Config  # noqa: E402
from securescanner.inventario import Inventario, es_mac_aleatoria  # noqa: E402


SALIDA_ARP_SCAN = """\
Interface: wlan0, type: EN10MB, MAC: aa:bb:cc:dd:ee:ff, IPv4: 192.168.1.34
Starting arp-scan 1.9.7 with 256 hosts
192.168.1.1\t3c:37:86:11:22:33\tNETGEAR
192.168.1.20\t00:1a:2b:3c:4d:5e\tIntel Corporate
192.168.1.55\tb2:11:22:33:44:55\t(Unknown)

3 packets received by filter, 0 packets dropped by kernel
Ending arp-scan 1.9.7: 256 hosts scanned in 2.1 seconds
"""


def test_dos_escaneos_no_se_superponen():
    cerrojo = threading.Lock()
    cerrojo.acquire()
    ejecutada = []
    try:
        resultado = escaneo.sin_superponer(cerrojo, lambda: ejecutada.append(True))
    finally:
        cerrojo.release()
    assert resultado["salteado"]
    assert ejecutada == []


def test_el_cerrojo_se_libera_al_terminar():
    cerrojo = threading.Lock()
    resultado = escaneo.sin_superponer(cerrojo, lambda: {"ok": True})
    assert resultado["ok"]
    assert not cerrojo.locked()


# ---------------------------------------------------------- fase 1: parseo

def test_se_leen_los_equipos_y_se_ignora_el_resto():
    equipos = descubrimiento.parsear_arp_scan(SALIDA_ARP_SCAN)
    assert len(equipos) == 3
    assert equipos[0]["ip"] == "192.168.1.1"
    assert equipos[0]["fabricante"] == "NETGEAR"


def test_unknown_no_es_un_fabricante():
    """Guardar la palabra "(Unknown)" como si fuera una marca hace que el
    panel muestre una columna llena de fabricantes falsos."""
    equipos = {e["mac"]: e for e in descubrimiento.parsear_arp_scan(SALIDA_ARP_SCAN)}
    assert equipos["b2:11:22:33:44:55"]["fabricante"] == ""


def test_la_mac_se_normaliza_siempre():
    """Es la CLAVE del inventario: Windows usa guiones y Linux dos puntos. Sin
    normalizar, el mismo equipo entra dos veces y el panel muestra el doble."""
    assert descubrimiento.normalizar_mac("00-1A-2B-3C-4D-5E") == "00:1a:2b:3c:4d:5e"
    assert descubrimiento.normalizar_mac("0:1a:2b:3c:4d:5e") == "00:1a:2b:3c:4d:5e"
    assert descubrimiento.normalizar_mac("no es una mac") == ""


def test_la_tabla_arp_descarta_las_entradas_muertas():
    """`FAILED` es una dirección que la máquina preguntó y nadie contestó.
    Contarla como equipo sería inventar un dispositivo."""
    salida = (
        "192.168.1.1 dev wlan0 lladdr 3c:37:86:11:22:33 REACHABLE\n"
        "192.168.1.99 dev wlan0  FAILED\n"
        "192.168.1.77 dev wlan0 lladdr 00:00:00:00:00:00 INCOMPLETE\n"
    )
    equipos = descubrimiento.parsear_tabla(salida)
    assert [e["ip"] for e in equipos] == ["192.168.1.1"]


def test_la_difusion_y_el_multicast_no_son_equipos():
    salida = ("192.168.1.255 dev wlan0 lladdr ff:ff:ff:ff:ff:ff REACHABLE\n"
              "224.0.0.251 dev wlan0 lladdr 01:00:5e:00:00:fb REACHABLE\n")
    assert descubrimiento.parsear_tabla(salida) == []


def test_el_modo_degradado_avisa_que_esta_incompleto(monkeypatch):
    """La diferencia entre "estos son los equipos de tu red" y "estos son con
    los que esta máquina habló hace poco" no se puede tapar.

    Se llega a la tabla pelada solo cuando TAMBIÉN falló el barrido, que es el
    orden real: arp-scan, barrido propio, y recién ahí lo que la máquina ya
    sabía."""
    monkeypatch.setattr(descubrimiento, "con_arp_scan",
                        lambda rango: ([], "no está arp-scan instalado"))
    monkeypatch.setattr(descubrimiento, "con_barrido",
                        lambda rango: ([], "el rango es demasiado grande"))
    monkeypatch.setattr(descubrimiento, "con_tabla_arp",
                        lambda rango=None: ([{"ip": "192.168.1.1",
                                              "mac": "aa:bb:cc:dd:ee:ff",
                                              "fabricante": ""}], ""))
    informe = descubrimiento.descubrir("192.168.1.0/24")
    assert informe["ok"]
    assert informe["metodo"] == descubrimiento.METODO_TABLA
    assert "NO aparece" in informe["aviso"]


def test_sin_degradado_no_se_inventa_un_resultado(monkeypatch):
    monkeypatch.setattr(descubrimiento, "con_arp_scan",
                        lambda rango: ([], "sin permisos"))
    informe = descubrimiento.descubrir("192.168.1.0/24", permitir_degradado=False)
    assert not informe["ok"]
    assert informe["equipos"] == []


def test_el_error_de_permisos_dice_como_arreglarlo(monkeypatch):
    class Falso:
        returncode = 1
        stdout = ""
        stderr = "You need to be root to run arp-scan"

    monkeypatch.setattr(descubrimiento, "hay_arp_scan", lambda: True)
    monkeypatch.setattr(descubrimiento, "_correr", lambda *a, **k: Falso())
    _, error = descubrimiento.con_arp_scan("192.168.1.0/24")
    assert "setcap" in error or "sudo" in error


# ------------------------------------------------------- fase 2: inventario

def informe(equipos, metodo="arp-scan", aviso=""):
    return {"ok": True, "metodo": metodo, "equipos": equipos,
            "aviso": aviso, "rango": "192.168.1.0/24"}


def test_la_primera_vez_todos_son_nuevos(tmp_path):
    inv = Inventario(str(tmp_path / "inv.db"))
    resultado = inv.registrar(informe([
        {"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33", "fabricante": "NETGEAR"},
        {"ip": "192.168.1.20", "mac": "00:1a:2b:3c:4d:5e", "fabricante": "Intel"},
    ]))
    assert len(resultado["nuevos"]) == 2
    assert resultado["vistos"] == 2


def test_la_segunda_vez_no_hay_nuevos(tmp_path):
    """Si cada escaneo dijera que todo es nuevo, la señal no serviría."""
    inv = Inventario(str(tmp_path / "inv.db"))
    equipos = [{"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33", "fabricante": "N"}]
    inv.registrar(informe(equipos))
    resultado = inv.registrar(informe(equipos))
    assert resultado["nuevos"] == []


def test_cambiar_de_ip_no_crea_un_equipo_nuevo(tmp_path):
    """La identidad es la MAC. Si fuera la IP, cada renovación de DHCP crearía
    un equipo nuevo y la alarma sonaría todos los días hasta que nadie la mire."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.23", "mac": "aa:bb:cc:dd:ee:01",
                            "fabricante": "X"}]))
    resultado = inv.registrar(informe([{"ip": "192.168.1.41",
                                        "mac": "aa:bb:cc:dd:ee:01",
                                        "fabricante": "X"}]))
    assert resultado["nuevos"] == []
    assert resultado["cambios_de_ip"] == [
        {"mac": "aa:bb:cc:dd:ee:01", "antes": "192.168.1.23", "ahora": "192.168.1.41"}]
    assert len(inv.equipos()) == 1


def test_el_historial_de_ip_se_guarda(tmp_path):
    """Sirve para después: si un incidente menciona la .41, esta tabla dice de
    quién era la .41 ese día."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.23", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""}]))
    inv.registrar(informe([{"ip": "192.168.1.41", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""}]))
    ips = [d["ip"] for d in inv.direcciones_de("aa:bb:cc:dd:ee:01")]
    assert set(ips) == {"192.168.1.23", "192.168.1.41"}


def test_la_primera_vez_no_se_pisa_nunca(tmp_path):
    """Es LA columna del inventario: contesta "¿esto estuvo siempre o apareció
    hoy?". Si se sobreescribiera en cada escaneo, todo parecería de hoy."""
    inv = Inventario(str(tmp_path / "inv.db"))
    equipos = [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""}]
    inv.registrar(informe(equipos), ahora=1000.0)
    inv.registrar(informe(equipos), ahora=99999.0)
    equipo = inv.equipo("aa:bb:cc:dd:ee:01")
    assert equipo["primera_vez"] == 1000.0
    assert equipo["ultima_vez"] == 99999.0


def test_el_modo_degradado_no_borra_el_fabricante(tmp_path):
    """La tabla ARP no trae fabricante. Sobrescribir con vacío borraría el
    dato bueno que dejó un escaneo de verdad."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01",
                            "fabricante": "NETGEAR"}]))
    inv.registrar(informe([{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01",
                            "fabricante": ""}], metodo="tabla ARP del sistema"))
    assert inv.equipo("aa:bb:cc:dd:ee:01")["fabricante"] == "NETGEAR"


def test_las_mac_aleatorias_se_reconocen():
    """El bit 0x02 del primer octeto. Es la única señal que hay para saber que
    un "equipo nuevo" es en realidad el celular de siempre con otra cara."""
    assert es_mac_aleatoria("b2:11:22:33:44:55")     # 0xb2 tiene el bit
    assert not es_mac_aleatoria("3c:37:86:11:22:33")  # 0x3c no
    assert not es_mac_aleatoria("")


def test_los_desconocidos_no_cuentan_las_mac_aleatorias(tmp_path):
    """Si las contara, en cualquier casa con celulares el número sería siempre
    alto y dejaría de significar algo."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([
        {"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33", "fabricante": ""},
        {"ip": "192.168.1.55", "mac": "b2:11:22:33:44:55", "fabricante": ""},
    ]))
    resumen = inv.resumen()
    assert resumen["total"] == 2
    assert resumen["desconocidos"] == 1
    assert resumen["aleatorias"] == 1


def test_marcar_conocido_saca_del_conteo(tmp_path):
    """Sin esto, "desconocido" no significa nada: al principio TODO lo es."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33",
                            "fabricante": ""}]))
    assert inv.resumen()["desconocidos"] == 1
    inv.marcar_conocido("3c:37:86:11:22:33")
    assert inv.resumen()["desconocidos"] == 0


def test_el_alias_se_guarda(tmp_path):
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33",
                            "fabricante": ""}]))
    assert inv.poner_alias("3c:37:86:11:22:33", "router de casa")
    assert inv.equipo("3c:37:86:11:22:33")["alias"] == "router de casa"


def test_cada_escaneo_queda_registrado(tmp_path):
    """Sin esto, "no apareció nada nuevo en tres días" es ambiguo: puede ser
    que no haya novedades o que el escaneo esté roto hace tres días."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([], aviso="no está arp-scan"))
    escaneos = inv.escaneos()
    assert len(escaneos) == 1
    assert escaneos[0]["vistos"] == 0
    assert "arp-scan" in escaneos[0]["aviso"]


def test_una_mac_con_dos_ip_no_duplica_el_equipo(tmp_path):
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([
        {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""},
        {"ip": "192.168.1.2", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""},
    ]))
    assert len(inv.equipos()) == 1


# --------------------------------------------------------- la vuelta entera

def test_una_vuelta_completa(tmp_path, monkeypatch):
    cfg = Config()
    cfg.red.rango = "192.168.1.0/24"
    cfg.red.resolver_nombres = False
    inv = Inventario(str(tmp_path / "inv.db"))
    monkeypatch.setattr(escaneo.descubrimiento, "descubrir",
                        lambda rango, degradado=True: informe([
                            {"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33",
                             "fabricante": "NETGEAR"}]))
    resultado = escaneo.una_vuelta(cfg, inv)
    assert resultado["ok"]
    assert "1 NUEVOS" in resultado["detalle"]


def test_una_vuelta_con_rango_invalido_no_toca_la_red(tmp_path, monkeypatch):
    """El rango se valida en CADA vuelta y no solo al arrancar: el config se
    puede editar con el proceso prendido."""
    cfg = Config()
    cfg.red.rango = "8.8.8.0/24"
    inv = Inventario(str(tmp_path / "inv.db"))

    def no_deberia(*_a, **_k):
        raise AssertionError("no tenía que escanear nada")

    monkeypatch.setattr(escaneo.descubrimiento, "descubrir", no_deberia)
    resultado = escaneo.una_vuelta(cfg, inv)
    assert not resultado["ok"]
    assert "privada" in resultado["detalle"]


def test_el_modo_degradado_no_trae_equipos_de_otra_red():
    """Apareció corriéndolo de verdad. La tabla ARP tiene todo lo que la
    máquina aprendió por CUALQUIER interfaz; con una placa en 192.0.2.x y el
    config apuntando a 192.168.1.0/24, el inventario se llenaba de equipos de
    otra red. Un inventario que dice haber escaneado un rango y trae cosas de
    otro no es ruido: es un inventario que miente."""
    equipos = [
        {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""},
        {"ip": "192.0.2.1", "mac": "aa:bb:cc:dd:ee:02", "fabricante": ""},
        {"ip": "10.8.0.1", "mac": "aa:bb:cc:dd:ee:03", "fabricante": ""},
    ]
    adentro = descubrimiento.dentro_del_rango(equipos, "192.168.1.0/24")
    assert [e["ip"] for e in adentro] == ["192.168.1.5"]


def test_el_filtro_del_rango_llega_hasta_descubrir(monkeypatch):
    monkeypatch.setattr(descubrimiento, "con_arp_scan",
                        lambda rango: ([], "no está arp-scan"))
    monkeypatch.setattr(descubrimiento, "_correr",
                        lambda *a, **k: type("R", (), {
                            "returncode": 0,
                            "stdout": ("192.168.1.5 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
                                       "192.0.2.1 dev eth1 lladdr aa:bb:cc:dd:ee:02 REACHABLE\n"),
                            "stderr": ""})())
    informe = descubrimiento.descubrir("192.168.1.0/24")
    assert [e["ip"] for e in informe["equipos"]] == ["192.168.1.5"]


# ---------------- el barrido propio: descubrir sin arp-scan (Windows)

def test_en_windows_no_se_manda_a_instalar_arp_scan(monkeypatch):
    """Decirle a alguien en Windows que corra `sudo apt install arp-scan` es
    mandarlo a un comando que no existe, en un gestor de paquetes que no
    tiene, con un permiso que Windows no usa. Se lo intenta, falla, y la
    conclusión es que el programa está roto."""
    monkeypatch.setattr(descubrimiento.platform, "system", lambda: "Windows")
    monkeypatch.setattr(descubrimiento, "hay_arp_scan", lambda: False)
    _equipos, error = descubrimiento.con_arp_scan("192.168.1.0/24")
    assert "no existe en Windows" in error
    assert "apt" not in error and "sudo" not in error


def test_en_linux_si_se_dice_como_instalarlo(monkeypatch):
    monkeypatch.setattr(descubrimiento.platform, "system", lambda: "Linux")
    monkeypatch.setattr(descubrimiento, "hay_arp_scan", lambda: False)
    _equipos, error = descubrimiento.con_arp_scan("192.168.1.0/24")
    assert "apt install arp-scan" in error


def test_el_barrido_toca_todas_las_direcciones_del_rango(monkeypatch):
    """El ping es el DISPARADOR, no la medición: para mandarle cualquier
    paquete a una IP de tu red, el sistema primero tiene que averiguar su MAC,
    y para eso manda una petición ARP. Un equipo con el firewall cerrado que
    descarta el ping igual contesta el ARP, porque si no no podría recibir
    nada de nadie."""
    tocadas = []
    monkeypatch.setattr(descubrimiento, "_tocar", lambda ip: tocadas.append(str(ip)))
    monkeypatch.setattr(descubrimiento, "con_tabla_arp", lambda rango=None: ([], ""))

    descubrimiento.con_barrido("192.168.1.0/30")
    assert tocadas == ["192.168.1.1", "192.168.1.2"]


def test_el_barrido_lee_la_tabla_despues_de_tocar(monkeypatch):
    """Al revés no serviría de nada: la tabla se lee llena porque el barrido
    la llenó."""
    orden = []
    monkeypatch.setattr(descubrimiento, "_tocar", lambda ip: orden.append("toco"))

    def tabla(rango=None):
        orden.append("leo")
        return [{"ip": "192.168.1.2", "mac": "aa:bb:cc:dd:ee:ff", "fabricante": ""}], ""

    monkeypatch.setattr(descubrimiento, "con_tabla_arp", tabla)
    equipos, error = descubrimiento.con_barrido("192.168.1.0/30")
    assert error == ""
    assert equipos and orden[-1] == "leo"


def test_el_barrido_se_niega_con_un_rango_enorme():
    """Un /16 son 65.534 direcciones: mucho tráfico y mucha espera. El prefijo
    mínimo del proyecto ya es /22, esto es el cinturón por si alguien lo baja."""
    equipos, error = descubrimiento.con_barrido("10.0.0.0/16")
    assert equipos == []
    assert "65,534" in error and "config.yaml" in error


def test_el_barrido_va_antes_que_la_tabla_pelada(monkeypatch):
    """En una PC de escritorio la tabla ARP sola suele traer el router y nada
    más. El barrido encuentra casi lo mismo que arp-scan."""
    monkeypatch.setattr(descubrimiento, "con_arp_scan",
                        lambda rango: ([], "arp-scan no existe en Windows"))
    monkeypatch.setattr(descubrimiento, "con_barrido",
                        lambda rango: ([{"ip": "192.168.1.7",
                                         "mac": "aa:bb:cc:dd:ee:ff",
                                         "fabricante": ""}], ""))
    informe = descubrimiento.descubrir("192.168.1.0/24")
    assert informe["ok"]
    assert informe["metodo"] == descubrimiento.METODO_BARRIDO
    assert len(informe["equipos"]) == 1


def test_el_barrido_igual_dice_que_no_es_arp_scan(monkeypatch):
    """Salió bien, y aun así el método cambia lo que significan los
    resultados: quien los mire tiene que saberlo."""
    monkeypatch.setattr(descubrimiento, "con_arp_scan",
                        lambda rango: ([], "arp-scan no existe en Windows"))
    monkeypatch.setattr(descubrimiento, "con_barrido", lambda rango: ([], ""))
    aviso = descubrimiento.descubrir("192.168.1.0/24")["aviso"]
    assert "barrido propio" in aviso
    assert "más lento" in aviso


def test_el_ping_es_de_un_solo_paquete(monkeypatch):
    """254 pings de cuatro paquetes cada uno es un minuto de espera y cuatro
    veces el tráfico, para el mismo resultado."""
    monkeypatch.setattr(descubrimiento.platform, "system", lambda: "Windows")
    assert descubrimiento.comando_de_ping("1.2.3.4") == [
        "ping", "-n", "1", "-w", "400", "1.2.3.4"]
    monkeypatch.setattr(descubrimiento.platform, "system", lambda: "Linux")
    assert descubrimiento.comando_de_ping("1.2.3.4")[:4] == [
        "ping", "-c", "1", "-W"]
