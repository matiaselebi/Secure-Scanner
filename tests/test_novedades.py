"""Fase 4: lo valioso es el cambio.

Hasta la fase 3 los cambios se calculaban y se imprimían: servían solo si
estabas mirando la consola en el momento justo. Acá se guardan, y lo que se
prueba es que la lista de "qué cambió" no se llene de ruido, porque una lista
donde el 90% es ruido no la mira nadie.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import escaneo  # noqa: E402
from securescanner import novedades as nov  # noqa: E402
from securescanner.config_loader import Config  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402


def informe(equipos, metodo="arp-scan"):
    return {"ok": True, "metodo": metodo, "equipos": equipos, "aviso": "",
            "rango": "192.168.1.0/24"}


def cfg_de(tmp_path):
    cfg = Config()
    cfg.red.rango = "192.168.1.0/24"
    cfg.red.resolver_nombres = False
    cfg.base.ruta = str(tmp_path / "inv.db")
    return cfg


# --------------------------------------------------------- la gravedad

def test_un_equipo_nuevo_con_mac_real_pesa_mas_que_uno_aleatorio():
    """En una casa con tres celulares, las MAC aleatorias son ruido de fondo
    permanente. Si pesaran igual, la lista sería inservible en una semana."""
    assert nov.gravedad_de(nov.EQUIPO_NUEVO, {"aleatoria": False}) == nov.MEDIA
    assert nov.gravedad_de(nov.EQUIPO_NUEVO, {"aleatoria": True}) == nov.BAJA


def test_un_puerto_nuevo_pesa_mas_que_un_cambio_de_version():
    """Un servicio que antes no escuchaba y ahora escucha es un cambio real.
    Un cambio de versión casi siempre es una actualización."""
    assert nov.ORDEN[nov.gravedad_de(nov.PUERTO_NUEVO, {})] < \
           nov.ORDEN[nov.gravedad_de(nov.VERSION_CAMBIADA, {})]


def test_un_cambio_de_ip_es_lo_que_menos_pesa():
    """Es el DHCP haciendo su trabajo. Está guardado para poder reconstruir
    después de quién era una dirección, no para mirarlo ahora."""
    assert nov.gravedad_de(nov.CAMBIO_DE_IP, {}) == nov.BAJA


def test_las_frases_se_entienden_sin_jerga():
    texto = nov.describir(nov.PUERTO_NUEVO, {
        "nombre": "impresora", "puerto": 9100, "protocolo": "tcp",
        "servicio": "jetdirect"})
    assert "impresora" in texto and "9100" in texto and "jetdirect" in texto


# ------------------------------------------------------- se guardan

def test_un_equipo_nuevo_queda_como_novedad(tmp_path):
    cfg = cfg_de(tmp_path)
    inv = Inventario(cfg.base.ruta)
    inv.registrar(informe([{"ip": "192.168.1.5", "mac": "3c:37:86:11:22:33",
                            "fabricante": "Netgear"}]), ahora=1000.0)
    inv.anotar_novedad(nov.EQUIPO_NUEVO, "3c:37:86:11:22:33",
                       {"ip": "192.168.1.5", "aleatoria": False}, ahora=1000.0)
    lista = inv.novedades()
    assert len(lista) == 1
    assert lista[0]["tipo"] == nov.EQUIPO_NUEVO
    assert lista[0]["gravedad"] == nov.MEDIA
    # Los datos van como JSON además de la frase: la frase es para leer y los
    # datos son para filtrar y para que los use otro programa.
    assert json.loads(lista[0]["datos"])["ip"] == "192.168.1.5"


def test_la_novedad_guarda_el_nombre_del_equipo(tmp_path):
    """Se busca al anotar y no al mostrar: si el equipo se borrara, la novedad
    seguiría diciendo de quién era. Un historial que depende de que la fila de
    al lado siga existiendo no es un historial."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:01",
                            "fabricante": ""}]), ahora=1000.0)
    inv.poner_alias("aa:bb:cc:dd:ee:01", "la impresora")
    inv.anotar_novedad(nov.PUERTO_NUEVO, "aa:bb:cc:dd:ee:01",
                       {"puerto": 9100}, ahora=1000.0)
    assert "la impresora" in inv.novedades()[0]["detalle"]


def test_marcar_visto_no_borra(tmp_path):
    """Sacar de "lo que hay para mirar" y borrar el historial son cosas muy
    distintas."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.anotar_novedad(nov.EQUIPO_NUEVO, "aa:bb:cc:dd:ee:01", {}, ahora=1000.0)
    assert inv.sin_ver() == 1
    inv.marcar_vistas()
    assert inv.sin_ver() == 0
    assert len(inv.novedades()) == 1              # sigue en el historial
    assert inv.novedades(solo_sin_ver=True) == []


# --------------------------------------------- la vuelta las genera sola

def test_una_vuelta_genera_las_novedades(tmp_path, monkeypatch):
    cfg = cfg_de(tmp_path)
    inv = Inventario(cfg.base.ruta)
    monkeypatch.setattr(escaneo.descubrimiento, "descubrir",
                        lambda rango, degradado=True: informe([
                            {"ip": "192.168.1.5", "mac": "3c:37:86:11:22:33",
                             "fabricante": "Netgear"}]))
    escaneo.una_vuelta(cfg, inv, ahora=1000.0)
    lista = inv.novedades(solo_sin_ver=True)
    assert [n["tipo"] for n in lista] == [nov.EQUIPO_NUEVO]


def test_la_segunda_vuelta_no_genera_nada(tmp_path, monkeypatch):
    """Si cada escaneo generara novedades, la lista sería inútil al segundo día."""
    cfg = cfg_de(tmp_path)
    inv = Inventario(cfg.base.ruta)
    equipos = [{"ip": "192.168.1.5", "mac": "3c:37:86:11:22:33", "fabricante": ""}]
    monkeypatch.setattr(escaneo.descubrimiento, "descubrir",
                        lambda rango, degradado=True: informe(equipos))
    escaneo.una_vuelta(cfg, inv, ahora=1000.0)
    inv.marcar_vistas()
    escaneo.una_vuelta(cfg, inv, ahora=2000.0)
    assert inv.novedades(solo_sin_ver=True) == []


# ----------------------------------------------------- puertos cerrados

def poblar(tmp_path, ahora=1000.0):
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.5", "mac": "3c:37:86:11:22:33",
                            "fabricante": ""}]), ahora=ahora)
    return inv


def test_un_puerto_que_se_cierra_se_detecta(tmp_path):
    """Tan interesante como uno que se abre: puede ser que apagaste algo, o
    que algo se apagó solo."""
    inv = poblar(tmp_path)
    inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 22, "protocolo": "tcp", "servicio": "ssh"},
        {"puerto": 80, "protocolo": "tcp", "servicio": "http"}], ahora=1000.0)
    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 80, "protocolo": "tcp", "servicio": "http"}], ahora=2000.0)
    assert [c["puerto"] for c in resultado["cerrados"]] == [22]


def test_un_puerto_cerrado_hace_meses_no_se_reporta_de_nuevo(tmp_path):
    """Se compara contra el escaneo ANTERIOR y no contra "todos los que alguna
    vez estuvieron". Si no, cada vuelta reportaría como recién cerrado todo lo
    que se cerró alguna vez en la historia."""
    inv = poblar(tmp_path)
    inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 22, "protocolo": "tcp", "servicio": "ssh"}], ahora=1000.0)
    inv.registrar_puertos("3c:37:86:11:22:33", [], ahora=2000.0)   # se cerró
    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [], ahora=3000.0)
    assert resultado["cerrados"] == []


def test_el_primer_escaneo_no_reporta_cierres(tmp_path):
    """Sin un escaneo anterior no hay con qué comparar, y no se inventa."""
    inv = poblar(tmp_path)
    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [], ahora=1000.0)
    assert resultado["cerrados"] == []


# ------------------------------------------------- equipos que se fueron

def test_solo_se_avisa_de_los_conocidos_que_desaparecen(tmp_path):
    """Que se vaya un celular de visita no es noticia; que se vaya tu NAS sí.
    Sin ese filtro esto sería una lista interminable."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([
        {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""},
        {"ip": "192.168.1.6", "mac": "aa:bb:cc:dd:ee:02", "fabricante": ""},
    ]), ahora=1000.0)
    inv.marcar_conocido("aa:bb:cc:dd:ee:01")

    idos = inv.revisar_desaparecidos(dias=7, ahora=1000.0 + 8 * 86400)

    assert [e["mac"] for e in idos] == ["aa:bb:cc:dd:ee:01"]


def test_no_se_avisa_dos_veces_por_el_mismo_equipo(tmp_path):
    """Un equipo que se fue hace un mes no puede generar una novedad por
    vuelta hasta que alguien lo borre."""
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar(informe([{"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:01",
                            "fabricante": ""}]), ahora=1000.0)
    inv.marcar_conocido("aa:bb:cc:dd:ee:01")
    ahora = 1000.0 + 8 * 86400
    assert len(inv.revisar_desaparecidos(dias=7, ahora=ahora)) == 1
    assert inv.revisar_desaparecidos(dias=7, ahora=ahora + 3600) == []


def test_si_el_equipo_vuelve_y_se_va_de_nuevo_se_avisa_otra_vez(tmp_path):
    """El aviso se compara contra la ÚLTIMA aparición, no contra "ya avisé
    alguna vez". Un equipo que vuelve y se va de nuevo es una novedad nueva."""
    inv = Inventario(str(tmp_path / "inv.db"))
    equipos = [{"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:01", "fabricante": ""}]
    inv.registrar(informe(equipos), ahora=1000.0)
    inv.marcar_conocido("aa:bb:cc:dd:ee:01")
    inv.revisar_desaparecidos(dias=7, ahora=1000.0 + 8 * 86400)

    volvio = 1000.0 + 10 * 86400
    inv.registrar(informe(equipos), ahora=volvio)
    assert len(inv.revisar_desaparecidos(dias=7, ahora=volvio + 8 * 86400)) == 1
