"""Fase 3: nmap para puertos y servicios.

Dos cosas se prueban con más cuidado que el resto. Una es que el comando de
nmap sea el que decimos que es: los flags son la diferencia entre un escaneo
educado y uno que cuelga la impresora de tu casa. La otra es que ningún
objetivo salga del rango validado, ni siquiera viniendo del inventario.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import escaneo, nmap  # noqa: E402
from securescanner.config_loader import Config  # noqa: E402
from securescanner.inventario import Inventario  # noqa: E402


XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <address addr="3C:37:86:11:22:33" addrtype="mac" vendor="Netgear"/>
    <ports>
      <port protocol="tcp" portid="53">
        <state state="open" reason="syn-ack"/>
        <service name="domain" product="dnsmasq" version="2.80"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="lighttpd" version="1.4.59"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="192.168.1.99" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


# ------------------------------------------------------------- el comando

def test_el_perfil_suave_es_realmente_suave():
    """Estos flags son la diferencia entre un escaneo educado y uno que cuelga
    la impresora. Si alguien los "mejora", este test lo frena."""
    argv = nmap.comando(["192.168.1.1"], "suave", con_root=True)
    assert argv[:4] == ["nmap", "-sS", "-n", "-oX"]
    assert "-T2" in argv                      # polite
    assert "--top-ports" in argv              # no los 65.535
    assert "--version-intensity" in argv
    assert argv[argv.index("--version-intensity") + 1] == "2"
    assert argv[-1] == "192.168.1.1"


def test_nunca_se_usan_los_flags_que_pueden_romper_algo():
    """-A y --script son la parte de nmap que de verdad tira cosas abajo. No
    están en ningún perfil y no se pueden habilitar desde el config."""
    for perfil in nmap.PERFILES:
        argv = nmap.comando(["192.168.1.1"], perfil)
        assert "-A" not in argv
        assert not any(a.startswith("--script") for a in argv)
        assert "-T5" not in argv and "-T4" not in argv


def test_sin_root_se_usa_connect_y_se_dice():
    """El escaneo SYN necesita paquetes crudos. Se pone explícito en vez de
    dejar que nmap adivine, para que el comando diga la verdad."""
    assert "-sT" in nmap.comando(["192.168.1.1"], con_root=False)
    assert "-sS" in nmap.comando(["192.168.1.1"], con_root=True)


def test_un_perfil_inventado_cae_al_suave():
    """Un typo en el config no puede convertirse en un escaneo agresivo, ni
    tampoco dejar de escanear."""
    argv = nmap.comando(["192.168.1.1"], "ultramega-agresivo")
    assert "-T2" in argv


def test_el_config_no_puede_inyectar_flags():
    """`perfil` elige un NOMBRE de una lista cerrada. Si esto aceptara texto
    libre, un config podría pedir `-A --script=vuln` y el programa no tendría
    forma de saber que le están pidiendo algo peligroso."""
    argv = nmap.comando(["192.168.1.1"], "-A --script=vuln")
    assert "--script=vuln" not in argv
    assert "-A" not in argv


# --------------------------------------------------------------- el XML

def test_se_leen_los_puertos_abiertos():
    equipos = nmap.parsear(XML)
    assert len(equipos) == 1               # el host caído no entra
    puertos = {p["puerto"]: p for p in equipos[0]["puertos"]}
    assert set(puertos) == {53, 80}        # el cerrado tampoco
    assert puertos[80]["producto"] == "lighttpd"
    assert puertos[80]["version"] == "1.4.59"


def test_la_mac_de_nmap_se_normaliza():
    assert nmap.parsear(XML)[0]["mac"] == "3c:37:86:11:22:33"


def test_un_xml_roto_no_rompe_nada():
    assert nmap.parsear("esto no es xml") == []
    assert nmap.parsear("") == []


def test_nmap_que_falla_no_lanza(monkeypatch):
    monkeypatch.setattr(nmap, "hay_nmap", lambda: True)
    monkeypatch.setattr(nmap.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("boom")))
    resultado = nmap.escanear(["192.168.1.1"])
    assert not resultado["ok"]
    assert "boom" in resultado["error"]


def test_sin_nmap_se_dice_como_instalarlo(monkeypatch):
    monkeypatch.setattr(nmap, "hay_nmap", lambda: False)
    monkeypatch.setattr(nmap.platform, "system", lambda: "Linux")
    resultado = nmap.escanear(["192.168.1.1"])
    assert not resultado["ok"]
    assert "apt install nmap" in resultado["error"]


def test_sin_nmap_en_windows_no_recomienda_apt(monkeypatch):
    monkeypatch.setattr(nmap, "hay_nmap", lambda: False)
    monkeypatch.setattr(nmap.platform, "system", lambda: "Windows")
    resultado = nmap.escanear(["192.168.1.1"])
    assert "Windows" in resultado["error"]
    assert "apt" not in resultado["error"]


def test_sin_objetivos_no_se_corre_nada(monkeypatch):
    def no_deberia(*_a, **_k):
        raise AssertionError("no tenía que correr nmap")

    monkeypatch.setattr(nmap.subprocess, "run", no_deberia)
    assert nmap.escanear([])["ok"]


# -------------------------------------------------- la guarda del rango

def test_un_objetivo_fuera_del_rango_no_se_escanea():
    """Defensa en profundidad: los objetivos ya salen de un inventario que
    salió de un rango validado, pero se comprueba igual. Si mañana algo mete
    una IP por otro camino, no se convierte sola en un objetivo de nmap."""
    adentro, afuera = nmap.objetivos_validos(
        ["192.168.1.5", "8.8.8.8", "10.0.0.1"], "192.168.1.0/24")
    assert adentro == ["192.168.1.5"]
    assert set(afuera) == {"8.8.8.8", "10.0.0.1"}


def test_con_un_rango_ilegible_no_se_escanea_nada():
    """Ante la duda, nada. Es la única respuesta segura."""
    adentro, afuera = nmap.objetivos_validos(["192.168.1.5"], "cualquier cosa")
    assert adentro == []
    assert afuera == ["192.168.1.5"]


# ------------------------------------------------------- el inventario

def poblar(tmp_path, ahora=1000.0):
    inv = Inventario(str(tmp_path / "inv.db"))
    inv.registrar({"ok": True, "metodo": "arp-scan", "rango": "192.168.1.0/24",
                   "aviso": "", "equipos": [
                       {"ip": "192.168.1.1", "mac": "3c:37:86:11:22:33",
                        "fabricante": "Netgear"}]}, ahora=ahora)
    return inv


def test_los_puertos_nuevos_se_marcan(tmp_path):
    inv = poblar(tmp_path)
    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 53, "protocolo": "tcp", "servicio": "domain",
         "producto": "dnsmasq", "version": "2.80"}], ahora=1000.0)
    assert len(resultado["nuevos"]) == 1

    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 53, "protocolo": "tcp", "servicio": "domain",
         "producto": "dnsmasq", "version": "2.80"}], ahora=2000.0)
    assert resultado["nuevos"] == []


def test_un_cambio_de_version_se_detecta(tmp_path):
    """Puede ser una actualización, o puede ser que alguien puso otra cosa
    escuchando en ese puerto. Las dos hay que verlas."""
    inv = poblar(tmp_path)
    inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 80, "protocolo": "tcp", "servicio": "http",
         "producto": "lighttpd", "version": "1.4.59"}], ahora=1000.0)
    resultado = inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 80, "protocolo": "tcp", "servicio": "http",
         "producto": "nginx", "version": "1.24"}], ahora=2000.0)
    assert resultado["cambiados"] == [
        {"puerto": 80, "antes": "lighttpd 1.4.59", "ahora": "nginx 1.24"}]


def test_un_puerto_que_se_cierra_no_se_borra(tmp_path):
    """Que estuvo abierto tres meses y se cerró ayer es un dato. Borrarlo lo
    perdería, y la fase 4 lo va a necesitar para decir "esto se cerró"."""
    inv = poblar(tmp_path)
    inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 22, "protocolo": "tcp", "servicio": "ssh"}], ahora=1000.0)
    inv.registrar_puertos("3c:37:86:11:22:33", [], ahora=2000.0)
    puertos = inv.puertos_de("3c:37:86:11:22:33")
    assert len(puertos) == 1
    assert puertos[0]["ultima_vez"] == 1000.0    # quedó con su fecha vieja


def test_los_puertos_sobreviven_a_un_cambio_de_ip(tmp_path):
    """Van por MAC. Si fueran por IP, un equipo que cambia de dirección
    perdería sus puertos y todos aparecerían como recién abiertos: justo el
    falso positivo que arruinaría la fase 4."""
    inv = poblar(tmp_path)
    inv.registrar_puertos("3c:37:86:11:22:33", [
        {"puerto": 80, "protocolo": "tcp", "servicio": "http"}], ahora=1000.0)
    inv.registrar({"ok": True, "metodo": "arp-scan", "rango": "x", "aviso": "",
                   "equipos": [{"ip": "192.168.1.77",
                                "mac": "3c:37:86:11:22:33", "fabricante": ""}]},
                  ahora=2000.0)
    assert len(inv.puertos_de("3c:37:86:11:22:33")) == 1


def test_le_toca_al_que_hace_mas_que_no_se_escanea(tmp_path):
    """Sin esto, una tanda de cinco equipos escanearía siempre a los mismos."""
    inv = poblar(tmp_path, ahora=10_000.0)
    candidatos = inv.por_escanear_puertos(5, vistos_desde=0, cada_horas=24,
                                          ahora=10_000.0)
    assert [c["mac"] for c in candidatos] == ["3c:37:86:11:22:33"]

    inv.registrar_puertos("3c:37:86:11:22:33", [], ahora=10_000.0)
    # Recién escaneado: no le toca de nuevo hasta dentro de 24 h.
    assert inv.por_escanear_puertos(5, vistos_desde=0, cada_horas=24,
                                    ahora=10_000.0) == []
    assert inv.por_escanear_puertos(5, vistos_desde=0, cada_horas=24,
                                    ahora=10_000.0 + 25 * 3600)


def test_no_se_escanea_a_un_equipo_que_no_esta_en_la_red(tmp_path):
    """Mirarle los puertos a uno apagado es esperar el timeout de nmap contra
    una IP muerta, cinco veces por vuelta."""
    inv = poblar(tmp_path, ahora=1000.0)
    # Visto hace mucho: queda afuera de la ventana de actividad.
    assert inv.por_escanear_puertos(5, vistos_desde=900_000, cada_horas=24,
                                    ahora=1_000_000.0) == []


def test_queda_constancia_aunque_falle(tmp_path):
    """"Ningún equipo tiene puertos abiertos" y "nmap no está instalado hace
    tres semanas" no pueden verse igual."""
    inv = poblar(tmp_path)
    inv.anotar_escaneo_de_puertos(5, 0, "suave", "", "no está nmap", ahora=1000.0)
    ultimo = inv.ultimo_escaneo_de_puertos()
    assert ultimo["error"] == "no está nmap"


# --------------------------------------------------------- la vuelta entera

def cfg_de_prueba(tmp_path):
    cfg = Config()
    cfg.red.rango = "192.168.1.0/24"
    cfg.base.ruta = str(tmp_path / "inv.db")
    return cfg


def test_una_vuelta_de_puertos_completa(tmp_path, monkeypatch):
    cfg = cfg_de_prueba(tmp_path)
    inv = poblar(tmp_path, ahora=10_000.0)
    monkeypatch.setattr(escaneo.nmap, "escanear",
                        lambda objetivos, perfil, con_root: {
                            "ok": True, "error": "", "tipo": "connect (sin root)",
                            "equipos": nmap.parsear(XML)})
    resultado = escaneo.vuelta_de_puertos(cfg, inv, ahora=10_000.0)
    assert resultado["ok"]
    assert len(resultado["nuevos"]) == 2
    assert len(inv.puertos_de("3c:37:86:11:22:33")) == 2


def test_apagado_no_corre_nmap(tmp_path, monkeypatch):
    cfg = cfg_de_prueba(tmp_path)
    cfg.puertos.habilitado = False
    inv = poblar(tmp_path)

    def no_deberia(*_a, **_k):
        raise AssertionError("no tenía que escanear")

    monkeypatch.setattr(escaneo.nmap, "escanear", no_deberia)
    assert escaneo.vuelta_de_puertos(cfg, inv)["salteado"]


def test_con_rango_invalido_no_se_escanea_ni_un_puerto(tmp_path, monkeypatch):
    cfg = cfg_de_prueba(tmp_path)
    cfg.red.rango = "8.8.8.0/24"
    inv = poblar(tmp_path)

    def no_deberia(*_a, **_k):
        raise AssertionError("no tenía que escanear")

    monkeypatch.setattr(escaneo.nmap, "escanear", no_deberia)
    resultado = escaneo.vuelta_de_puertos(cfg, inv)
    assert not resultado["ok"]
    assert "privada" in resultado["detalle"]


def test_un_equipo_nunca_escaneado_siempre_es_elegible(tmp_path):
    """Apareció escribiendo los tests. La condición era
    `ultimo_escaneo_puertos < ahora - horas*3600`, y con 0 como "nunca" eso
    depende de cuánto vale el reloj: con un `ahora` chico el límite queda
    negativo y los equipos nuevos no entran nunca a la cola."""
    inv = poblar(tmp_path, ahora=10.0)
    candidatos = inv.por_escanear_puertos(5, vistos_desde=0, cada_horas=24,
                                          ahora=10.0)
    assert [c["mac"] for c in candidatos] == ["3c:37:86:11:22:33"]


def test_el_tiempo_de_espera_crece_con_los_objetivos():
    """Medido, no estimado: con -T2 nmap tarda ~0,4 s por puerto, así que los
    mil puertos del perfil suave son casi SIETE MINUTOS por equipo. La primera
    versión tenía un techo fijo de 900 s y habría cortado una tanda de cinco
    por la mitad en producción. Ningún test unitario lo habría visto: solo
    aparece con equipos de verdad y el reloj corriendo."""
    uno = nmap.tiempo_para(1)
    cinco = nmap.tiempo_para(5)
    assert uno >= 7 * 60          # alcanza para un equipo con mil puertos
    assert cinco >= 5 * 7 * 60    # y para cinco
    assert cinco > uno


def test_el_corte_por_tiempo_dice_como_arreglarlo(monkeypatch):
    monkeypatch.setattr(nmap, "hay_nmap", lambda: True)

    def tarda_demasiado(*_a, **_k):
        raise nmap.subprocess.TimeoutExpired(cmd="nmap", timeout=10)

    monkeypatch.setattr(nmap.subprocess, "run", tarda_demasiado)
    resultado = nmap.escanear(["192.168.1.1", "192.168.1.2"])
    assert not resultado["ok"]
    assert "equipos_por_vuelta" in resultado["error"]
    assert "solo_puertos" in resultado["error"]
