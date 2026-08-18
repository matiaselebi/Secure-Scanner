"""Las guardas del rango. Es el archivo de tests más importante del proyecto.

Escanear tu red es normal; escanear la de otro no lo es. Un dígito de más en
el config alcanza para pasar de una cosa a la otra, así que estos tests están
escritos como una lista de las formas de equivocarse, no de las de acertar.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from securescanner import red  # noqa: E402


# ------------------------------------------------------------ lo que sí

@pytest.mark.parametrize("texto", [
    "192.168.1.0/24",
    "192.168.4.0/22",
    "10.0.0.0/24",
    "172.16.5.0/24",
    "169.254.3.0/24",     # enlace local: cuando no hay DHCP
])
def test_las_redes_privadas_se_aceptan(texto):
    assert red.validar(texto)


def test_un_16_privado_igual_se_frena_por_tamano():
    """192.168.0.0/16 es privado y es lo que mucha gente escribe sin pensar,
    pero son 65.536 direcciones: con arp-scan eso tarda una eternidad. El
    tope lo frena y el mensaje dice cómo subirlo si de verdad hace falta."""
    with pytest.raises(red.RangoInvalido) as exc:
        red.validar("192.168.0.0/16")
    assert "tope" in str(exc.value)
    assert red.validar("192.168.0.0/16", prefijo_minimo=16)


def test_el_numero_se_formatea_sin_romper_la_frase():
    """El bug que este proyecto ya tuvo dos veces: hacer el reemplazo de la
    coma sobre el texto completo convierte también las comas de la oración en
    puntos, y queda "si lo necesitás. subí el tope"."""
    with pytest.raises(red.RangoInvalido) as exc:
        red.validar("10.0.0.0/8")
    mensaje = str(exc.value)
    assert "16.777.216" in mensaje
    assert "necesitás, subí" in mensaje


def test_una_ip_suelta_vale_como_red_de_una():
    """`192.168.1.50` sin prefijo es un /32. Sirve para revisar un solo equipo."""
    assert red.validar("192.168.1.50").num_addresses == 1


# ------------------------------------------------------------ lo que no

@pytest.mark.parametrize("texto", [
    "8.8.8.0/24",          # Google
    "1.1.1.0/24",          # Cloudflare
    "0.0.0.0/0",           # internet entero
    "200.40.0.0/16",       # un rango de Uruguay, para el caso de un typo real
    "172.32.0.0/16",       # JUSTO afuera del bloque privado 172.16/12
])
def test_las_redes_que_no_son_tuyas_se_rechazan(texto):
    with pytest.raises(red.RangoInvalido) as exc:
        red.validar(texto)
    assert "privada" in str(exc.value)


def test_el_borde_del_bloque_172_esta_bien_puesto():
    """172.16/12 va de 172.16 a 172.31. El 172.32 ya es de internet, y es el
    error más fácil de cometer de los tres bloques privados."""
    assert red.es_valido("172.31.255.0/24")
    assert not red.es_valido("172.32.0.0/24")


def test_un_rango_gigante_se_rechaza_aunque_sea_privado():
    """10.0.0.0/8 son 16 millones de direcciones. Es privado, sí, pero no es
    una red doméstica: es otra cosa."""
    with pytest.raises(red.RangoInvalido) as exc:
        red.validar("10.0.0.0/8")
    assert "tope" in str(exc.value)


def test_el_tope_se_puede_subir_pero_a_conciencia():
    """No se prohíbe: se hace explícito. Quien lo suba sabe lo que hace."""
    assert red.validar("10.0.0.0/8", prefijo_minimo=8)


def test_un_rango_vacio_no_se_interpreta_como_todo():
    """El peor error posible sería que "" significara "escaneá todo"."""
    with pytest.raises(red.RangoInvalido):
        red.validar("")


def test_texto_basura_se_rechaza_con_el_motivo():
    with pytest.raises(red.RangoInvalido) as exc:
        red.validar("la red de casa")
    assert "no es una red válida" in str(exc.value)


def test_no_se_corrige_ni_se_recorta_un_rango_malo():
    """Si se aceptara 8.8.8.0/24 recortándolo a algo privado, el config diría
    una cosa y la herramienta haría otra. Se rechaza y listo."""
    with pytest.raises(red.RangoInvalido):
        red.validar("8.8.8.0/24")


# -------------------------------------------------- la autodetección

def test_lo_autodetectado_pasa_por_el_mismo_filtro(monkeypatch):
    """El autodetectado NO es una excepción al filtro. Una notebook con una IP
    pública en una interfaz (un VPS, la red de la facultad) traería un rango
    público, y tiene que rechazarse igual que si lo hubieras escrito."""
    salida = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0  inet 200.40.30.10/24 scope global eth0\n"
        "3: wlan0 inet 192.168.1.34/24 scope global wlan0\n"
    )
    monkeypatch.setattr(red.subprocess, "run",
                        lambda *a, **k: type("R", (), {"returncode": 0,
                                                       "stdout": salida})())
    redes = [str(r) for r in red.redes_locales()]
    assert "192.168.1.0/24" in redes
    assert not any(r.startswith("200.40") for r in redes)


def test_si_no_hay_ninguna_red_privada_se_dice_que_hacer(monkeypatch):
    monkeypatch.setattr(red, "redes_locales", lambda: [])
    with pytest.raises(red.RangoInvalido) as exc:
        red.elegir_rango("")
    assert "config.yaml" in str(exc.value)


def test_el_config_le_gana_a_la_autodeteccion(monkeypatch):
    monkeypatch.setattr(red, "redes_locales",
                        lambda: [red.ipaddress.ip_network("10.1.0.0/24")])
    elegida, de_donde = red.elegir_rango("192.168.5.0/24")
    assert str(elegida) == "192.168.5.0/24"
    assert de_donde == "el config"


def test_con_varias_interfaces_se_dice_cual_se_eligio(monkeypatch):
    """Quien tenga dos placas tiene que enterarse por el mensaje, no por los
    resultados."""
    monkeypatch.setattr(red, "redes_locales", lambda: [
        red.ipaddress.ip_network("192.168.1.0/24"),
        red.ipaddress.ip_network("10.8.0.0/24"),
    ])
    _, de_donde = red.elegir_rango("")
    assert "10.8.0.0/24" in de_donde


def test_la_ruta_predeterminada_gana_a_una_interfaz_virtual(monkeypatch):
    monkeypatch.setattr(red, "redes_locales", lambda: [
        red.ipaddress.ip_network("192.168.56.0/24"),  # VirtualBox aparece primero
        red.ipaddress.ip_network("192.168.0.0/24"),
    ])
    monkeypatch.setattr(red, "ip_de_salida", lambda: "192.168.0.5")
    elegida, de_donde = red.elegir_rango("")
    assert str(elegida) == "192.168.0.0/24"
    assert "ruta predeterminada" in de_donde


def test_sin_ruta_predeterminada_se_conserva_el_fallback(monkeypatch):
    monkeypatch.setattr(red, "redes_locales", lambda: [
        red.ipaddress.ip_network("10.10.0.0/24"),
        red.ipaddress.ip_network("192.168.1.0/24"),
    ])
    monkeypatch.setattr(red, "ip_de_salida", lambda: "")
    elegida, _ = red.elegir_rango("")
    assert str(elegida) == "10.10.0.0/24"


# ---------------- el bug de Windows: ipconfig no escribe /24

IPCONFIG_ES = """
Adaptador de LAN inalambrica Wi-Fi:

   Sufijo DNS especifico para la conexion. . : home
   Vinculo: direccion IPv6 local. . . . . . : fe80::1%14
   Direccion IPv4. . . . . . . . . . . . . . : 192.168.0.14
   Mascara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : 192.168.0.1

Adaptador de Ethernet vEthernet (WSL (Hyper-V firewall)):

   Direccion IPv4. . . . . . . . . . . . . . : 172.28.128.1
   Mascara de subred . . . . . . . . . . . . : 255.255.240.0
"""

IPCONFIG_EN = """
Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 10.0.0.23
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.0.0.1
"""


def test_se_leen_las_redes_de_ipconfig():
    """EL bug.

    Se buscaba el patrón de Linux (`inet 192.168.1.5/24`) también en la salida
    de `ipconfig`, y `ipconfig` no escribe eso: escribe la dirección y la
    máscara en dos líneas, en decimal. O sea que en Windows la autodetección
    devolvía SIEMPRE vacío, y Secure-Scanner se moría al arrancar con "no
    encontré ninguna red privada".
    """
    redes = red.redes_de_ipconfig(IPCONFIG_ES)
    assert str(redes[0]) == "192.168.0.0/24"


def test_el_patron_de_linux_no_encuentra_nada_en_ipconfig():
    """El test que fija el motivo del bug, para que no vuelva por el atajo de
    "unifiquemos los dos parseos en uno"."""
    assert red._CIDR.findall(IPCONFIG_ES) == []


def test_no_depende_del_idioma_del_sistema():
    """`ipconfig` traduce sus etiquetas ("Subnet Mask" / "Máscara de subred"),
    pero 255.255.255.0 se escribe igual en todos los idiomas. Por eso se
    emparejan por posición y por la FORMA del número, no por el texto."""
    assert str(red.redes_de_ipconfig(IPCONFIG_EN)[0]) == "10.0.0.0/24"


def test_la_puerta_de_enlace_no_se_confunde_con_una_interfaz():
    """Viene después de la máscara y también es una IP. Si se emparejara con
    la máscara siguiente, saldría una red de más por cada adaptador."""
    assert len(red.redes_de_ipconfig(IPCONFIG_EN)) == 1


def test_se_ven_todos_los_adaptadores_y_no_solo_el_primero():
    """En una Windows real hay Wi-Fi, Ethernet, WSL y Hyper-V. Verlos todos es
    lo que permite después elegir bien; ver uno solo es elegir a ciegas."""
    assert len(red.redes_de_ipconfig(IPCONFIG_ES)) == 2


def test_una_mascara_con_huecos_no_es_una_mascara():
    """255.0.255.0 no existe como máscara. Aceptarla armaría una red que no
    es la de nadie."""
    assert not red._parece_mascara("255.0.255.0")
    assert red._parece_mascara("255.255.240.0")


def test_una_salida_vacia_no_rompe_nada():
    assert red.redes_de_ipconfig("") == []
    assert red.redes_de_ipconfig(None) == []
