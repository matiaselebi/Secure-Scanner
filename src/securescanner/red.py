"""Qué rango se puede escanear. Esta es la pieza más importante del proyecto.

POR QUÉ ESTO VA PRIMERO Y NO EL ESCANEO

Porque escanear tu propia red es normal y escanear la de otro no lo es. Un
error de un dígito en el config (`192.168.1.0/24` contra `192.168.1.0/4`) o un
autodetectado mal hecho convierten a esta herramienta en algo que golpea
direcciones que no son tuyas. No hace falta mala intención: alcanza con un
typo y una herramienta que obedece sin preguntar.

Así que el rango pasa por tres filtros ANTES de que nada mande un solo
paquete, y los tres están fijados con tests:

**1. Tiene que ser una red privada.** Las de la RFC 1918 (10/8, 172.16/12,
192.168/16), las de enlace local y las de loopback. Cualquier cosa que salga
de ahí se rechaza con el motivo, no se recorta ni se corrige.

**2. Tiene que ser chica.** Un /8 son dieciséis millones de direcciones: no es
un escaneo de red doméstica, es otra cosa. El tope está en el config y por
defecto es /22 (unas mil direcciones), que ya es más grande que cualquier casa.

**3. Si se autodetecta, se valida igual.** El autodetectado sale de las
interfaces de la máquina, así que en teoría siempre da algo privado. En
teoría. Si la máquina tiene una IP pública en una interfaz (un VPS, una
notebook con una IP de la facultad), el autodetectado la traería y este módulo
la rechaza igual. Nada entra sin pasar por el mismo filtro.

LO QUE ESTE MÓDULO NO HACE

No decide si escanear está bien. Eso lo decide quien lo configura, y es su
responsabilidad. Lo que hace es que sea imposible escanear algo que
claramente no es una red doméstica **sin darse cuenta**.
"""

import ipaddress
import re
import socket
import subprocess

# Prefijo más chico que se acepta: /22 son 1024 direcciones. Un /16 ya son
# 65.536, que con arp-scan tarda muchísimo y no es una red de casa.
PREFIJO_MINIMO_POR_DEFECTO = 22

# Rangos que sí se pueden escanear. Se listan explícitos en vez de confiar
# solo en `is_private` porque `is_private` incluye cosas raras (0.0.0.0/8, las
# reservadas para documentación) que no son redes de nadie.
PERMITIDOS = tuple(ipaddress.ip_network(r) for r in (
    "10.0.0.0/8",        # RFC 1918
    "172.16.0.0/12",     # RFC 1918
    "192.168.0.0/16",    # RFC 1918
    "169.254.0.0/16",    # enlace local (cuando no hay DHCP)
    "127.0.0.0/8",       # loopback: inútil pero inofensivo
    "fc00::/7",          # IPv6 único local
    "fe80::/10",         # IPv6 enlace local
))


class RangoInvalido(ValueError):
    """El rango no se puede escanear. El mensaje dice por qué."""


def validar(texto: str, prefijo_minimo: int = PREFIJO_MINIMO_POR_DEFECTO):
    """Devuelve la red si se puede escanear, o levanta `RangoInvalido`.

    Levanta en vez de devolver None a propósito: un rango inválido no es un
    caso que se pueda seguir de largo. Que el programa se niegue a arrancar es
    exactamente lo que tiene que pasar.
    """
    texto = (texto or "").strip()
    if not texto:
        raise RangoInvalido("no hay ningún rango configurado")
    try:
        red = ipaddress.ip_network(texto, strict=False)
    except ValueError as exc:
        raise RangoInvalido(f"«{texto}» no es una red válida: {exc}") from exc

    if not any(_contenida(red, permitida) for permitida in PERMITIDOS):
        raise RangoInvalido(
            f"«{red}» no es una red privada. Esta herramienta solo escanea "
            "redes privadas (10.x, 172.16-31.x, 192.168.x). Escanear una red "
            "que no es tuya no es lo mismo que escanear la tuya."
        )

    if red.prefixlen < prefijo_minimo:
        raise RangoInvalido(
            f"«{red}» tiene {miles(red.num_addresses)} direcciones y el tope "
            f"está en /{prefijo_minimo}. Un rango así no es una red doméstica; "
            f"si de verdad lo necesitás, subí `red.prefijo_minimo` en el "
            f"config a conciencia."
        )
    return red


def miles(n) -> str:
    """12345 -> "12.345". Solo el número, nunca la frase entera.

    Existe por un bug que este proyecto ya tuvo dos veces: hacer
    `f"...{n:,}...".replace(",", ".")` sobre el texto completo convierte
    también las comas de la oración en puntos, y queda "si lo necesitás. subí
    el tope". Se ve raro y nadie entiende por qué. El reemplazo va sobre el
    número y nada más.
    """
    return f"{int(n):,}".replace(",", ".")


def es_valido(texto: str, prefijo_minimo: int = PREFIJO_MINIMO_POR_DEFECTO) -> bool:
    try:
        validar(texto, prefijo_minimo)
        return True
    except RangoInvalido:
        return False


def _contenida(red, permitida) -> bool:
    """¿`red` está adentro de `permitida`? Solo compara familias iguales."""
    if red.version != permitida.version:
        return False
    return red.subnet_of(permitida)


# ------------------------------------------------------------ autodetección

# El formato de `ip -o addr` en Linux:  inet 192.168.1.5/24 brd ...
_CIDR = re.compile(r"inet6?\s+([0-9a-fA-F:.]+)/(\d+)")

# Una IPv4 suelta, para la salida de `ipconfig`.
_IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def _parece_mascara(direccion: str) -> bool:
    """¿Es una máscara de subred y no una dirección?

    Se mira la forma del número y no el texto de la línea, y ese es todo el
    truco: `ipconfig` traduce sus etiquetas ("Subnet Mask" / "Máscara de
    subred" / "Masque de sous-réseau"), pero 255.255.255.0 se escribe igual en
    todos los idiomas.
    """
    try:
        octetos = [int(x) for x in direccion.split(".")]
    except ValueError:
        return False
    if len(octetos) != 4 or octetos[0] != 255:
        return False
    # Una máscara válida es unos seguidos de ceros, sin huecos.
    bits = "".join(f"{o:08b}" for o in octetos)
    return "01" not in bits


def _prefijo_de(mascara: str) -> int:
    return sum(bin(int(o)).count("1") for o in mascara.split("."))


def redes_de_ipconfig(salida: str) -> list:
    """Las redes que salen de la salida de `ipconfig` (Windows).

    ESTE ES EL BUG QUE ESTA FUNCIÓN VIENE A ARREGLAR.

    Antes se buscaba el patrón de Linux (`inet 192.168.1.5/24`) también en la
    salida de `ipconfig`, y `ipconfig` NO escribe eso: escribe la dirección y
    la máscara en dos líneas separadas, en decimal y con la etiqueta traducida
    al idioma del sistema. O sea que en Windows la autodetección devolvía
    SIEMPRE una lista vacía, Secure-Scanner no encontraba ningún rango y se
    moría al arrancar con "no encontré ninguna red privada". Con un rango
    escrito a mano andaba, así que el problema solo aparecía en la instalación
    recién hecha, que es la peor forma de fallar.

    Se emparejan por posición y no por etiqueta: cada dirección se queda con la
    máscara que viene DESPUÉS de ella, que es como las escribe `ipconfig`. Así
    no hay que conocer el idioma del sistema.
    """
    redes, pendiente = [], None
    for linea in (salida or "").splitlines():
        encontradas = _IPV4.findall(linea)
        if not encontradas:
            continue
        for direccion in encontradas:
            if _parece_mascara(direccion):
                if pendiente is None:
                    continue
                try:
                    red = ipaddress.ip_network(
                        f"{pendiente}/{_prefijo_de(direccion)}", strict=False)
                except ValueError:
                    pendiente = None
                    continue
                if red not in redes:
                    redes.append(red)
                # Consumida: la puerta de enlace que viene abajo no se
                # empareja con nada.
                pendiente = None
            else:
                pendiente = direccion
    return redes


def redes_locales() -> list:
    """Las redes de las interfaces de esta máquina, ya filtradas.

    Se usa `ip -o addr` en Linux y `ipconfig` en Windows, y cada uno se parsea
    con lo suyo: escriben cosas distintas y durante un tiempo se les aplicó el
    mismo patrón, que solo funcionaba para uno de los dos.

    Lo que salga de ahí pasa por `validar` igual que si lo hubieras escrito a
    mano: el autodetectado no es una excepción al filtro, es otro camino hacia
    él.
    """
    crudas = []
    for argv, parseador in ((["ip", "-o", "addr"], None),
                            (["ipconfig"], redes_de_ipconfig)):
        try:
            resultado = subprocess.run(argv, capture_output=True, text=True,
                                       timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if resultado.returncode != 0 or not resultado.stdout:
            continue
        if parseador is None:
            for direccion, prefijo in _CIDR.findall(resultado.stdout):
                try:
                    crudas.append(ipaddress.ip_network(
                        f"{direccion}/{prefijo}", strict=False))
                except ValueError:
                    continue
        else:
            crudas.extend(parseador(resultado.stdout))
        break

    redes = []
    for red in crudas:
        if red.version != 4:
            # IPv6 se saltea por ahora: arp-scan es de IPv4, y el
            # descubrimiento de IPv6 se hace de otra forma (NDP). Decirlo
            # es mejor que dar una lista incompleta sin avisar.
            continue
        if es_valido(str(red)) and red not in redes:
            redes.append(red)
    return redes


def ip_de_salida() -> str:
    """La IPv4 que el sistema usaría para salir por su ruta predeterminada.

    ``connect`` sobre UDP solo consulta la tabla de rutas: no necesita que el
    destino exista ni envía un paquete. Es más confiable que elegir la primera
    interfaz, que en Windows suele ser VirtualBox, WSL o una VPN.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))  # TEST-NET-1: reservado para documentación
        return str(sock.getsockname()[0])
    except OSError:
        return ""
    finally:
        sock.close()


def elegir_rango(configurado: str, prefijo_minimo: int = PREFIJO_MINIMO_POR_DEFECTO):
    """El rango a escanear: el del config, o el detectado si está vacío.

    Devuelve (red, de_donde_salio). Levanta `RangoInvalido` si no hay ninguno
    válido, porque arrancar sin saber qué escanear no es un estado válido.
    """
    if (configurado or "").strip():
        return validar(configurado, prefijo_minimo), "el config"

    candidatas = redes_locales()
    if not candidatas:
        raise RangoInvalido(
            "no encontré ninguna red privada en las interfaces de esta "
            "máquina. Poné el rango a mano en config/config.yaml, por "
            "ejemplo:  red.rango: \"192.168.1.0/24\""
        )
    # La ruta predeterminada manda. En Windows `ipconfig` suele listar antes
    # VirtualBox, WSL o una VPN que el Wi-Fi real; elegir la primera deja al
    # scanner recorriendo una red virtual vacía.
    elegida = candidatas[0]
    salida = ip_de_salida()
    if salida:
        try:
            direccion = ipaddress.ip_address(salida)
            elegida = next((r for r in candidatas if direccion in r), elegida)
        except ValueError:
            pass

    return elegida, (
        "la ruta predeterminada de esta máquina"
        + (f" (había {len(candidatas)}: {', '.join(str(c) for c in candidatas)})"
           if len(candidatas) > 1 else "")
    )
