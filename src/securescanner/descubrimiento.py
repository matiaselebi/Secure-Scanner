"""Fase 1: quién está conectado. Solo IP y MAC, nada más.

POR QUÉ arp-scan Y NO UN PING A CADA IP

Porque ARP no se puede esconder. Un equipo puede tener el firewall cerrado y
no contestar un ping, pero si está en la red **tiene** que contestar ARP: es
como se entrega cualquier paquete dentro de una LAN. Un barrido de pings deja
afuera justo a los equipos más cerrados, que suelen ser los que más importa
ver.

La contra es que ARP no cruza routers: esto ve tu red y nada más. Para este
proyecto eso no es una limitación, es el alcance.

POR QUÉ HAY UN MODO DEGRADADO, Y POR QUÉ NO SE DISFRAZA

`arp-scan` necesita permisos de root (manda paquetes crudos) y puede no estar
instalado. En vez de fallar, se lee la tabla ARP del sistema, que es lo que la
máquina ya aprendió sola de hablar con sus vecinos.

**No es lo mismo y por eso se dice cuál se usó.** La tabla ARP solo tiene
equipos con los que esta máquina habló hace poco: un equipo prendido y
callado no aparece. Presentar las dos cosas como "escaneo de red" sería
mentir por omisión, y de la peor manera: el inventario diría que hay cuatro
equipos cuando hay nueve.

Cada resultado lleva su `metodo`, y el panel lo muestra.

LO QUE ESTA FASE NO HACE

No mira puertos, no toca nada, no manda un solo paquete a un servicio. Ver qué
hay conectado y ver qué corre en cada cosa son dos permisos distintos y dos
fases distintas. Nmap viene en la fase 3.
"""

import ipaddress
import platform
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

ARP_SCAN = "arp-scan"

# En Windows, cada subprocess abre una ventanita de consola. Con un barrido de
# 254 direcciones eso son 254 ventanas parpadeando en la cara.
_SIN_VENTANA = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0

# Cuánto se espera un escaneo completo. Un /24 con arp-scan tarda segundos;
# el techo alto es para redes lentas o con muchos equipos dormidos.
TIEMPO_ESPERA = 180

METODO_ARP_SCAN = "arp-scan"
METODO_BARRIDO = "barrido propio"
METODO_TABLA = "tabla ARP del sistema"

# Cuántas direcciones se tocan a la vez en el barrido. 64 hilos hacen un /24 en
# unos segundos y no saturan una red hogareña.
HILOS_DEL_BARRIDO = 64

# Cuánto se espera cada respuesta, en milisegundos. Corto a propósito: no
# interesa que conteste, interesa que el sistema haya resuelto su MAC.
ESPERA_POR_HOST_MS = 400

# Tope de direcciones del barrido. El prefijo mínimo del proyecto ya es /22
# (1022 hosts), así que esto es un cinturón por si alguien lo baja.
MAXIMO_DEL_BARRIDO = 1024

# arp-scan imprime: IP <tab> MAC <tab> fabricante
_LINEA_ARP_SCAN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*(.*)$")

# `ip neigh`: 192.168.1.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
_LINEA_IP_NEIGH = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+.*lladdr\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\w+)")

# `arp -a` de Windows: 192.168.1.1    00-11-22-33-44-55   dinamico
_LINEA_ARP_A = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)")

# Entradas de la tabla que no son equipos: multicast y difusión.
MAC_DIFUSION = "ff:ff:ff:ff:ff:ff"


def normalizar_mac(mac: str) -> str:
    """Siempre en minúsculas y con dos puntos.

    Windows usa guiones y Linux dos puntos, y la MAC es la CLAVE del
    inventario: si no se normaliza, el mismo equipo entra dos veces y el panel
    muestra el doble de dispositivos de los que hay.
    """
    limpia = (mac or "").strip().lower().replace("-", ":")
    partes = [p.zfill(2) for p in limpia.split(":") if p]
    return ":".join(partes) if len(partes) == 6 else ""


def hay_arp_scan() -> bool:
    return shutil.which(ARP_SCAN) is not None


def _correr(argv, timeout=TIEMPO_ESPERA):
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, creationflags=_SIN_VENTANA)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(argv, 1, "", str(exc))


# ------------------------------------------------- el barrido, para Windows

def comando_de_ping(ip: str) -> list:
    """Un solo paquete, con poca espera. Windows y Linux escriben distinto."""
    if platform.system() == "Windows":
        return ["ping", "-n", "1", "-w", str(ESPERA_POR_HOST_MS), str(ip)]
    segundos = max(1, ESPERA_POR_HOST_MS // 1000)
    return ["ping", "-c", "1", "-W", str(segundos), str(ip)]


def _tocar(ip) -> None:
    _correr(comando_de_ping(str(ip)), timeout=5)


def con_barrido(rango) -> tuple[list, str]:
    """Descubrimiento sin `arp-scan`: tocar cada dirección y leer la tabla ARP.

    POR QUÉ EXISTE ESTO, SI YA ESTABA EL MODO DEGRADADO

    Porque `arp-scan` no existe en Windows y el modo degradado ahí es casi
    inútil: la tabla ARP solo tiene los equipos con los que esta máquina habló
    hace poco, que en una PC de escritorio suele ser el router y nada más. El
    panel decía "instalá arp-scan (sudo apt install arp-scan)", que en Windows
    no se puede seguir: no hay apt, no hay sudo, y no hay arp-scan.

    EL TRUCO, Y POR QUÉ FUNCIONA AUNQUE EL EQUIPO IGNORE EL PING

    No importa si contesta. Para mandarle CUALQUIER paquete a una IP de tu
    misma red, el sistema operativo primero tiene que averiguar su MAC, y para
    eso manda una petición ARP. Un equipo con el firewall cerrado que descarta
    el ping igual contesta el ARP, porque si no contestara no podría recibir
    nada de nadie.

    Entonces el ping es el DISPARADOR, no la medición: se toca cada dirección
    para forzar la resolución, y después se lee la tabla ARP, que quedó llena.

    QUÉ LO HACE PEOR QUE arp-scan, PARA NO VENDERLO COMO IGUAL

    - Es más lento: son 254 procesos en vez de un solo barrido de paquetes.
    - Depende del stack del sistema, no manda ARP directo.
    - Un equipo que aparece justo después del barrido no queda en la tabla.

    Donde `arp-scan` esté, se usa `arp-scan`.
    """
    try:
        red = ipaddress.ip_network(str(rango), strict=False)
    except ValueError:
        return [], f"el rango {rango} no es válido"

    direcciones = list(red.hosts())
    if not direcciones:
        return [], f"el rango {rango} no tiene direcciones para recorrer"
    if len(direcciones) > MAXIMO_DEL_BARRIDO:
        return [], (f"el rango {rango} tiene {len(direcciones):,} direcciones y el "
                    f"barrido para en {MAXIMO_DEL_BARRIDO:,}: sería mucho tráfico "
                    "y mucha espera. Achicá el rango en config/config.yaml")

    with ThreadPoolExecutor(max_workers=HILOS_DEL_BARRIDO) as pool:
        list(pool.map(_tocar, direcciones))

    # Y recién ahora se lee la tabla, que quedó llena por el barrido.
    return con_tabla_arp(rango)


def parsear_arp_scan(salida: str) -> list:
    """De la salida de arp-scan a una lista de equipos.

    Se ignoran las líneas de encabezado y de resumen sin filtrarlas por texto:
    simplemente no matchean el patrón de IP + MAC. Filtrar por "Starting
    arp-scan" o "packets received" sería atarse a los textos de una versión.
    """
    equipos = {}
    for linea in (salida or "").splitlines():
        match = _LINEA_ARP_SCAN.match(linea)
        if not match:
            continue
        ip, mac, fabricante = match.groups()
        mac = normalizar_mac(mac)
        if not mac or mac == MAC_DIFUSION:
            continue
        fabricante = fabricante.strip()
        if fabricante.lower() in ("(unknown)", "unknown"):
            fabricante = ""
        # Una MAC puede aparecer con dos IP en el mismo escaneo (un equipo con
        # dos direcciones). Se queda la primera y no se duplica el equipo.
        equipos.setdefault(mac, {"ip": ip, "mac": mac, "fabricante": fabricante})
    return list(equipos.values())


def parsear_tabla(salida: str) -> list:
    """De `ip neigh` o `arp -a` a la misma forma. Sin fabricante.

    Se descartan las entradas incompletas o vencidas (`FAILED`,
    `INCOMPLETE`): son direcciones que la máquina preguntó y nadie contestó.
    Contarlas como equipos sería inventar dispositivos que no existen.
    """
    equipos = {}
    for linea in (salida or "").splitlines():
        match = _LINEA_IP_NEIGH.match(linea) or _LINEA_ARP_A.match(linea)
        if not match:
            continue
        ip, mac, estado = match.groups()
        if estado.upper() in ("FAILED", "INCOMPLETE"):
            continue
        mac = normalizar_mac(mac)
        if not mac or mac == MAC_DIFUSION or mac.startswith("01:00:5e"):
            continue  # difusión y multicast IPv4 no son equipos
        equipos.setdefault(mac, {"ip": ip, "mac": mac, "fabricante": ""})
    return list(equipos.values())


def con_arp_scan(rango) -> tuple[list, str]:
    """Un escaneo de verdad. Devuelve (equipos, error)."""
    if not hay_arp_scan():
        # El consejo depende del sistema. Decirle a alguien en Windows que
        # corra `sudo apt install arp-scan` es mandarlo a un comando que no
        # existe, en un gestor de paquetes que no tiene, con un permiso que
        # Windows no usa. Es peor que no decir nada: se lo intenta, falla, y
        # la conclusión es que el programa está roto.
        if platform.system() == "Windows":
            return [], f"{ARP_SCAN} no existe en Windows"
        return [], (f"no está {ARP_SCAN} instalado "
                    "(sudo apt install arp-scan)")
    resultado = _correr([ARP_SCAN, "--retry=2", "--timeout=500", str(rango)])
    salida = (resultado.stdout or "") + (resultado.stderr or "")
    if resultado.returncode != 0:
        bajo = salida.lower()
        if "permission" in bajo or "denied" in bajo or "root" in bajo:
            return [], (f"{ARP_SCAN} necesita permisos de root para mandar "
                        "paquetes crudos. Corré el escaneo con sudo, o dale la "
                        f"capacidad una vez:  sudo setcap cap_net_raw+ep $(which {ARP_SCAN})")
        primera = salida.strip().splitlines()
        return [], (primera[0] if primera else f"{ARP_SCAN} devolvió {resultado.returncode}")
    return parsear_arp_scan(salida), ""


def dentro_del_rango(equipos: list, rango) -> list:
    """Deja solo los equipos cuya IP cae adentro del rango pedido.

    Hace falta SOLO en el modo degradado, y apareció probándolo de verdad: la
    tabla ARP del sistema tiene todo lo que la máquina aprendió por CUALQUIER
    interfaz, no solo por la del rango configurado. En una máquina con una
    placa en 192.0.2.x y el config apuntando a 192.168.1.0/24, el inventario
    se llenaba de equipos de otra red.

    Eso no es solo ruido: es un inventario que dice haber escaneado un rango y
    trae cosas de otro. `arp-scan` no lo necesita porque él pregunta
    únicamente por las direcciones del rango que se le dio.
    """
    import ipaddress

    try:
        red = ipaddress.ip_network(str(rango), strict=False)
    except ValueError:
        return equipos
    adentro = []
    for equipo in equipos:
        try:
            if ipaddress.ip_address(equipo["ip"]) in red:
                adentro.append(equipo)
        except ValueError:
            continue
    return adentro


def con_tabla_arp(rango=None) -> tuple[list, str]:
    """El modo degradado: lo que la máquina ya sabe de sus vecinos."""
    argv = ["arp", "-a"] if platform.system() == "Windows" else ["ip", "neigh"]
    resultado = _correr(argv, timeout=20)
    if resultado.returncode != 0:
        # Última opción: `arp -a` también existe en muchos Linux.
        resultado = _correr(["arp", "-a"], timeout=20)
    if resultado.returncode != 0:
        return [], "no pude leer la tabla ARP del sistema"
    equipos = parsear_tabla(resultado.stdout or "")
    if rango is not None:
        equipos = dentro_del_rango(equipos, rango)
    return equipos, ""


def descubrir(rango, permitir_degradado: bool = True) -> dict:
    """Quién está conectado. Nunca lanza; devuelve un informe con el método.

    El `metodo` no es un detalle de implementación: es la diferencia entre
    "estos son los equipos de tu red" y "estos son los equipos con los que
    esta máquina habló hace poco". Quien lea el resultado tiene que poder
    distinguir las dos cosas.
    """
    equipos, error = con_arp_scan(rango)
    if not error:
        return {"ok": True, "metodo": METODO_ARP_SCAN, "equipos": equipos,
                "aviso": "", "rango": str(rango)}

    if not permitir_degradado:
        return {"ok": False, "metodo": METODO_ARP_SCAN, "equipos": [],
                "aviso": error, "rango": str(rango)}

    # Segundo intento: el barrido propio. Va ANTES de la tabla ARP pelada
    # porque encuentra lo mismo que arp-scan en la práctica, y la tabla sola
    # en una PC de escritorio suele traer el router y nada más.
    equipos, error_barrido = con_barrido(rango)
    if not error_barrido:
        return {
            "ok": True, "metodo": METODO_BARRIDO, "equipos": equipos,
            "rango": str(rango),
            # Se dice igual, aunque haya salido bien: el método cambia lo que
            # significan los resultados y quien los mire tiene que saberlo.
            "aviso": (f"{error}. Usé un barrido propio: toco cada dirección del "
                      "rango para que el sistema resuelva su MAC y después leo "
                      "la tabla ARP. Encuentra casi lo mismo, es más lento, y "
                      "un equipo que se prenda justo después no aparece."),
        }

    equipos, error_tabla = con_tabla_arp(rango)
    if error_tabla:
        return {"ok": False, "metodo": "", "equipos": [],
                "aviso": f"{error}; y tampoco {error_tabla}", "rango": str(rango)}
    return {
        "ok": True, "metodo": METODO_TABLA, "equipos": equipos,
        "rango": str(rango),
        # Este aviso viaja hasta el panel a propósito. Un inventario armado
        # con la tabla ARP está incompleto y hay que decirlo, no maquillarlo.
        "aviso": (f"{error}, y el barrido tampoco pudo ({error_barrido}). Estoy "
                  "usando la tabla ARP del sistema, que solo tiene los equipos "
                  "con los que esta máquina habló hace poco: un equipo prendido "
                  "y callado NO aparece."),
    }
