"""Fase 3: qué corre en cada equipo. Nmap abajo, con la correa corta.

POR QUÉ NMAP Y NO UN ESCANEO PROPIO

Porque abrir un socket a cada puerto es fácil y detectar QUÉ hay del otro lado
no lo es. Nmap tiene veinte años de firmas de servicios, sabe distinguir un
nginx de un Apache por cómo contestan, y eso se actualiza solo. Escribir eso
de nuevo sería mantenerlo para siempre y peor.

POR QUÉ SE LEE EL XML Y NO LA SALIDA DE PANTALLA

Porque la salida de pantalla de nmap está pensada para que la lea una persona
y cambia entre versiones sin aviso. El XML (`-oX -`) es un formato con esquema
publicado, que existe justamente para que lo lean programas. Parsear el texto
bonito es la clase de decisión que funciona hoy y se rompe en la próxima
actualización, que es exactamente lo que este proyecto vino a evitar.

LA INTENSIDAD BAJA NO ES UNA PREFERENCIA

Un escaneo agresivo contra tu propia red puede tirar cosas. No es teoría: hay
impresoras que se cuelgan, cámaras IP que se reinician y equipos viejos con
pilas de red frágiles que dejan de responder ante un barrido rápido. Y esto
está pensado para correr **programado**, sin nadie mirando.

Por eso:

- **`-T2` (polite)** por defecto: espacia los paquetes. Tarda más y no importa,
  porque nadie está esperando el resultado.
- **Solo los puertos más comunes**, no los 65.535. Los primeros mil cubren
  todo lo que se usa de verdad en una casa.
- **Detección de versión suave** (`--version-intensity 2`): manda menos
  sondas raras. Con la intensidad alta nmap prueba cosas que a algunos
  servicios no les gustan.
- **Sin scripts NSE.** `-A` y `--script` son la parte de nmap que de verdad
  puede romper algo. No se usan y no se pueden habilitar desde el config.

NADA DE ESTO SE ARMA CON TEXTO DEL CONFIG

Los argumentos de nmap salen de una lista cerrada acá adentro. El config elige
entre opciones nombradas, nunca escribe un flag. Es la misma regla de la
suite: nada se ejecuta desde un campo de texto libre. Si `puertos.perfil`
dijera `-A --script=vuln`, este módulo no tendría forma de saber que le están
pidiendo algo peligroso.

Y ADEMÁS: CADA OBJETIVO SE VUELVE A VALIDAR

Aunque los objetivos salgan del inventario, que salió de un rango ya validado,
antes de escanear se comprueba de nuevo que cada IP caiga adentro del rango.
Es defensa en profundidad barata: si mañana alguien mete una IP en el
inventario por otro camino, no se convierte en un objetivo de nmap.
"""

import platform
import shutil
import subprocess
import xml.etree.ElementTree as ET

NMAP = "nmap"

# Perfiles permitidos. El config elige un NOMBRE de esta tabla; nunca escribe
# argumentos. Agregar uno agresivo es una decisión que se toma acá, con este
# comentario a la vista, y no editando un YAML.
PERFILES = {
    # El de fábrica. Educado, los mil puertos comunes, versión suave.
    "suave": ["-T2", "--top-ports", "1000", "-sV", "--version-intensity", "2"],
    # Para cuando querés algo rápido y sabés lo que estás haciendo.
    "normal": ["-T3", "--top-ports", "1000", "-sV", "--version-intensity", "5"],
    # Solo mira si el puerto está abierto, sin preguntar qué hay. Es lo menos
    # invasivo que existe y sirve para equipos delicados.
    "solo_puertos": ["-T2", "--top-ports", "1000"],
}
PERFIL_POR_DEFECTO = "suave"

# Cuánto se le da a nmap antes de cortarlo, EN FUNCIÓN de cuántos equipos hay.
#
# El número sale de medirlo, no de estimarlo: con `-T2`, nmap espera un tiempo
# fijo entre sondas, y medido acá da unos 0,4 segundos por puerto. Con los mil
# puertos del perfil suave eso es casi SIETE MINUTOS por equipo, y una tanda
# de cinco pasa la media hora.
#
# La primera versión de esto tenía un techo fijo de 900 segundos y habría
# cortado la tanda por la mitad en producción, dejando la mayoría de los
# equipos sin escanear y con el escaneo marcado como fallido. No lo habría
# visto ningún test: solo aparece con equipos de verdad y el reloj corriendo.
SEGUNDOS_BASE = 120
SEGUNDOS_POR_OBJETIVO = 600


def tiempo_para(objetivos: int) -> int:
    """El techo de tiempo para una tanda de N equipos, con margen."""
    return SEGUNDOS_BASE + SEGUNDOS_POR_OBJETIVO * max(1, int(objetivos))


def hay_nmap() -> bool:
    return shutil.which(NMAP) is not None


def mensaje_nmap_faltante() -> str:
    if platform.system() == "Windows":
        return ("no está Nmap instalado. Instalá Nmap para Windows desde "
                "nmap.org/download y reiniciá Secure-Scanner")
    return "no está nmap instalado (sudo apt install nmap)"


def objetivos_validos(ips, rango) -> tuple[list, list]:
    """Separa las IP que están adentro del rango de las que no.

    Devuelve (adentro, afuera). Las de afuera no se escanean y se informan:
    que aparezca una es señal de que algo metió datos por un camino que no
    pasó por la validación, y eso hay que verlo, no ignorarlo.
    """
    import ipaddress

    try:
        red = ipaddress.ip_network(str(rango), strict=False)
    except ValueError:
        return [], list(ips)
    adentro, afuera = [], []
    for ip in ips:
        try:
            (adentro if ipaddress.ip_address(ip) in red else afuera).append(ip)
        except ValueError:
            afuera.append(ip)
    return adentro, afuera


def comando(objetivos: list, perfil: str = PERFIL_POR_DEFECTO,
            con_root: bool = False) -> list:
    """El argv exacto de nmap. Separado para poder fijarlo en un test.

    `-sT` cuando no hay root: el escaneo SYN (`-sS`) necesita paquetes crudos.
    Sin root nmap ya se cae solo a `-sT`, pero se pone explícito para que el
    comando diga la verdad de lo que va a pasar en vez de depender de que nmap
    adivine bien.

    `-n` para no resolver nombres: el inventario ya los resuelve por su cuenta
    y hacerlo dos veces es duplicar consultas al DNS por nada.
    """
    argumentos = list(PERFILES.get(perfil) or PERFILES[PERFIL_POR_DEFECTO])
    tipo = "-sS" if con_root else "-sT"
    return [NMAP, tipo, "-n", "-oX", "-", *argumentos, *objetivos]


def parsear(xml_texto: str) -> list:
    """Del XML de nmap a una lista de equipos con sus puertos.

    Se ignoran los puertos cerrados y filtrados: un inventario de puertos
    cerrados son 990 filas por equipo que no dicen nada. Lo que interesa es lo
    que está abierto, y sobre todo lo que se abrió desde la última vez.
    """
    try:
        raiz = ET.fromstring(xml_texto or "")
    except ET.ParseError:
        return []

    equipos = []
    for host in raiz.findall("host"):
        estado = host.find("status")
        if estado is not None and estado.get("state") != "up":
            continue
        ip, mac, fabricante = "", "", ""
        for direccion in host.findall("address"):
            tipo = direccion.get("addrtype")
            if tipo == "ipv4":
                ip = direccion.get("addr") or ""
            elif tipo == "mac":
                # Nmap solo trae la MAC si corre como root en la red local.
                # Cuando viene, es mejor que la del inventario porque es del
                # mismo momento del escaneo.
                mac = (direccion.get("addr") or "").lower()
                fabricante = direccion.get("vendor") or ""

        puertos = []
        contenedor = host.find("ports")
        if contenedor is not None:
            for puerto in contenedor.findall("port"):
                estado_puerto = puerto.find("state")
                if estado_puerto is None or estado_puerto.get("state") != "open":
                    continue
                servicio = puerto.find("service")
                puertos.append({
                    "puerto": int(puerto.get("portid") or 0),
                    "protocolo": puerto.get("protocol") or "tcp",
                    "servicio": (servicio.get("name") if servicio is not None else "") or "",
                    "producto": (servicio.get("product") if servicio is not None else "") or "",
                    "version": (servicio.get("version") if servicio is not None else "") or "",
                })
        equipos.append({"ip": ip, "mac": mac, "fabricante": fabricante,
                        "puertos": puertos})
    return equipos


def escanear(objetivos: list, perfil: str = PERFIL_POR_DEFECTO,
             con_root: bool = False, timeout: int | None = None) -> dict:
    """Corre nmap y devuelve lo que encontró. Nunca lanza.

    Un fallo de nmap no puede tumbar el proceso: el escaneo de puertos es lo
    accesorio, y el inventario de la fase 2 tiene que seguir andando aunque
    esto no funcione nunca.
    """
    if not objetivos:
        return {"ok": True, "equipos": [], "error": "", "objetivos": 0}
    if not hay_nmap():
        return {"ok": False, "equipos": [], "objetivos": len(objetivos),
                "error": mensaje_nmap_faltante()}

    argv = comando(objetivos, perfil, con_root)
    timeout = tiempo_para(len(objetivos)) if timeout is None else timeout
    try:
        resultado = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "equipos": [], "objetivos": len(objetivos),
                "error": (f"nmap tardó más de {timeout // 60} minutos con "
                          f"{len(objetivos)} equipos y lo corté. Bajá "
                          "`puertos.equipos_por_vuelta`, o usá el perfil "
                          "\"solo_puertos\", que no pregunta versiones")}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "equipos": [], "objetivos": len(objetivos),
                "error": f"no pude correr nmap: {exc}"}

    equipos = parsear(resultado.stdout or "")
    if not equipos and resultado.returncode != 0:
        salida = (resultado.stderr or "").strip().splitlines()
        return {"ok": False, "equipos": [], "objetivos": len(objetivos),
                "error": salida[0] if salida else f"nmap devolvió {resultado.returncode}"}
    return {"ok": True, "equipos": equipos, "error": "",
            "objetivos": len(objetivos), "perfil": perfil,
            "tipo": "SYN (root)" if con_root else "connect (sin root)"}
