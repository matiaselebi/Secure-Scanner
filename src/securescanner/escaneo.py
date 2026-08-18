"""Juntar las dos fases: descubrir y guardar.

Es la función que corre el script y el panel: una vuelta completa. Está
separada para que el panel no tenga que saber nada de arp-scan ni de SQL, y
para que se pueda probar entera sin tocar la red.
"""

import os
import socket
import time

from . import descubrimiento, nmap, novedades as nov, red


def sin_superponer(cerrojo, accion) -> dict:
    """Corre una acción de red solo si no hay otra en curso."""
    if not cerrojo.acquire(blocking=False):
        return {"ok": True, "salteado": True,
                "detalle": "ya hay otro escaneo en curso"}
    try:
        return accion()
    finally:
        cerrojo.release()


def resolver_nombre(ip: str, timeout: float = 1.0) -> str:
    """El nombre del equipo por DNS inverso, si contesta.

    Timeout corto a propósito: con veinte equipos y un resolutor que no
    contesta, esperar cinco segundos por cada uno son casi dos minutos de
    escaneo colgado por un dato que es un lujo, no una necesidad.
    """
    anterior = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        return ""
    finally:
        socket.setdefaulttimeout(anterior)


def una_vuelta(cfg, inventario, ahora: float | None = None) -> dict:
    """Descubre y registra. Nunca lanza; devuelve un informe con `detalle`.

    El rango se valida en CADA vuelta y no solo al arrancar: el config se
    puede editar con el proceso prendido, y un rango que dejó de ser válido no
    puede seguir escaneándose porque ya se validó una vez.
    """
    try:
        rango, de_donde = red.elegir_rango(cfg.red.rango, cfg.red.prefijo_minimo)
    except red.RangoInvalido as exc:
        return {"ok": False, "detalle": f"no escaneo nada: {exc}", "nuevos": []}

    informe = descubrimiento.descubrir(rango, cfg.red.permitir_degradado)
    if not informe["ok"]:
        return {"ok": False, "detalle": informe["aviso"], "nuevos": [],
                "rango": str(rango)}

    if cfg.red.resolver_nombres:
        for equipo in informe["equipos"]:
            equipo["hostname"] = resolver_nombre(equipo["ip"])

    resultado = inventario.registrar(informe, ahora=ahora)
    for equipo in informe["equipos"]:
        if equipo.get("hostname"):
            inventario.poner_hostname(equipo["mac"], equipo["hostname"])

    # Fase 4: lo que cambió se GUARDA, no solo se devuelve. Hasta acá esto se
    # imprimía y se perdía, así que solo servía si estabas mirando la consola
    # en el momento justo.
    #
    # El hostname se pone ANTES de anotar la novedad a propósito: así el
    # "apareció un equipo nuevo" ya sale con el nombre y no con la MAC pelada.
    for nuevo in resultado["nuevos"]:
        inventario.anotar_novedad(nov.EQUIPO_NUEVO, nuevo["mac"], nuevo, ahora)
    for cambio in resultado["cambios_de_ip"]:
        inventario.anotar_novedad(nov.CAMBIO_DE_IP, cambio["mac"], cambio, ahora)

    idos = inventario.revisar_desaparecidos(cfg.escaneo.dias_para_darlo_por_ido, ahora)
    resultado["se_fueron"] = idos

    partes = [f"{resultado['vistos']} equipos"]
    if resultado["nuevos"]:
        partes.append(f"{len(resultado['nuevos'])} NUEVOS")
    if resultado["cambios_de_ip"]:
        partes.append(f"{len(resultado['cambios_de_ip'])} cambiaron de IP")
    resultado.update({
        "ok": True,
        "rango": str(rango),
        "de_donde": de_donde,
        "detalle": f"{rango} ({informe['metodo']}): " + ", ".join(partes),
    })
    return resultado


# ------------------------------------------------------- fase 3: puertos

def _somos_root() -> bool:
    """El escaneo SYN necesita permisos. En Windows `geteuid` no existe."""
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - solo en Windows
        return False


def vuelta_de_puertos(cfg, inventario, ahora: float | None = None) -> dict:
    """Una tanda de escaneo de puertos. Nunca lanza.

    Se escanea de a poco y no todo de una: mil puertos con `-T2` tarda minutos
    por equipo, así que veinte equipos serían una hora de red ocupada. De a
    tandas, en unas horas pasó por todos y nadie se entera.

    Los objetivos salen del inventario, pero se vuelven a validar contra el
    rango antes de escanear. Es defensa en profundidad barata: si mañana algo
    mete una IP en el inventario por otro camino, no se convierte sola en un
    objetivo de nmap.
    """
    ahora = time.time() if ahora is None else ahora
    conf = cfg.puertos
    if not conf.habilitado:
        return {"ok": True, "salteado": True, "detalle": "el escaneo de puertos está apagado"}

    try:
        rango, _ = red.elegir_rango(cfg.red.rango, cfg.red.prefijo_minimo)
    except red.RangoInvalido as exc:
        return {"ok": False, "detalle": f"no escaneo puertos: {exc}"}

    candidatos = inventario.por_escanear_puertos(
        conf.equipos_por_vuelta,
        vistos_desde=ahora - conf.horas_de_actividad * 3600,
        cada_horas=conf.horas_entre_escaneos,
        ahora=ahora)
    if not candidatos:
        return {"ok": True, "detalle": "no hay equipos a los que les toque",
                "nuevos": [], "cambiados": [], "cerrados": []}

    por_ip = {c["ip"]: c["mac"] for c in candidatos}
    adentro, afuera = nmap.objetivos_validos(list(por_ip), rango)
    if afuera:
        # Que aparezca una es señal de que algo metió datos por un camino que
        # no pasó por la validación. Se dice, no se ignora.
        print(f"[Secure-Scanner] no escaneo {', '.join(afuera)}: están fuera "
              f"de {rango}")

    resultado = nmap.escanear(adentro, conf.perfil, con_root=_somos_root())
    if not resultado["ok"]:
        inventario.anotar_escaneo_de_puertos(len(adentro), 0, conf.perfil,
                                             "", resultado["error"], ahora)
        return {"ok": False, "detalle": resultado["error"],
                "nuevos": [], "cambiados": [], "cerrados": []}

    nuevos, cambiados, cerrados, con_puertos = [], [], [], 0
    for equipo in resultado["equipos"]:
        # La MAC del inventario manda sobre la que devuelve nmap: la del
        # inventario ya está normalizada y es la clave de todo lo demás.
        mac = por_ip.get(equipo["ip"]) or descubrimiento.normalizar_mac(equipo["mac"])
        if not mac:
            continue
        cambio = inventario.registrar_puertos(mac, equipo["puertos"], ahora=ahora)
        if equipo["puertos"]:
            con_puertos += 1
        for p in cambio["nuevos"]:
            nuevos.append({"mac": mac, "ip": equipo["ip"], **p})
            inventario.anotar_novedad(nov.PUERTO_NUEVO, mac,
                                      {"ip": equipo["ip"], **p}, ahora)
        for c in cambio["cambiados"]:
            cambiados.append({"mac": mac, "ip": equipo["ip"], **c})
            inventario.anotar_novedad(nov.VERSION_CAMBIADA, mac,
                                      {"ip": equipo["ip"], **c}, ahora)
        for c in cambio["cerrados"]:
            cerrados.append({"mac": mac, "ip": equipo["ip"], **c})
            inventario.anotar_novedad(nov.PUERTO_CERRADO, mac,
                                      {"ip": equipo["ip"], **c}, ahora)

    inventario.anotar_escaneo_de_puertos(
        len(adentro), con_puertos, conf.perfil, resultado.get("tipo", ""), "", ahora)

    partes = [f"{len(adentro)} equipos"]
    if nuevos:
        partes.append(f"{len(nuevos)} puertos NUEVOS")
    if cambiados:
        partes.append(f"{len(cambiados)} servicios cambiaron de versión")
    if cerrados:
        partes.append(f"{len(cerrados)} puertos se cerraron")
    return {"ok": True, "nuevos": nuevos, "cambiados": cambiados,
            "cerrados": cerrados,
            "objetivos": len(adentro), "fuera_de_rango": afuera,
            "detalle": f"puertos ({resultado.get('tipo', '?')}): " + ", ".join(partes)}
