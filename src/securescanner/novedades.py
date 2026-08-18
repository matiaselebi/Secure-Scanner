"""Fase 4: lo valioso es el cambio, no la foto.

POR QUÉ ESTO ES UNA TABLA Y NO UN CÁLCULO

Hasta la fase 3, los cambios se calculaban y se devolvían: el script los
imprimía y se perdían. Eso alcanza si estás mirando la consola en el momento
justo, y no alcanza para nada más.

El inventario contesta "¿esto estuvo siempre?". Las novedades contestan la
pregunta que uno se hace de verdad al abrir el panel: **"¿qué cambió desde la
última vez que miré?"**. Para eso hay que guardarlas, y hay que saber cuáles
ya viste.

QUÉ CUENTA COMO NOVEDAD

- **Un equipo nuevo.** Nunca visto antes en esta red.
- **Un puerto que apareció.** Un servicio que ayer no estaba escuchando.
- **Un puerto que se cerró.** Tan interesante como el anterior: puede ser que
  apagaste algo, o que algo se apagó solo.
- **Un servicio que cambió de versión.** Puede ser una actualización, o puede
  ser que alguien puso otra cosa en ese puerto.
- **Un equipo que desapareció.** Solo para los que marcaste como conocidos:
  que se vaya un celular no es noticia, que se vaya tu NAS sí.
- **Un cambio de IP.** El de menor gravedad de todos, y está más para poder
  reconstruir después que para mirarlo ahora.

LO QUE NO SE MARCA COMO NOVEDAD, Y POR QUÉ

Un equipo nuevo **con MAC aleatoria** entra con gravedad baja. No se esconde,
porque esconderlo sería asumir que toda MAC aleatoria es un celular conocido, y
eso no es cierto. Pero tampoco puede pesar lo mismo que un equipo con MAC real
que apareció de la nada: en una casa con tres celulares, las aleatorias son
ruido de fondo permanente, y una lista donde el 90% es ruido no la mira nadie.

EL "VISTO" NO BORRA NADA

Marcar como visto no borra la novedad: la saca de "lo que hay para mirar" y la
deja en el historial. Borrarla haría imposible reconstruir después qué pasó y
cuándo, que es justo para lo que sirve tener esto guardado.
"""

import json
import time

# Qué tipos de novedad existen. Lista cerrada: si cada lugar inventara su
# propio texto, filtrar por tipo en el panel dejaría de funcionar sin que
# nadie se entere.
EQUIPO_NUEVO = "equipo_nuevo"
EQUIPO_SE_FUE = "equipo_se_fue"
PUERTO_NUEVO = "puerto_nuevo"
PUERTO_CERRADO = "puerto_cerrado"
VERSION_CAMBIADA = "version_cambiada"
CAMBIO_DE_IP = "cambio_de_ip"

TIPOS = (EQUIPO_NUEVO, EQUIPO_SE_FUE, PUERTO_NUEVO, PUERTO_CERRADO,
         VERSION_CAMBIADA, CAMBIO_DE_IP)

ALTA, MEDIA, BAJA = "alta", "media", "baja"
ORDEN = {ALTA: 0, MEDIA: 1, BAJA: 2}


def gravedad_de(tipo: str, datos: dict) -> str:
    """Cuánto pesa cada novedad. Las razones, una por una:

    Un **equipo nuevo con MAC real** es lo más fuerte que puede decir esta
    herramienta: algo se conectó a tu red y no lo habías visto nunca. Si es de
    MAC aleatoria baja a "baja", porque en una casa con celulares eso pasa
    todos los días y no se puede tratar igual.

    Un **puerto nuevo** es medio: un servicio que antes no escuchaba ahora
    escucha. En un equipo que marcaste como conocido igual importa, porque el
    equipo puede ser tuyo y el servicio no.

    Un **cambio de versión** es bajo por sí solo: la mayoría de las veces es
    una actualización. Se registra igual porque la minoría de las veces es
    alguien reemplazando el servicio.

    Un **cambio de IP** casi nunca significa algo: es el DHCP haciendo su
    trabajo. Está para poder reconstruir después de quién era una dirección.
    """
    if tipo == EQUIPO_NUEVO:
        return BAJA if datos.get("aleatoria") else MEDIA
    if tipo == PUERTO_NUEVO:
        return MEDIA
    if tipo == EQUIPO_SE_FUE:
        # Solo se genera para equipos conocidos, así que ya viene filtrado.
        return MEDIA
    if tipo == PUERTO_CERRADO:
        return BAJA
    if tipo == VERSION_CAMBIADA:
        return BAJA
    return BAJA


def describir(tipo: str, datos: dict) -> str:
    """La frase que se lee en el panel. Sin jerga y sin adornos."""
    nombre = datos.get("nombre") or datos.get("ip") or datos.get("mac") or "un equipo"
    if tipo == EQUIPO_NUEVO:
        extra = " (MAC aleatoria, probablemente un celular)" if datos.get("aleatoria") else ""
        fabricante = f", {datos['fabricante']}" if datos.get("fabricante") else ""
        return f"apareció un equipo que nunca había visto: {nombre}{fabricante}{extra}"
    if tipo == EQUIPO_SE_FUE:
        return f"{nombre} no aparece hace {datos.get('dias', '?')} días"
    if tipo == PUERTO_NUEVO:
        servicio = datos.get("servicio") or "sin identificar"
        producto = f" ({datos['producto']})" if datos.get("producto") else ""
        return (f"{nombre} abrió el puerto {datos.get('puerto')}/"
                f"{datos.get('protocolo', 'tcp')}: {servicio}{producto}")
    if tipo == PUERTO_CERRADO:
        return f"{nombre} cerró el puerto {datos.get('puerto')}/{datos.get('protocolo', 'tcp')}"
    if tipo == VERSION_CAMBIADA:
        return (f"{nombre} cambió lo que corre en el puerto {datos.get('puerto')}: "
                f"{datos.get('antes')} pasó a ser {datos.get('ahora')}")
    if tipo == CAMBIO_DE_IP:
        return f"{nombre} cambió de dirección: {datos.get('antes')} a {datos.get('ahora')}"
    return tipo


def a_fila(tipo: str, mac: str, datos: dict, ahora: float | None = None) -> tuple:
    """Una novedad lista para guardar. `datos` va como JSON.

    Se guarda el JSON entero y no solo la frase porque la frase es para leer y
    los datos son para filtrar y para que después los use otro programa (el
    adaptador a Secure-Detect, sin ir más lejos). Guardar solo el texto sería
    tener que parsearlo de vuelta, que es la clase de cosa que funciona hasta
    que alguien cambia una palabra.
    """
    ahora = time.time() if ahora is None else ahora
    return (ahora, tipo if tipo in TIPOS else "otro", mac or "",
            gravedad_de(tipo, datos), describir(tipo, datos),
            json.dumps(datos, ensure_ascii=False))
