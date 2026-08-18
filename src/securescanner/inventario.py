"""Fase 2: el inventario. Esto es el producto, no el escaneo.

LA IDEA CENTRAL

Un escaneo te dice quién está conectado ahora. Eso lo hace cualquier app del
teléfono y sirve para poco: mirás la lista, ves diez cosas con nombres
crípticos, y no sabés cuáles son nuevas.

Un inventario te dice **desde cuándo**. Y esa columna es la que contesta la
única pregunta que importa de verdad: *¿esto estuvo siempre o apareció hoy?*

Por eso el escaneo es un evento y el inventario es el estado. El escaneo se
tira; el inventario se guarda.

LA IDENTIDAD ES LA MAC, NO LA IP

La IP la reparte el router y cambia sola: el mismo teléfono es .23 hoy y .41
mañana. Si el inventario se llevara por IP, cada renovación de DHCP crearía un
"equipo nuevo" y la alarma de "apareció algo desconocido" sonaría todos los
días hasta que nadie la mire.

La MAC no cambia... salvo cuando cambia, y eso hay que decirlo de frente.

EL PROBLEMA DE LAS MAC ALEATORIAS, DICHO SIN VUELTAS

Los teléfonos modernos inventan una MAC distinta por red, y algunos la rotan
cada tanto. En el inventario eso se ve como equipos nuevos que aparecen y
desaparecen, y NO hay forma de arreglarlo desde acá: es una función de
privacidad y está bien que exista.

Lo que sí se puede hacer es reconocerlas: una MAC con el bit de
"administrada localmente" prendido casi seguro es aleatoria. Se marca, y el
panel las muestra aparte, para que "apareció un equipo desconocido" signifique
algo en vez de ser el ruido de fondo de los celulares de la casa.

QUÉ SE GUARDA Y POR QUÉ

- `equipos`: una fila por MAC, con primera y última vez que se la vio.
- `direcciones`: el historial de IP de cada equipo. Sirve para lo que pase
  después: si mañana un incidente menciona la .41, esta tabla dice de quién
  era la .41 ese día.
- `escaneos`: cuándo se escaneó, con qué método y cuántos se vieron. Sin esto,
  "no apareció ningún equipo nuevo en tres días" es ambiguo: puede ser que no
  haya novedades o que el escaneo esté roto hace tres días.
"""

import sqlite3
import time
from contextlib import closing
from pathlib import Path

# El bit 0x02 del primer octeto marca una MAC "administrada localmente", que
# es lo que ponen los teléfonos cuando inventan una dirección por privacidad.
# No es una prueba (una máquina virtual también usa este bit), pero es la
# única señal que hay y es mejor que nada.
BIT_LOCAL = 0x02


def es_mac_aleatoria(mac: str) -> bool:
    """¿Esta MAC parece inventada por privacidad?"""
    try:
        primero = int((mac or "").split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(primero & BIT_LOCAL)


def oui_de(mac: str) -> str:
    """Los tres primeros octetos: lo que identifica al fabricante."""
    partes = (mac or "").split(":")
    return ":".join(partes[:3]) if len(partes) >= 3 else ""


class Inventario:
    """La base del inventario. Una sola escritora, muchos lectores."""

    def __init__(self, ruta: str):
        self.ruta = str(ruta)
        Path(self.ruta).parent.mkdir(parents=True, exist_ok=True)
        self._crear()

    def _conectar(self):
        con = sqlite3.connect(self.ruta, timeout=10.0)
        con.row_factory = sqlite3.Row
        # WAL: el panel lee mientras el escaneo escribe, igual que en el resto
        # de la suite.
        con.execute("PRAGMA journal_mode=WAL")
        return con

    def _crear(self) -> None:
        with closing(self._conectar()) as con, con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS equipos (
                    mac TEXT PRIMARY KEY,
                    primera_vez REAL NOT NULL,
                    ultima_vez REAL NOT NULL,
                    ip TEXT DEFAULT '',
                    fabricante TEXT DEFAULT '',
                    hostname TEXT DEFAULT '',
                    alias TEXT DEFAULT '',
                    conocido INTEGER NOT NULL DEFAULT 0,
                    aleatoria INTEGER NOT NULL DEFAULT 0,
                    veces INTEGER NOT NULL DEFAULT 0
                )
            """)
            con.execute("""
                CREATE TABLE IF NOT EXISTS direcciones (
                    mac TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    desde REAL NOT NULL,
                    hasta REAL NOT NULL,
                    PRIMARY KEY (mac, ip)
                )
            """)
            con.execute("""
                CREATE TABLE IF NOT EXISTS escaneos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    metodo TEXT DEFAULT '',
                    rango TEXT DEFAULT '',
                    vistos INTEGER NOT NULL DEFAULT 0,
                    nuevos INTEGER NOT NULL DEFAULT 0,
                    aviso TEXT DEFAULT ''
                )
            """)
            # Los puertos van por MAC y no por IP, igual que todo el resto: si
            # fueran por IP, un equipo que cambia de dirección "perdería" sus
            # puertos y todos aparecerían como recién abiertos. La fase 4
            # compara contra lo anterior, así que ese falso positivo arruinaría
            # justo lo que la fase 4 viene a dar.
            con.execute("""
                CREATE TABLE IF NOT EXISTS puertos (
                    mac TEXT NOT NULL,
                    puerto INTEGER NOT NULL,
                    protocolo TEXT NOT NULL DEFAULT 'tcp',
                    servicio TEXT DEFAULT '',
                    producto TEXT DEFAULT '',
                    version TEXT DEFAULT '',
                    primera_vez REAL NOT NULL,
                    ultima_vez REAL NOT NULL,
                    PRIMARY KEY (mac, puerto, protocolo)
                )
            """)
            con.execute("""
                CREATE TABLE IF NOT EXISTS escaneos_de_puertos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    objetivos INTEGER NOT NULL DEFAULT 0,
                    con_puertos INTEGER NOT NULL DEFAULT 0,
                    perfil TEXT DEFAULT '',
                    tipo TEXT DEFAULT '',
                    error TEXT DEFAULT ''
                )
            """)
            columnas = {f[1] for f in con.execute("PRAGMA table_info(equipos)")}
            if "ultimo_escaneo_puertos" not in columnas:
                # Para saber a quién le toca. Sin esto, una tanda de cinco
                # equipos por vuelta escanearía siempre a los mismos cinco.
                con.execute("ALTER TABLE equipos ADD COLUMN "
                            "ultimo_escaneo_puertos REAL NOT NULL DEFAULT 0")
            # Fase 4: los cambios, guardados. Hasta acá se calculaban y se
            # imprimían, o sea que servían solo si estabas mirando la consola
            # en el momento justo.
            con.execute("""
                CREATE TABLE IF NOT EXISTS novedades (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    tipo TEXT NOT NULL,
                    mac TEXT DEFAULT '',
                    gravedad TEXT NOT NULL DEFAULT 'baja',
                    detalle TEXT DEFAULT '',
                    datos TEXT DEFAULT '{}',
                    visto INTEGER NOT NULL DEFAULT 0
                )
            """)
            con.execute("CREATE INDEX IF NOT EXISTS idx_novedades_ts "
                        "ON novedades (ts DESC)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_novedades_visto "
                        "ON novedades (visto, ts DESC)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_puertos_mac "
                        "ON puertos (mac)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_equipos_ultima "
                        "ON equipos (ultima_vez DESC)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_escaneos_ts "
                        "ON escaneos (ts DESC)")

    # ------------------------------------------------------------ escritura

    def registrar(self, informe: dict, ahora: float | None = None) -> dict:
        """Mete un escaneo en el inventario. Devuelve qué cambió.

        Lo que devuelve es lo interesante: `nuevos` son las MAC que nunca se
        habían visto. Es la lista que uno mira; el resto ya estaba.
        """
        ahora = time.time() if ahora is None else ahora
        equipos = informe.get("equipos") or []
        nuevos, cambios_de_ip = [], []

        with closing(self._conectar()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            for equipo in equipos:
                mac = equipo.get("mac") or ""
                if not mac:
                    continue
                ip = equipo.get("ip") or ""
                fabricante = equipo.get("fabricante") or ""
                fila = con.execute(
                    "SELECT mac, ip, fabricante FROM equipos WHERE mac = ?",
                    (mac,)).fetchone()

                if fila is None:
                    con.execute(
                        "INSERT INTO equipos (mac, primera_vez, ultima_vez, ip, "
                        "fabricante, aleatoria, veces) VALUES (?, ?, ?, ?, ?, ?, 1)",
                        (mac, ahora, ahora, ip, fabricante,
                         int(es_mac_aleatoria(mac))))
                    nuevos.append({"mac": mac, "ip": ip, "fabricante": fabricante,
                                   "aleatoria": es_mac_aleatoria(mac)})
                else:
                    if fila["ip"] and ip and fila["ip"] != ip:
                        cambios_de_ip.append({"mac": mac, "antes": fila["ip"],
                                              "ahora": ip})
                    # El fabricante NO se pisa con vacío. En el modo degradado
                    # no viene, y sobrescribir borraría el dato bueno que dejó
                    # un escaneo anterior de verdad.
                    con.execute(
                        "UPDATE equipos SET ultima_vez = ?, ip = ?, "
                        "fabricante = CASE WHEN ? != '' THEN ? ELSE fabricante END, "
                        "veces = veces + 1 WHERE mac = ?",
                        (ahora, ip or fila["ip"], fabricante, fabricante, mac))

                if ip:
                    con.execute(
                        "INSERT INTO direcciones (mac, ip, desde, hasta) "
                        "VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(mac, ip) DO UPDATE SET hasta = excluded.hasta",
                        (mac, ip, ahora, ahora))

            con.execute(
                "INSERT INTO escaneos (ts, metodo, rango, vistos, nuevos, aviso) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (ahora, informe.get("metodo", ""), informe.get("rango", ""),
                 len(equipos), len(nuevos), informe.get("aviso", "")))

        return {"vistos": len(equipos), "nuevos": nuevos,
                "cambios_de_ip": cambios_de_ip,
                "metodo": informe.get("metodo", ""),
                "aviso": informe.get("aviso", "")}

    # -------------------------------------------------- puertos (fase 3)

    def por_escanear_puertos(self, cuantos: int, vistos_desde: float,
                             cada_horas: float, ahora: float | None = None) -> list:
        """A qué equipos les toca el escaneo de puertos, en orden de prioridad.

        Se eligen los que hace más que no se escanean, y solo entre los que se
        vieron hace poco: escanear puertos de un equipo que no está en la red
        es esperar el timeout de nmap contra una IP muerta.

        Que sea por tandas y no todos de una es lo que hace que esto se pueda
        dejar programado: mil puertos por equipo con `-T2` tarda minutos, así
        que con veinte equipos un escaneo completo sería una hora de red
        ocupada. De a cinco por vuelta, en unas horas pasó por todos.
        """
        ahora = time.time() if ahora is None else ahora
        limite = ahora - cada_horas * 3600
        with closing(self._conectar()) as con:
            # El `= 0` va aparte y no confiado a que `0 < limite`: "nunca se
            # escaneó" tiene que ser elegible SIEMPRE, sin depender de cuánto
            # vale el reloj. Con la comparación sola, un `ahora` chico hace que
            # el límite quede negativo y los equipos nuevos no entren nunca.
            filas = con.execute(
                "SELECT mac, ip FROM equipos "
                "WHERE ultima_vez >= ? AND ip != '' "
                "  AND (ultimo_escaneo_puertos = 0 OR ultimo_escaneo_puertos < ?) "
                "ORDER BY ultimo_escaneo_puertos ASC, ultima_vez DESC LIMIT ?",
                (vistos_desde, limite, cuantos)).fetchall()
        return [dict(f) for f in filas]

    def registrar_puertos(self, mac: str, puertos: list,
                          ahora: float | None = None) -> dict:
        """Guarda los puertos de un equipo. Devuelve qué cambió.

        Los puertos que ya NO están no se borran: se dejan con su `ultima_vez`
        vieja. Un puerto que estuvo abierto tres meses y se cerró ayer es un
        dato, y borrarlo lo perdería. La fase 4 los va a necesitar para poder
        decir "esto se cerró", que es tan interesante como "esto se abrió".
        """
        ahora = time.time() if ahora is None else ahora
        nuevos, cambiados, cerrados = [], [], []
        vistos_ahora = {(int(p["puerto"]), p.get("protocolo", "tcp")) for p in puertos}
        with closing(self._conectar()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            # Los que estaban abiertos en el escaneo ANTERIOR de este equipo y
            # ahora no aparecen: se cerraron. Se mira contra
            # `ultimo_escaneo_puertos` y no contra "todos los que alguna vez
            # estuvieron", porque si no, cada puerto cerrado hace meses se
            # reportaría como recién cerrado en cada vuelta.
            fila = con.execute(
                "SELECT ultimo_escaneo_puertos FROM equipos WHERE mac = ?",
                (mac,)).fetchone()
            anterior = float(fila["ultimo_escaneo_puertos"]) if fila else 0.0
            if anterior:
                for previo in con.execute(
                        "SELECT puerto, protocolo, servicio FROM puertos "
                        "WHERE mac = ? AND ultima_vez >= ?", (mac, anterior)):
                    clave = (int(previo["puerto"]), previo["protocolo"])
                    if clave not in vistos_ahora:
                        cerrados.append({"puerto": previo["puerto"],
                                         "protocolo": previo["protocolo"],
                                         "servicio": previo["servicio"] or ""})

            for p in puertos:
                clave = (mac, int(p["puerto"]), p.get("protocolo", "tcp"))
                fila = con.execute(
                    "SELECT servicio, producto, version FROM puertos "
                    "WHERE mac = ? AND puerto = ? AND protocolo = ?",
                    clave).fetchone()
                if fila is None:
                    con.execute(
                        "INSERT INTO puertos (mac, puerto, protocolo, servicio, "
                        "producto, version, primera_vez, ultima_vez) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (*clave, p.get("servicio", ""), p.get("producto", ""),
                         p.get("version", ""), ahora, ahora))
                    nuevos.append(p)
                else:
                    antes = f"{fila['producto']} {fila['version']}".strip()
                    ahora_texto = f"{p.get('producto', '')} {p.get('version', '')}".strip()
                    # Que un servicio cambie de versión es de las señales más
                    # útiles: puede ser una actualización, o puede ser que
                    # alguien puso otra cosa escuchando en ese puerto.
                    if antes and ahora_texto and antes != ahora_texto:
                        cambiados.append({"puerto": p["puerto"], "antes": antes,
                                          "ahora": ahora_texto})
                    con.execute(
                        "UPDATE puertos SET ultima_vez = ?, servicio = ?, "
                        "producto = CASE WHEN ? != '' THEN ? ELSE producto END, "
                        "version = CASE WHEN ? != '' THEN ? ELSE version END "
                        "WHERE mac = ? AND puerto = ? AND protocolo = ?",
                        (ahora, p.get("servicio", ""),
                         p.get("producto", ""), p.get("producto", ""),
                         p.get("version", ""), p.get("version", ""), *clave))
            con.execute("UPDATE equipos SET ultimo_escaneo_puertos = ? WHERE mac = ?",
                        (ahora, mac))
        return {"mac": mac, "nuevos": nuevos, "cambiados": cambiados,
                "cerrados": cerrados, "abiertos": len(puertos)}

    def anotar_escaneo_de_puertos(self, objetivos: int, con_puertos: int,
                                  perfil: str = "", tipo: str = "",
                                  error: str = "", ahora: float | None = None) -> None:
        """Que quede constancia aunque no haya encontrado nada.

        Sin esto, "ningún equipo tiene puertos abiertos" es ambiguo: puede ser
        verdad o puede ser que nmap no esté instalado hace tres semanas."""
        ahora = time.time() if ahora is None else ahora
        with closing(self._conectar()) as con, con:
            con.execute(
                "INSERT INTO escaneos_de_puertos (ts, objetivos, con_puertos, "
                "perfil, tipo, error) VALUES (?, ?, ?, ?, ?, ?)",
                (ahora, objetivos, con_puertos, perfil, tipo, error))

    def puertos_de(self, mac: str) -> list:
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT * FROM puertos WHERE mac = ? ORDER BY puerto",
                (mac,)).fetchall()
        return [dict(f) for f in filas]

    def ultimo_escaneo_de_puertos(self) -> dict | None:
        with closing(self._conectar()) as con:
            fila = con.execute(
                "SELECT * FROM escaneos_de_puertos ORDER BY ts DESC LIMIT 1"
            ).fetchone()
        return dict(fila) if fila else None

    # -------------------------------------------------- novedades (fase 4)

    def anotar_novedad(self, tipo: str, mac: str, datos: dict,
                       ahora: float | None = None) -> None:
        """Guarda un cambio. El nombre del equipo se completa acá.

        Se busca el alias en el momento de anotar y no al mostrar: si el
        equipo se borrara del inventario, la novedad seguiría diciendo de quién
        era. Un historial que depende de que la fila de al lado siga existiendo
        no es un historial.
        """
        from . import novedades as mod

        datos = dict(datos)
        if mac and "nombre" not in datos:
            equipo = self.equipo(mac)
            if equipo:
                datos["nombre"] = (equipo.get("alias") or equipo.get("hostname")
                                   or equipo.get("ip") or mac)
        with closing(self._conectar()) as con, con:
            con.execute(
                "INSERT INTO novedades (ts, tipo, mac, gravedad, detalle, datos) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                mod.a_fila(tipo, mac, datos, ahora))

    def novedades(self, limite: int = 100, solo_sin_ver: bool = False,
                  desde: float = 0.0) -> list:
        condiciones, params = ["ts >= ?"], [desde]
        if solo_sin_ver:
            condiciones.append("visto = 0")
        with closing(self._conectar()) as con:
            filas = con.execute(
                f"SELECT * FROM novedades WHERE {' AND '.join(condiciones)} "
                "ORDER BY ts DESC, id DESC LIMIT ?", (*params, limite)).fetchall()
        return [dict(f) for f in filas]

    def sin_ver(self) -> int:
        with closing(self._conectar()) as con:
            return con.execute(
                "SELECT COUNT(*) FROM novedades WHERE visto = 0").fetchone()[0]

    def marcar_vistas(self, hasta_id: int | None = None) -> int:
        """Marcar como visto NO borra: saca de "lo que hay para mirar" y deja
        en el historial. Borrar haría imposible reconstruir después qué pasó."""
        with closing(self._conectar()) as con, con:
            if hasta_id is None:
                cur = con.execute("UPDATE novedades SET visto = 1 WHERE visto = 0")
            else:
                cur = con.execute(
                    "UPDATE novedades SET visto = 1 WHERE visto = 0 AND id <= ?",
                    (int(hasta_id),))
            return cur.rowcount

    def revisar_desaparecidos(self, dias: float, ahora: float | None = None) -> list:
        """Equipos CONOCIDOS que hace mucho que no aparecen.

        Solo los conocidos, y esa es toda la idea: que se vaya un celular de
        visita no es noticia, que se vaya tu NAS sí. Sin ese filtro, en una
        casa cualquiera esto sería una lista interminable de dispositivos que
        pasaron una vez.

        No se avisa dos veces por el mismo equipo: se mira si ya hay una
        novedad de este tipo posterior a su última aparición.
        """
        from . import novedades as mod

        ahora = time.time() if ahora is None else ahora
        limite = ahora - dias * 86400
        idos = []
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT * FROM equipos WHERE conocido = 1 AND ultima_vez < ?",
                (limite,)).fetchall()
            for fila in filas:
                ya_avisado = con.execute(
                    "SELECT 1 FROM novedades WHERE mac = ? AND tipo = ? AND ts > ? "
                    "LIMIT 1",
                    (fila["mac"], mod.EQUIPO_SE_FUE, fila["ultima_vez"])).fetchone()
                if not ya_avisado:
                    idos.append(dict(fila))

        for equipo in idos:
            self.anotar_novedad(mod.EQUIPO_SE_FUE, equipo["mac"], {
                "ip": equipo["ip"],
                "dias": int((ahora - equipo["ultima_vez"]) // 86400),
            }, ahora=ahora)
        return idos

    def poner_hostname(self, mac: str, hostname: str) -> None:
        with closing(self._conectar()) as con, con:
            con.execute("UPDATE equipos SET hostname = ? WHERE mac = ?",
                        (hostname or "", mac))

    def poner_alias(self, mac: str, alias: str) -> bool:
        """El nombre que le ponés vos. Es lo que convierte una lista de MAC en
        un inventario que se entiende."""
        with closing(self._conectar()) as con, con:
            cur = con.execute("UPDATE equipos SET alias = ? WHERE mac = ?",
                              ((alias or "").strip()[:60], mac))
            return cur.rowcount > 0

    def marcar_conocido(self, mac: str, conocido: bool = True) -> bool:
        """Sin esto, "desconocido" no significa nada: al principio TODO es
        desconocido y la señal es puro ruido."""
        with closing(self._conectar()) as con, con:
            cur = con.execute("UPDATE equipos SET conocido = ? WHERE mac = ?",
                              (int(bool(conocido)), mac))
            return cur.rowcount > 0

    # ------------------------------------------------------------- lectura

    def equipos(self, limite: int = 500) -> list:
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT * FROM equipos ORDER BY ultima_vez DESC LIMIT ?",
                (limite,)).fetchall()
        return [dict(f) for f in filas]

    def equipo(self, mac: str) -> dict | None:
        with closing(self._conectar()) as con:
            fila = con.execute("SELECT * FROM equipos WHERE mac = ?",
                               (mac,)).fetchone()
        return dict(fila) if fila else None

    def direcciones_de(self, mac: str) -> list:
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT ip, desde, hasta FROM direcciones WHERE mac = ? "
                "ORDER BY hasta DESC", (mac,)).fetchall()
        return [dict(f) for f in filas]

    def escaneos(self, limite: int = 30) -> list:
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT * FROM escaneos ORDER BY ts DESC LIMIT ?",
                (limite,)).fetchall()
        return [dict(f) for f in filas]

    def nuevos_desde(self, desde: float) -> list:
        """Los equipos vistos por primera vez después de ese momento."""
        with closing(self._conectar()) as con:
            filas = con.execute(
                "SELECT * FROM equipos WHERE primera_vez >= ? "
                "ORDER BY primera_vez DESC", (desde,)).fetchall()
        return [dict(f) for f in filas]

    def resumen(self, ahora: float | None = None) -> dict:
        """Los números de arriba del panel, con el matiz que los hace útiles.

        `desconocidos` cuenta solo los que NO son de MAC aleatoria. Si se
        contaran todos, en cualquier casa con teléfonos el número sería
        siempre alto y dejaría de significar nada.
        """
        ahora = time.time() if ahora is None else ahora
        with closing(self._conectar()) as con:
            total = con.execute("SELECT COUNT(*) FROM equipos").fetchone()[0]
            activos = con.execute(
                "SELECT COUNT(*) FROM equipos WHERE ultima_vez >= ?",
                (ahora - 900,)).fetchone()[0]
            desconocidos = con.execute(
                "SELECT COUNT(*) FROM equipos WHERE conocido = 0 AND aleatoria = 0"
            ).fetchone()[0]
            aleatorias = con.execute(
                "SELECT COUNT(*) FROM equipos WHERE aleatoria = 1").fetchone()[0]
            ultimo = con.execute(
                "SELECT * FROM escaneos ORDER BY ts DESC LIMIT 1").fetchone()
        return {
            "total": total, "activos": activos, "desconocidos": desconocidos,
            "aleatorias": aleatorias,
            "ultimo_escaneo": dict(ultimo) if ultimo else None,
        }
