"""El panel: el inventario, que es el producto.

POR QUÉ TIENE PANEL DESDE LA FASE 2

Porque el inventario es exactamente la clase de cosa que no sirve de nada si
no se puede mirar. Una base con veinte MAC y sus fechas es un archivo; la
misma base con una columna "desde cuándo" ordenada es lo que te hace decir
"¿y esto qué es, desde ayer?".

LAS DEFENSAS SON LAS MISMAS QUE LAS DE LOS DEMÁS PANELES

Escucha en 127.0.0.1, y loopback no quiere decir seguro: cualquier página que
visites le puede mandar pedidos desde tu navegador. Entonces se valida el
`Host` (contra DNS rebinding), las acciones son POST y se rechazan si vienen
de otro origen (CSRF), y todo lo que sale a la página va escapado.

Acá lo que se puede tocar es ponerle alias a un equipo y marcarlo como
conocido. Parece inofensivo comparado con apagar un firewall, y no lo es: sin
CSRF, cualquier web podría marcar como "conocido" al equipo que acaba de
aparecer en tu red, que es justo la señal que este proyecto existe para dar.
"""

import html
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ESTILOS = """<style>
a{color:#8fb8e8}
body{background:#0f1115;color:#e6e6e6;font-family:Segoe UI,sans-serif;margin:0;padding:2rem}
h1{margin:0 0 .2rem} .sub{color:#8b93a7;margin:0 0 1.5rem}
.caja{background:#161922;border:1px solid #2a2e37;border-radius:10px;padding:1rem 1.2rem;margin-bottom:1.2rem}
table{width:100%;border-collapse:collapse} th,td{padding:.45rem .6rem;text-align:left}
th{color:#8b93a7;font-weight:600;border-bottom:1px solid #2a2e37}
tr+tr td{border-top:1px solid #22262f}
.mono{font-family:Consolas,monospace}
.chip{display:inline-block;padding:.1rem .5rem;border-radius:99px;font-size:.8rem}
.chip.bien{background:#1d3527;color:#7bd88f}
.chip.alerta{background:#3a3320;color:#e3b341}
.chip.mal{background:#3a2020;color:#ff8a8a}
.chip.gris{background:#22262f;color:#8b93a7}
.tarjetas{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.2rem}
.tarjeta{flex:1;min-width:150px;background:#161922;border:1px solid #2a2e37;
         border-radius:10px;padding:.8rem 1rem}
.tarjeta .n{font-size:1.6rem;font-weight:600;font-family:Consolas,monospace}
.tarjeta .t{color:#8b93a7;font-size:.85rem}
.aviso{background:#3a3320;border:1px solid #6b5a2f;border-radius:8px;padding:.7rem 1rem;margin-bottom:1rem}
input,button{background:#1a1d24;color:#e6e6e6;border:1px solid #2a2e37;
             border-radius:6px;padding:.35rem .6rem;font-family:inherit}
button{cursor:pointer}
</style>"""


def _fecha(ts) -> str:
    if not ts:
        return "-"
    try:
        return time.strftime("%d/%m/%Y %H:%M", time.localtime(float(ts)))
    except (TypeError, ValueError, OSError):
        return "-"


def _hace(ts) -> str:
    """Hace cuánto, en palabras. Es lo que uno lee de verdad."""
    if not ts:
        return "-"
    segundos = max(0, time.time() - float(ts))
    if segundos < 120:
        return "recién"
    if segundos < 3600:
        return f"hace {int(segundos // 60)} min"
    if segundos < 86400:
        return f"hace {int(segundos // 3600)} h"
    return f"hace {int(segundos // 86400)} días"


def _nombre(equipo: dict) -> str:
    """Cómo se muestra un equipo: alias, hostname, o la MAC pelada.

    En ese orden porque el alias lo pusiste vos y es lo que entendés; el
    hostname lo eligió el fabricante y a veces sirve; la MAC no le dice nada a
    nadie pero siempre está.
    """
    return equipo.get("alias") or equipo.get("hostname") or equipo.get("mac", "")


class ManejadorPanel(BaseHTTPRequestHandler):
    inventario = None
    escanear = None          # callable que hace una vuelta
    diagnostico = None       # callable con estado de red y herramientas
    server_version = "SecureScanner"

    def log_message(self, *_a):
        pass

    # ------------------------------------------------------------ defensas

    def _host_permitido(self) -> bool:
        """Contra DNS rebinding: un nombre que resuelve a 127.0.0.1 hace que
        el navegador trate a este panel como mismo origen, y ahí puede LEER
        las respuestas. Acá lo que hay para leer es el inventario de tu red."""
        host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        return host in ("127.0.0.1", "localhost", "::1", "[::1]", "")

    def _origen_confiable(self) -> bool:
        """Contra CSRF: solo se aceptan acciones que salieron de esta página."""
        for cabecera in ("Origin", "Referer"):
            valor = self.headers.get(cabecera)
            if valor:
                host = (urlsplit(valor).hostname or "").lower()
                return host in ("127.0.0.1", "localhost", "::1")
        # Sin Origin ni Referer no se puede saber, así que no se acepta. Un
        # navegador manda al menos uno de los dos en un POST de formulario.
        return False

    def _rechazar(self, codigo: int, mensaje: str) -> None:
        cuerpo = mensaje.encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    # -------------------------------------------------------------- ruteo

    def do_GET(self):
        if not self._host_permitido():
            return self._rechazar(400, "Host no permitido")
        ruta = urlsplit(self.path).path
        if ruta == "/":
            return self._pagina()
        if ruta.startswith("/equipo/"):
            return self._pagina_equipo(ruta[len("/equipo/"):])
        return self._rechazar(404, "no existe")

    def do_POST(self):
        if not self._host_permitido():
            return self._rechazar(400, "Host no permitido")
        if not self._origen_confiable():
            return self._rechazar(403, "pedido de otro origen")
        largo = int(self.headers.get("Content-Length") or 0)
        datos = parse_qs(self.rfile.read(largo).decode("utf-8", "replace"))
        ruta = urlsplit(self.path).path

        if ruta == "/escanear" and self.escanear is not None:
            # El barrido toca hasta 1024 direcciones y puede tardar. Hacerlo
            # dentro de esta petición deja al navegador cargando hasta que
            # termina. El cerrojo compartido de run_scanner evita que este
            # hilo se superponga con otro escaneo.
            threading.Thread(target=self.escanear, daemon=True).start()
            return self._volver()
        if ruta == "/alias":
            self.inventario.poner_alias(datos.get("mac", [""])[0],
                                        datos.get("alias", [""])[0])
            return self._volver()
        if ruta == "/vistas":
            self.inventario.marcar_vistas()
            return self._volver()
        if ruta == "/conocido":
            self.inventario.marcar_conocido(
                datos.get("mac", [""])[0],
                datos.get("valor", ["1"])[0] == "1")
            return self._volver()
        return self._rechazar(404, "no existe")

    def _volver(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def _mandar(self, html_texto: str) -> None:
        cuerpo = html_texto.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    # ------------------------------------------------------------- páginas

    def _pagina(self) -> None:
        resumen = self.inventario.resumen()
        equipos = self.inventario.equipos()
        ultimo = resumen["ultimo_escaneo"] or {}
        diagnostico = self.diagnostico() if self.diagnostico else {}

        partes = [
            "<!doctype html><html lang='es'><head><meta charset='utf-8'>",
            "<title>Secure-Scanner</title>", ESTILOS, "</head><body>",
            "<h1>Secure-Scanner</h1>",
            "<p class='sub'>Qué hay conectado en tu red, y desde cuándo.</p>",
        ]

        if ultimo.get("aviso"):
            partes.append(f"<div class='aviso'>{html.escape(ultimo['aviso'])}</div>")

        if diagnostico:
            ocupado = ("<span class='chip alerta'>escaneando ahora</span>"
                       if diagnostico.get("ocupado") else
                       "<span class='chip bien'>listo</span>")
            nmap_clase = "bien" if diagnostico.get("nmap") else "gris"
            partes.append(
                "<div class='caja'><b>Diagnóstico:</b> "
                f"{ocupado} · red <span class='mono'>"
                f"{html.escape(diagnostico.get('rango') or '-')}</span> "
                f"({html.escape(diagnostico.get('origen') or 'sin detectar')}) · "
                f"descubrimiento: {html.escape(diagnostico.get('descubrimiento') or '-')} · "
                f"puertos: <span class='chip {nmap_clase}'>"
                f"{html.escape(diagnostico.get('nmap_detalle') or '-')}</span>"
                + (f"<br>{html.escape(diagnostico['error_rango'])}"
                   if diagnostico.get("error_rango") else "")
                + (f"<br><span style='color:#8b93a7'>"
                   f"{html.escape(diagnostico['nmap_ayuda'])}</span>"
                   if diagnostico.get("nmap_ayuda") else "")
                + "</div>")

        partes.append("<div class='tarjetas'>")
        for numero, texto in (
            (resumen["total"], "equipos conocidos en total"),
            (resumen["activos"], "vistos en los últimos 15 min"),
            (resumen["desconocidos"], "sin marcar como conocidos"),
            (resumen["aleatorias"], "con MAC aleatoria (celulares)"),
            (self.inventario.sin_ver(), "novedades sin mirar"),
        ):
            partes.append(f"<div class='tarjeta'><div class='n'>{numero}</div>"
                          f"<div class='t'>{texto}</div></div>")
        partes.append("</div>")

        partes.append("<div class='caja'><b>Último escaneo:</b> ")
        if ultimo:
            partes.append(
                f"{_fecha(ultimo['ts'])} ({_hace(ultimo['ts'])}) · "
                f"{html.escape(ultimo.get('metodo') or '?')} sobre "
                f"{html.escape(ultimo.get('rango') or '?')} · "
                f"{ultimo.get('vistos', 0)} vistos, {ultimo.get('nuevos', 0)} nuevos")
        else:
            partes.append("todavía no se escaneó nada")
        if diagnostico.get("ocupado"):
            partes.append(" <button disabled>Escaneo en curso</button></div>")
        else:
            partes.append(
                " <form method='post' action='/escanear' style='display:inline'>"
                "<button>Escanear ahora</button></form></div>")

        # Fase 4: lo que cambió va ARRIBA de la lista de equipos, porque es
        # la pregunta que uno se hace al abrir el panel. La lista completa es
        # para cuando ya sabés qué buscar.
        pendientes = self.inventario.novedades(limite=40, solo_sin_ver=True)
        partes.append("<div class='caja'><h3>Qué cambió</h3>")
        if pendientes:
            partes.append("<form method='post' action='/vistas' "
                          "style='display:inline'><button>Ya las vi todas</button>"
                          "</form><table style='margin-top:.6rem'>")
            for n in pendientes:
                clase = {"alta": "mal", "media": "alerta"}.get(n["gravedad"], "gris")
                partes.append(
                    f"<tr><td style='width:5.5rem'>"
                    f"<span class='chip {clase}'>{html.escape(n['gravedad'])}</span></td>"
                    f"<td>{html.escape(n['detalle'])}</td>"
                    f"<td style='width:8rem;color:#8b93a7'>{_hace(n['ts'])}</td></tr>")
            partes.append("</table>")
        else:
            # "No cambió nada" y "no se escaneó nunca" no pueden verse igual.
            if ultimo:
                partes.append("<p>nada nuevo desde la última vez que miraste.</p>")
            else:
                partes.append("<p>todavía no se escaneó nada, así que no hay "
                              "con qué comparar.</p>")
        partes.append("</div>")

        partes.append("<div class='caja'><table><tr>"
                      "<th>Equipo</th><th>IP</th><th>MAC</th><th>Fabricante</th>"
                      "<th>Primera vez</th><th>Última vez</th><th></th></tr>")
        for e in equipos:
            chips = []
            if e["aleatoria"]:
                # Se dice por qué aparece y desaparece, en vez de dejar que
                # parezca un intruso intermitente.
                chips.append("<span class='chip gris' title='MAC inventada por "
                             "privacidad: el equipo cambia de dirección solo'>"
                             "aleatoria</span>")
            if e["conocido"]:
                chips.append("<span class='chip bien'>conocido</span>")
            else:
                chips.append("<span class='chip alerta'>sin marcar</span>")
            mac = html.escape(e["mac"])
            partes.append(
                f"<tr><td><a href='/equipo/{mac}'>{html.escape(_nombre(e))}</a> "
                f"{' '.join(chips)}</td>"
                f"<td class='mono'>{html.escape(e['ip'] or '-')}</td>"
                f"<td class='mono'>{mac}</td>"
                f"<td>{html.escape(e['fabricante'] or '-')}</td>"
                f"<td>{_fecha(e['primera_vez'])}</td>"
                f"<td>{_hace(e['ultima_vez'])}</td>"
                f"<td><form method='post' action='/conocido'>"
                f"<input type='hidden' name='mac' value='{mac}'>"
                f"<input type='hidden' name='valor' value='{0 if e['conocido'] else 1}'>"
                f"<button>{'Desmarcar' if e['conocido'] else 'Es conocido'}</button>"
                f"</form></td></tr>")
        if not equipos:
            partes.append("<tr><td colspan='7'>todavía no hay nada. Apretá "
                          "«Escanear ahora».</td></tr>")
        partes.append("</table></div></body></html>")
        self._mandar("".join(partes))

    def _pagina_equipo(self, mac: str) -> None:
        equipo = self.inventario.equipo(mac)
        if equipo is None:
            return self._rechazar(404, "no conozco ese equipo")
        direcciones = self.inventario.direcciones_de(mac)
        seguro = html.escape(mac)
        partes = [
            "<!doctype html><html lang='es'><head><meta charset='utf-8'>",
            f"<title>{html.escape(_nombre(equipo))}</title>", ESTILOS,
            "</head><body><p><a href='/'>&larr; volver</a></p>",
            f"<h1>{html.escape(_nombre(equipo))}</h1>",
            f"<p class='sub mono'>{seguro}</p>",
            "<div class='caja'>",
            f"<p>Fabricante: {html.escape(equipo['fabricante'] or 'desconocido')}</p>",
            f"<p>Nombre de red: {html.escape(equipo['hostname'] or '-')}</p>",
            f"<p>Primera vez: {_fecha(equipo['primera_vez'])}</p>",
            f"<p>Última vez: {_fecha(equipo['ultima_vez'])} ({_hace(equipo['ultima_vez'])})</p>",
            f"<p>Veces visto: {equipo['veces']}</p>",
            "<form method='post' action='/alias'>"
            f"<input type='hidden' name='mac' value='{seguro}'>"
            f"<input name='alias' placeholder='ponele un nombre' "
            f"value='{html.escape(equipo['alias'] or '')}'>"
            "<button>Guardar</button></form>",
            "</div>",
        ]

        puertos = self.inventario.puertos_de(mac)
        partes.append("<div class='caja'><h3>Puertos abiertos</h3>")
        if puertos:
            partes.append("<table><tr><th>Puerto</th><th>Servicio</th>"
                          "<th>Producto</th><th>Visto por primera vez</th>"
                          "<th>Última vez</th></tr>")
            for p in puertos:
                producto = f"{p['producto']} {p['version']}".strip()
                # Un puerto que dejó de verse NO se borra: que estuvo abierto
                # tres meses y se cerró ayer es un dato. Se marca en vez de
                # desaparecer.
                viejo = (p["ultima_vez"] < (self.inventario.ultimo_escaneo_de_puertos()
                                            or {}).get("ts", 0) - 1)
                chip = ("<span class='chip gris'>ya no se ve</span>" if viejo else "")
                partes.append(
                    f"<tr><td class='mono'>{p['puerto']}/{html.escape(p['protocolo'])} "
                    f"{chip}</td>"
                    f"<td>{html.escape(p['servicio'] or '-')}</td>"
                    f"<td>{html.escape(producto or '-')}</td>"
                    f"<td>{_fecha(p['primera_vez'])}</td>"
                    f"<td>{_hace(p['ultima_vez'])}</td></tr>")
            partes.append("</table>")
        else:
            ultimo = self.inventario.ultimo_escaneo_de_puertos()
            if ultimo is None:
                partes.append("<p>todavía no se le miraron los puertos.</p>")
            elif ultimo.get("error"):
                # "No tiene puertos abiertos" y "no pude escanear" son cosas
                # muy distintas y no pueden verse igual.
                partes.append("<p>no pude escanear: "
                              f"{html.escape(ultimo['error'])}</p>")
            else:
                partes.append("<p>ninguno abierto entre los mil más comunes.</p>")
        partes.append("</div>")

        partes.append("<div class='caja'><h3>Historial de direcciones</h3><table>"
                      "<tr><th>IP</th><th>Desde</th><th>Hasta</th></tr>")
        for d in direcciones:
            partes.append(f"<tr><td class='mono'>{html.escape(d['ip'])}</td>"
                          f"<td>{_fecha(d['desde'])}</td>"
                          f"<td>{_fecha(d['hasta'])}</td></tr>")
        partes.append("</table></div></body></html>")
        self._mandar("".join(partes))


def build_dashboard_server(host: str, port: int, inventario, escanear=None,
                           diagnostico=None):
    clase = type("ManejadorConfigurado", (ManejadorPanel,), {
        "inventario": inventario, "escanear": staticmethod(escanear) if escanear else None,
        "diagnostico": staticmethod(diagnostico) if diagnostico else None,
    })
    return ThreadingHTTPServer((host, port), clase)
