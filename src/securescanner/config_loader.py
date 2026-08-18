"""Configuración de Secure-Scanner.

No hay secretos: esta herramienta no habla con ningún servicio de terceros ni
necesita credenciales. Es la segunda de la suite sin `.env`, junto con
Secure-Intel, y conviene que quede dicho para que nadie busque uno que no
existe.

La clave importante de este archivo es `red.rango`, y tiene su propio módulo
de validación (`red.py`) porque es la única de toda la suite que, mal puesta,
hace que la herramienta toque algo que no es tuyo.
"""

from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass
class RedConfig:
    """Qué se escanea. Ver `red.py`: nada de esto entra sin validarse.

    `rango` vacío significa autodetectar de las interfaces de esta máquina, y
    el autodetectado pasa por el MISMO filtro que lo escrito a mano.
    """

    rango: str = ""
    # Prefijo más chico aceptado. /22 son 1024 direcciones, más que cualquier
    # casa. Bajarlo es una decisión consciente y por eso está a la vista.
    prefijo_minimo: int = 22
    # Si no se puede usar arp-scan (falta o no hay permisos), ¿se cae a leer la
    # tabla ARP del sistema? Es un resultado INCOMPLETO y se avisa siempre.
    permitir_degradado: bool = True
    # Resolver el nombre de cada IP por DNS inverso. Es una consulta a tu
    # propio resolutor por equipo, así que es barato, pero queda registrado en
    # el historial del DNS y por eso se puede apagar.
    resolver_nombres: bool = True


@dataclass
class EscaneoConfig:
    # Cada cuántos minutos escanea solo el proceso que queda prendido.
    minutos_entre_escaneos: float = 15
    # Si escanea apenas arranca.
    escanear_al_arrancar: bool = True
    # Cuántos días sin ver a un equipo CONOCIDO para avisar que se fue. Solo
    # los conocidos: que se vaya un celular de visita no es noticia, que se
    # vaya tu NAS sí.
    dias_para_darlo_por_ido: float = 7


@dataclass
class PuertosConfig:
    """Fase 3: qué corre en cada equipo, con nmap abajo.

    `perfil` elige un NOMBRE de una lista cerrada que vive en `nmap.py`; acá
    no se escriben argumentos de nmap. Es la regla de siempre: nada se ejecuta
    desde un campo de texto libre. Si esto aceptara `-A --script=vuln`, el
    programa no tendría forma de saber que le están pidiendo algo peligroso.

    Los valores por defecto son deliberadamente lentos. Esto corre programado,
    sin nadie mirando, contra equipos que pueden ser frágiles: hay impresoras
    que se cuelgan y cámaras IP que se reinician ante un barrido rápido.
    """

    habilitado: bool = True
    # "suave" (el de fábrica), "normal" o "solo_puertos". Ver nmap.PERFILES.
    perfil: str = "suave"
    # Cuántos equipos por tanda. Mil puertos con -T2 tarda minutos por equipo:
    # de a cinco, en unas horas pasó por todos sin ocupar la red.
    equipos_por_vuelta: int = 5
    # Cada cuánto se le vuelve a mirar los puertos a un mismo equipo.
    horas_entre_escaneos: float = 24
    # Solo se escanean equipos vistos en las últimas N horas: mirarle los
    # puertos a uno que no está en la red es esperar el timeout de nmap contra
    # una IP muerta.
    horas_de_actividad: float = 2


@dataclass
class BaseConfig:
    ruta: str = "data/inventario.db"


@dataclass
class DashboardConfig:
    host: str = "127.0.0.1"
    # 8894 para no chocar: 8888/8889 SecureProxy, 8890 SecureDNS, 8891
    # SecureVPN, 8892 SecureHIPS, 8893 Secure-Intel, 8899 SecureCenter.
    port: int = 8894


@dataclass
class Config:
    red: RedConfig = field(default_factory=RedConfig)
    escaneo: EscaneoConfig = field(default_factory=EscaneoConfig)
    puertos: PuertosConfig = field(default_factory=PuertosConfig)
    base: BaseConfig = field(default_factory=BaseConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)

    def resolve_path(self, relativo: str) -> Path:
        ruta = Path(relativo)
        return ruta if ruta.is_absolute() else PROJECT_ROOT / ruta


def _seccion(clase, crudo: dict, nombre: str):
    """Arma una sección sin morir por un YAML imperfecto.

    Misma lógica que en SecureDNS: una sección comentada entera devuelve None
    y no `{}`, y una clave que no existe se avisa y se ignora en vez de cortar
    el arranque. Quedarse sin la herramienta por una línea de más es una
    reacción desproporcionada.
    """
    datos = crudo.get(nombre) or {}
    if not isinstance(datos, dict):
        print(f"[Secure-Scanner] la sección '{nombre}' no es un mapa; se ignora")
        return clase()
    validas = {campo.name for campo in fields(clase)}
    for clave in sorted(set(datos) - validas):
        print(f"[Secure-Scanner] config.yaml: '{nombre}.{clave}' no existe, se ignora")
    return clase(**{k: v for k, v in datos.items() if k in validas})


def load_config(ruta: str | None = None) -> Config:
    if ruta is None:
        ruta = str(PROJECT_ROOT / "config" / "config.yaml")
    crudo: dict = {}
    if Path(ruta).exists():
        with open(ruta, "r", encoding="utf-8") as f:
            crudo = yaml.safe_load(f) or {}
    return Config(
        red=_seccion(RedConfig, crudo, "red"),
        escaneo=_seccion(EscaneoConfig, crudo, "escaneo"),
        puertos=_seccion(PuertosConfig, crudo, "puertos"),
        base=_seccion(BaseConfig, crudo, "base"),
        dashboard=_seccion(DashboardConfig, crudo, "dashboard"),
    )
