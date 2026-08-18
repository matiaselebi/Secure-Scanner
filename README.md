# Secure-Scanner

Qué hay conectado en tu red, y **desde cuándo**.

## Qué hace

Descubre los equipos de tu red con `arp-scan` y arma un **inventario que
persiste**: por cada dispositivo guarda la primera y la última vez que se lo
vio, su fabricante, su nombre de red y el historial de direcciones IP que tuvo.

El inventario es el producto, no el escaneo. Un escaneo te dice quién está
conectado ahora, y eso lo hace cualquier app del teléfono: mirás una lista de
nombres crípticos y no sabés cuáles son nuevos. La columna "primera vez" es la
que contesta la única pregunta que importa de verdad: **¿esto estuvo siempre o
apareció hoy?**

Usa ARP y no un barrido de pings porque ARP no se puede esconder: un equipo con
el firewall cerrado no contesta un ping, pero si está en la red tiene que
contestar ARP. Un barrido de pings deja afuera justo a los equipos más
cerrados, que suelen ser los que más importa ver.

## Qué NO hace

- **No escanea puertos con intensidad alta.** Nmap corre con `-T2`, los mil
  puertos comunes y detección de versión suave, nunca con `-A` ni con scripts
  NSE. Esto corre programado y sin nadie mirando, contra equipos que pueden
  ser frágiles: hay impresoras que se cuelgan y cámaras que se reinician ante
  un barrido rápido.
- **No sale de tu red.** ARP no cruza routers. No es una limitación, es el
  alcance.
- **No escanea nada que no sea una red privada.** Ver abajo.
- **No arregla las MAC aleatorias**, porque no se puede. Los teléfonos
  modernos inventan una dirección por red y algunos la rotan: eso se ve como
  equipos que aparecen y desaparecen. Lo que sí hace es reconocerlas y
  mostrarlas aparte, para que "apareció un equipo desconocido" signifique algo
  en vez de ser el ruido de fondo de los celulares de la casa.

## La guarda del rango

Escanear tu red es normal. Escanear la de otro no lo es, y no hace falta mala
intención para hacerlo: alcanza con un dígito de más en el config y una
herramienta que obedece sin preguntar.

Por eso el rango pasa por tres filtros antes de que salga un solo paquete, y
los tres están fijados con tests:

1. **Tiene que ser una red privada** (10.x, 172.16-31.x, 192.168.x). Cualquier
   otra cosa se rechaza con el motivo. No se corrige ni se recorta.
2. **Tiene que ser chica.** El tope por defecto es /22 (1024 direcciones). Un
   /8 son dieciséis millones: eso no es escanear tu red, es otra cosa.
3. **Lo autodetectado pasa por el mismo filtro.** Si la máquina tiene una IP
   pública en alguna interfaz, ese rango se rechaza igual.

El CI comprueba las dos cosas contra el script de verdad: que se niegue con un
rango público y que acepte uno privado.

### Autodetección: Linux y Windows se leen distinto

Si `red.rango` está vacío, el rango sale de las interfaces de esta máquina. En
Linux se lee de `ip -o addr`, que escribe `inet 192.168.1.5/24`. En Windows se
lee de `ipconfig`, que **no** escribe eso: escribe la dirección y la máscara en
dos líneas separadas, en decimal, y con la etiqueta traducida al idioma del
sistema.

Durante un tiempo se le aplicaba el patrón de Linux a las dos salidas, así que
en Windows la autodetección devolvía **siempre** una lista vacía y el scanner
se moría al arrancar con "no encontré ninguna red privada". Con un rango escrito
a mano andaba, así que el problema solo aparecía en la instalación recién hecha,
que es la peor forma de fallar.

Ahora cada uno se parsea con lo suyo. La salida de `ipconfig` se empareja por
posición y por la forma del número (una máscara es `255.` seguido de unos y
después ceros, sin huecos), no por el texto de la etiqueta: `Subnet Mask` y
`Máscara de subred` se escriben distinto, pero `255.255.255.0` se escribe igual
en todos los idiomas.

### En Windows no hay `arp-scan`, y no hace falta

`arp-scan` es de Linux. El panel decía "instalá arp-scan (sudo apt install
arp-scan)" en todos lados, y en Windows eso es mandar a alguien a un comando
que no existe, con un gestor de paquetes que no tiene, y un permiso que Windows
no usa. Se lo intenta, falla, y la conclusión razonable es que el programa está
roto.

Cuando hay varias interfaces, Secure-Scanner elige la red que contiene la IP
de la ruta predeterminada. Así no confunde el Wi-Fi real con adaptadores de
VirtualBox, WSL o una VPN que Windows haya listado antes. `red.rango` sigue
teniendo prioridad cuando se quiere elegir una red a mano.

Ahora hay un **barrido propio** que hace lo mismo sin instalar nada: toca cada
dirección del rango y después lee la tabla ARP del sistema.

El truco es que **no importa si el equipo contesta**. Para mandarle cualquier
paquete a una IP de tu misma red, el sistema operativo primero tiene que
averiguar su MAC, y para eso manda una petición ARP. Un equipo con el firewall
cerrado que descarta el ping igual contesta el ARP, porque si no contestara no
podría recibir nada de nadie. O sea que el ping es el **disparador**, no la
medición: se toca todo para forzar la resolución, y después la tabla ARP queda
llena.

Lo que lo hace peor que `arp-scan`, dicho de frente para no venderlo como
igual: es más lento (son 254 procesos en vez de un barrido de paquetes),
depende del stack del sistema en vez de mandar ARP directo, y un equipo que se
prenda justo después del barrido no aparece. Donde `arp-scan` esté, se usa
`arp-scan`.

El orden es: `arp-scan`, barrido propio, y recién ahí la tabla ARP pelada. Esa
última es la que hay que mirar con desconfianza (solo tiene los equipos con los
que esta máquina habló hace poco) y por eso el panel dice siempre cuál se usó.

## Instalación

    python3 -m venv venv
    venv/bin/pip install -r requirements.txt
    sudo apt install arp-scan        # opcional pero recomendado

En Debian conviene instalar también `nmap`. En Windows no hace falta instalar
`arp-scan`; el barrido propio lo reemplaza. Nmap para Windows es opcional y el
panel muestra claramente si está disponible.

Sin `arp-scan` funciona igual, en modo degradado: se lee la tabla ARP del
sistema. **No es lo mismo y el panel lo dice siempre**, porque la tabla ARP
solo tiene los equipos con los que esta máquina habló hace poco.

## Uso

    ./securescanner.sh              # menú (SecureScanner.bat en Windows)
    python scripts/escanear.py          # un escaneo de descubrimiento
    python scripts/escanear_puertos.py  # una tanda de nmap
    python scripts/run_scanner.py   # panel en 127.0.0.1:8894 + escaneo periódico

`arp-scan` necesita root. El menú pide `sudo` solo para el escaneo, no para el
panel: un panel corriendo como root es superficie de más por comodidad.

## Puertos y servicios

Nmap corre por tandas: cinco equipos por vuelta, uno cada veinticuatro horas,
y solo contra equipos vistos en las últimas dos horas (mirarle los puertos a
uno apagado es esperar el timeout contra una IP muerta). Se lee su salida
**XML**, que es un formato con esquema publicado, y no la de pantalla, que
cambia entre versiones sin aviso.

El perfil se elige por **nombre** de una lista cerrada que vive en el código.
El config nunca escribe argumentos de nmap: si aceptara texto libre, un
`-A --script=vuln` pasaría sin que el programa pueda saber que le están
pidiendo algo peligroso.

Los puertos se guardan por MAC, igual que todo lo demás, así que sobreviven a
un cambio de IP. Y un puerto que se cierra **no se borra**: queda con su fecha
vieja, porque "esto estuvo abierto tres meses y se cerró ayer" es un dato.

## Qué cambió

El inventario contesta "¿esto estuvo siempre?". Las novedades contestan la
pregunta que uno se hace de verdad al abrir el panel: **"¿qué cambió desde la
última vez que miré?"**. Se guardan seis tipos de cambio: un equipo nuevo, un
puerto que apareció, uno que se cerró, un servicio que cambió de versión, un
equipo conocido que dejó de aparecer, y un cambio de IP.

Un equipo nuevo con MAC aleatoria entra con gravedad baja. No se esconde,
porque no toda MAC aleatoria es un celular conocido, pero tampoco puede pesar
lo mismo que uno con MAC real que apareció de la nada: en una casa con tres
celulares eso es ruido de fondo permanente, y una lista donde el 90% es ruido
no la mira nadie.

Marcar como visto **no borra**: saca de "lo que hay para mirar" y deja en el
historial.

## En SecureCenter

Las novedades entran a la correlación por un adaptador, como una fuente más.
Aporta un indicador que ninguna otra tiene: **el equipo de la casa como
entidad propia**. SecureDNS y Pi-hole ven direcciones IP; el scanner es el
único que sabe que la .41 de hoy y la .23 de ayer son el mismo aparato, y que
ese aparato se llama "la impresora".

## Estado

Las cinco fases hechas.
