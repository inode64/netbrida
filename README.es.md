# netbrida

**Encuentra qué falla en tu red con una sola orden, en vez de ir a la web de cada equipo.**

[English](README.md) | [Español](README.es.md)

Cada switch, SAI, impresora y cámara tiene su propia web, con su usuario y sus menús. netbrida lee y gestiona
[equipos de muchas marcas](#familias) con las mismas órdenes, sin instalar nada en ellos. Puede usarlo una persona, un
script o un asistente de IA, y tú eliges qué puede hacer el asistente en cada equipo.

![Una sesión de terminal: netbrida net fleet lista cinco equipos y muestra que el puerto de Till 2 está caído y que el
SAI necesita una batería; después, un usuario que no puede leer la configuración consulta el estado del SAI por MCP, y
se le deniega desactivar el puerto de la caja](assets/demo.svg)

Los equipos de esta sesión son simulados; las respuestas son las de netbrida. La primera orden, del administrador,
encuentra una caja (`Till 2`) sin enlace y un SAI que necesita una batería nueva, entre equipos de cinco marcas. Las
demás son de un usuario que no puede leer las contraseñas, con
[un cliente MCP para la terminal](https://github.com/f/mcptools) que pide a netbrida lo que pediría un asistente de IA.
La configuración le da acceso `read`, así que ve el SAI y no puede apagar un puerto.

## Inicio rápido

En Debian y Ubuntu, en x86-64, con las direcciones de tus equipos y su comunidad SNMP de solo lectura:

```sh
curl -fLO https://github.com/inode64/netbrida/releases/latest/download/netbrida_amd64.deb
sudo apt install ./netbrida_amd64.deb
sudo sh -c 'umask 077; set -C; mkdir -p /etc/netbrida; cat > /etc/netbrida/netbrida.yaml' <<'END'
global:
  user: admin
  snmp: {community: public}
devices:
  sw-office: {address: 192.0.2.10, type: switch}
  ups-rack: {address: 192.0.2.20, type: ups}
  printer-1: {address: 192.0.2.30, type: printer}
END
sudo netbrida net fleet
```

Eso solo lee, y no necesita contraseña. Un equipo que no responde por SNMP también aparece, por el puerto de su web. Las
funciones que inician sesión en un equipo necesitan su contraseña: consulta [Configuración](#configuración).
`netbrida functions switch` lista lo que hay para un switch, y [Servidor MCP](#servidor-mcp) explica cómo conectar un
asistente.

En las [versiones publicadas](https://github.com/inode64/netbrida/releases/latest) hay también un paquete para arm64 y
un archivo con el programa para otras distribuciones. También puedes [instalarlo en Gentoo](#gentoo) o
[compilarlo](#compilar-desde-el-código-fuente).

netbrida guarda las contraseñas de tu red. Están en su configuración, en la máquina donde se ejecuta, en ficheros que
se niega a usar si los puede leer alguien más que su dueño, y su salida muestra `<PASSWORD>` en su lugar. Un asistente
que pueda ejecutar órdenes allí con ese usuario podría leerlas, así que
[dale solo el servidor MCP](#servidor-mcp).

netbrida es joven: su primer commit es del 4 de diciembre de 2026. Su autor lo usa en producción a diario, pero algunas
familias, y la mayoría de las funciones que cambian un equipo, solo se han probado con equipos simulados: consulta
[Familias](#familias). El [registro de cambios](CHANGELOG.md) cuenta qué cambia en cada versión, y
[SECURITY.md](SECURITY.md) cómo comunicar una vulnerabilidad en privado.

## Contenido

- [Requisitos](#requisitos)
- [Gentoo](#gentoo)
- [Compilar desde el código fuente](#compilar-desde-el-código-fuente)
- [Configuración](#configuración)
- [Línea de órdenes](#línea-de-órdenes)
- [Monitor](#monitor)
- [Historial](#historial)
- [Métricas](#métricas)
- [Servidor MCP](#servidor-mcp)
- [Familias](#familias)
- [Seguridad](#seguridad)
- [Desarrollo](#desarrollo)
- [Licencia](#licencia)

## Requisitos

- **Go 1.27.5 o posterior y Make** para compilar. Los binarios se generan sin CGO y no
  necesitan Go instalado para ejecutarse.
- **Python 3, Node.js y pnpm 12** solo para instalar las herramientas de análisis que usa `make check`.

## Gentoo

El [overlay inode64](https://github.com/inode64/inode64-overlay), que está en la lista oficial de repositorios, tiene
la última versión. Como root (en arm64, escribe `~arm64`):

```sh
emerge --ask --noreplace app-eselect/eselect-repository dev-vcs/git
eselect repository enable inode64-overlay
emaint sync -r inode64-overlay
echo 'net-analyzer/netbrida ~amd64' >> /etc/portage/package.accept_keywords/netbrida
emerge --ask net-analyzer/netbrida
```

Instala `/usr/bin/netbrida`, la descripción para otras herramientas y los servicios del [monitor](#monitor), que no
activa ni arranca. Escribe `/etc/netbrida/netbrida.yaml` como en el [inicio rápido](#inicio-rápido): hay un ejemplo
comentado en `/usr/share/doc/netbrida-*`.

Eso instala la última versión. Para compilar en su lugar la rama `main` actual, acepta `net-analyzer/netbrida **`.

## Compilar desde el código fuente

```sh
git clone https://github.com/inode64/netbrida.git
cd netbrida
make build
sudo make install
```

El binario se genera en `bin/netbrida` y se instala en `/usr/bin/netbrida`. El destino se
ajusta con `PREFIX` y `BINDIR`; `DESTDIR` sirve para empaquetar.

`make install` pone además [`netbrida.yml`](share/mcp-programs/netbrida.yml) en `/usr/share/mcp-programs`
(`DATADIR`): dice a otras herramientas, como un cuadro de mando o un recolector, cómo arrancar el
[servidor MCP](#servidor-mcp) para un cliente y cómo leer las [métricas](#métricas).

Make usa `GOAMD64=v1` por defecto para mantener la compatibilidad con CPU x86-64 antiguas.
Tras `make build VERSION=v1.2.3`, comprueba esa compilación con `bin/netbrida --version`.
Tras instalarla, usa `netbrida --version` para comprobar la copia que encuentra el shell.

## Configuración

netbrida lee `/etc/netbrida/netbrida.yaml`, o el fichero que indiquen `-c` o `NETBRIDA_CONFIG`.
[`examples/netbrida.yaml`](examples/netbrida.yaml) es un ejemplo comentado.

```yaml
global:
  user: admin
  password_file: /etc/netbrida/secrets/switches.pass
  mcp:
    access: read
devices:
  core-switch:
    address: 192.0.2.1
    type: switch
    description: Switch principal
    tags: [core, rack-1]
    mcp:
      access: write
clients:
  helpdesk:
    access: admin
    log: /var/log/netbrida/mcp-helpdesk.log
```

- **`global`** contiene el `user` y la `password` (o `password_file`) por defecto, el `access` MCP
  por defecto y el `log` de llamadas MCP, la dirección `server` por la que los equipos llegan a este
  servidor (por defecto, la de origen de la ruta hacia cada equipo), el directorio `backups` y el
  directorio `state` de las auditorías de la LAN (rutas absolutas; por defecto `/var/lib/netbrida/backups` y
  `/var/lib/netbrida/state`), la base de datos del [`history`](#historial) de lo que encontraron, la base de
  concesiones `dhcp` y los servidores `dns` con los que se resuelve un nombre, la `community`
  SNMP (o `community_file`), las direcciones `management` que quedan autorizadas al endurecer, los
  `closed_services`, `telnet` y `http`, que `management-audit` informa abiertos en cualquier equipo, y en `lan`
  lo que las auditorías de la LAN dan por normal: `expected` lista las `macs` que pueden tener ciertas
  `ips` (direcciones o prefijos IPv4 o IPv6), y `uplinks` el `switch` y el `port` hacia este servidor, `shared_ports`
  aquellos de los que cuelgan varios equipos a propósito y `max_port_macs` cuántas MAC puede tener cualquier
  otro puerto de acceso, `stp_root` la raíz del spanning tree y `stp_instance_roots` la de una instancia MSTP que
  tiene otra, `scanners` los equipos a los que `arp-watch` deja barrer, `hosts` los equipos cuya dirección, MAC y
  puerto de switch comprueba `arp-audit`, `change_exempt` los equipos cuya dirección o MAC puede cambiar sin
  hallazgo, `dhcp_ranges` los rangos que reparte el servidor DHCP de este servidor y `dhcp_exempt` los equipos
  que pueden usarlos sin concesión, `known` los equipos que nunca se avisan como estaciones nuevas,
  `dhcp_servers`, `dns_servers`, `ipv6_routers` y `dhcpv6_servers` los
  servidores que permite `rogue-audit`, `gateways` y `prefixes` los routers y las redes que esos servidores pueden dar
  a los equipos, y en `monitor` cómo [`netbrida monitor`](#monitor) ejecuta las auditorías de la LAN y avisa.
- **`devices`** tiene una entrada por equipo: `address` (una IP o un nombre, con el puerto de su web si es otro,
  como `192.0.2.1:8443`), `type` (`switch`, `ups`, `bmc`, `radio`, `camera`, `printer`, `nas`, `phone` o `unifi`),
  `family` opcional (los switches se reconocen por su página de login si falta; una `camera` la necesita,
  `dahua`, `hikvision` o `reolink`, y también un `nas`, `synology` o `qnap`; una `printer` sin ella es
  `printer-mib`, y `sharp` lee una Sharp por su web; un `phone` sin ella toma `yealink`, `grandstream`,
  `panasonic` o `sip` del fabricante que nombra su respuesta SIP), `description`, `tags` (palabras en minúscula,
  como un rack, una sede o una función, que `--tag` selecciona en las funciones que actúan sobre varios
  equipos), su propio `user` y `password`/`password_file`, su propio `snmp` con la `community` o el
  `community_file` de un equipo que no usa la global, su propio `mcp.access`, `ssh.known_hosts`,
  `tls.ca_file` o `tls.skip_verify`, los ajustes `telnet.eol` o de algoritmos `ssh` para las consolas que los
  necesitan, el `sip.port` de un teléfono que no contesta SIP en el 5060, el `sip.user` de uno que solo
  contesta al suyo y los `open_services` de `closed_services` que puede dejar abiertos. Las impresoras y los NAS
  se leen por SNMP con la comunidad, y los teléfonos por SIP, sin contraseña; una impresora Sharp o un NAS QNAP
  cuya entrada tiene `password` o `password_file` propios se lee en su lugar por su web, y la libreta de
  direcciones de una Kyocera y las funciones web de un teléfono también los necesitan. La contraseña global,
  pensada para los demás tipos, nunca se prueba en su web.
- Para pausar un equipo, añade **`disabled: true`** en su entrada. `devices` y MCP lo muestran como
  `[disabled]`. Se rechazan las órdenes directas, las operaciones en grupo lo omiten aunque lo nombres y
  queda fuera de las métricas de copias. Se sigue validando su configuración y se conservan las copias.
  Quita la clave o ponla a `false` para reactivarlo. `net backup` enumera aparte los equipos omitidos.
  Si todos los seleccionados están desactivados, termina correctamente con cero copias. Si un equipo
  activo está apagado, guarda las demás copias, indica cuál falló y sale con código 1 para que el
  programador pueda avisar.
- **`unifi`** agrupa conexiones a UniFi Network por nombre. Cada una lleva la `address` HTTPS de la
  controladora (host y puerto opcional), el identificador interno `site` y la ruta absoluta `api_key_file`
  a una clave de la API de integración. Para Network independiente usa `standalone: true` (sin el prefijo
  de UniFi OS) o una cuenta local con `user` y `password_file` en lugar de la clave. Los ficheros son
  privados. Usa `tls.ca_file` para confiar en la CA de la controladora. `tls.skip_verify` desactiva la
  verificación de identidad. Cada equipo de tipo `unifi` conserva su dirección y permisos y necesita
  `family` (`ap`, `switch` o `gateway`), `unifi.controller` y una `unifi.mac` única en esa conexión.
  No hereda las credenciales globales. Ver el [ejemplo](examples/netbrida.yaml).
- **`clients`** nombra los clientes MCP que sirve `mcp --client NOMBRE`, como la clave SSH de una
  persona: su `access`, si lo tiene, es el nivel del cliente en todos los equipos y en las funciones de
  red, en lugar del global y del de cada equipo, y su `log`, si lo tiene, sustituye al registro de
  llamadas global. Ver [Servidor MCP](#servidor-mcp).
- **Niveles de acceso**: `none`, `read`, `backup`, `write` y `admin`, en ese orden, y cada uno incluye
  los anteriores. `backup` añade las funciones que copian configuraciones y ficheros del equipo al
  directorio de copias (`backup` y el `download` de las tarjetas de SAI) y el resource `backup://`:
  esas copias guardan contraseñas y claves que `read` nunca muestra. Un equipo sin `mcp.access` hereda
  el global; sin ninguno de los dos, los clientes MCP no lo ven. Las funciones de red usan el nivel
  global. Un cliente seleccionado con su propio `access` tiene ese nivel en todo. La línea de órdenes
  trabaja siempre con `admin`.

La configuración y cada fichero de contraseña o comunidad deben tener modo `0600` o `0400`; si no,
netbrida se niega a leerlos. Un `community_file` vacío deja SNMP sin configurar: para todos los
equipos si es el de `global.snmp`, o solo para el equipo cuya entrada lo nombra. Si algún switch no tiene
comunidad, `arp-audit` comprueba la tabla ARP local y
`resolve` omite la consulta de vecinos por SNMP. Ambos avisan de la omisión. Las órdenes que requieren
SNMP siguen fallando. Si el fichero falta o no se puede leer, se mantiene el error.

Las conexiones SSH (incluido SCP) verifican la clave del equipo con `~/.ssh/known_hosts` del usuario que
ejecuta netbrida. Para usar otro fichero, indica una ruta absoluta en `ssh.known_hosts` del equipo, como
`/etc/netbrida/known_hosts`. El formato es el de OpenSSH, incluidos los nombres de host con hash; las
entradas deben corresponder al `address` configurado. Si el fichero falta o está mal formado, o la clave
es desconocida, ha cambiado o está revocada, la conexión se detiene antes de enviar credenciales. No se
registran claves automáticamente.

Antes de la primera conexión SSH, compara la huella de la clave del equipo con la obtenida por un canal
de confianza, como su consola local. Añade esa clave verificada al fichero `known_hosts` elegido.
`ssh-keyscan` permite recoger una clave, pero no la autentica: no confíes en su salida sin comprobar la
huella por otro canal. Tras un reinicio a fábrica o una rotación de claves, verifica la nueva antes de
actualizar la entrada. Las instalaciones existentes deben registrar las claves antes de usar SSH o SCP.

HTTPS verifica la cadena de certificados, sus fechas de validez y el `address` configurado frente al
subjectAltName del certificado. Por defecto utiliza el almacén de confianza del sistema. Para una CA
privada o un certificado autofirmado del equipo, indica una ruta absoluta a un fichero PEM en
`tls.ca_file`, como `/etc/netbrida/certs/bmc.pem`. Ese equipo solo confiará en certificados cuya cadena
termine en ese fichero. Obtén el fichero por un canal de confianza o verifica su huella por otro canal
antes de utilizarlo. Un fichero ausente o sin certificados utilizables impide crear la sesión; un
certificado no confiable, caducado o con otro nombre se rechaza antes de enviar credenciales por HTTPS.
Los certificados caducados o sin el subjectAltName adecuado deben renovarse en el equipo. Las
instalaciones existentes con certificados autofirmados necesitan configurar esta confianza para usar HTTPS.

> [!IMPORTANT]
> Algunos switches y teléfonos antiguos usan HTTP. Las cámaras Dahua y Hikvision empiezan por HTTP
> y prueban HTTPS si falla la conexión o si el puerto configurado parece requerir TLS. La opción
> `tls.ca_file` controla la verificación del certificado cuando se usa HTTPS. No obliga a usar HTTPS.
> Las cámaras Reolink, los teléfonos Yealink T4xU y posteriores, las impresoras Sharp y Kyocera, los NAS
> QNAP y los BMC Supermicro solo usan HTTPS. Mantén estos equipos en una red de gestión de confianza.
> Un servidor SSH antiguo que solo tiene una clave RSA puede cerrar la conexión al recibir la lista
> completa de algoritmos. En ese caso, indica solo `ssh-rsa` en `ssh.host_key_algorithms`.

Muchos equipos antiguos guardan un certificado autofirmado caducado o que no nombra su dirección, como el
de fábrica de un BMC, y `tls.ca_file` no puede hacerlo válido. Para ellos, y solo para ellos,
`tls.skip_verify: true` en el equipo acepta cualquier certificado: la conexión sigue cifrada, pero nada
prueba que llegue al equipo y no a alguien en medio, así que solo vale en una red de gestión de confianza.
Excluye `tls.ca_file`. Si el equipo lo permite, es preferible renovar su certificado. En esos equipos, una
negociación que el equipo rechaza con una alerta se repite una vez con TLS 1.1 como máximo, que la sesión
conserva: un Yealink T27G con firmware 69.86 rechaza el saludo que Go envía desde TLS 1.2. Un equipo cuyo
certificado se verifica nunca baja de versión.

## Línea de órdenes

```sh
netbrida devices [--type ups] [--tag rack-1]   # equipos, familias y niveles de acceso
netbrida functions [switch|ups|bmc|radio|camera|printer|nas|phone|unifi|network]
netbrida core-switch check               # entra en la web y sale
netbrida core-switch backup              # descarga la configuración al directorio de copias
netbrida core-switch errors              # contadores acumulados de errores y descartes
netbrida core-switch errors --interval 10s --saturation 80
netbrida ups-1 download --remote event.txt --via scp
netbrida core-switch console --commands 'show switch' --commands logout
netbrida core-switch time --name core-switch
netbrida core-switch web --help          # parámetros de una función
netbrida net snmp-sweep --networks 192.0.2.0/24
netbrida net fleet                       # una línea por equipo
netbrida net check                       # login web, de consola y SNMP de cada equipo
netbrida net locate --mac 00:00:5e:00:53:01   # puerto de switch de una MAC, y vecinos LLDP
netbrida net locate --ip 192.0.2.80      # lo mismo para una IP, por las tablas ARP
netbrida net resolve --ip 192.0.2.80     # IP a MAC, con la fuente de cada asociación
netbrida net resolve --mac 00:53:01      # MAC (o fragmento) a todas sus IP conocidas
netbrida net resolve --name office-pc   # nombre DHCP a sus direcciones IP y MAC
netbrida net resolve --regex '(?i)^office-' --local-only  # buscar en IP, MAC y nombre DHCP
netbrida net arp-audit --strict          # ARP spoofing y direcciones cambiadas desde la pasada anterior
netbrida net loop-audit --ports          # tormentas de broadcast, bucles y spanning tree de los switches
netbrida net arp-watch --duration 4m     # escucha ARP y NDP: spoofing, conflictos, redirects
netbrida net arp-learn --duration 24h    # inventario de estaciones; después una nueva es new-station
netbrida net rogue-audit --strict        # servidores DHCP, DNS y DHCPv6 y routers IPv6 no permitidos
netbrida net poison-audit --strict       # equipos que contestan por LLMNR, NBT-NS o mDNS a cualquier nombre
netbrida net management-audit --strict   # comunidades SNMP de fábrica, telnet o HTTP abiertos, claves SSH cambiadas
netbrida net hardening-audit             # protecciones que la configuración guardada de cada switch deja apagadas
netbrida net canary-audit --strict       # quién se conectó a los puertos que el monitor escucha como canario
netbrida net canary-audit --recent 1h --json
netbrida net contain --mac 00:00:5e:00:53:66  # el puerto de switch del que cuelga un equipo, y cómo apagarlo
netbrida net monitor-events --open       # lo que encontró netbrida monitor y sigue abierto
netbrida net history --mac 00:00:5e:00:53:66 --since 720h  # lo que registraron las auditorías de un equipo
netbrida net inventory --tag rack-1      # modelo, número de serie, firmware y última copia
netbrida net clock --type switch --max-drift 5s
netbrida net fleet --json --strict       # termina con estado 3 si el resumen encuentra un problema
```

Usa `--nombre valor` o `--nombre=valor` para los parámetros de las funciones. Los guiones y los
guiones bajos son equivalentes en los nombres. Una opción como `--json` activa la salida JSON.
Para desactivarla explícitamente, usa `--json=false`. Repite un parámetro de lista una vez por
elemento. Si falta alguna lista obligatoria, netbrida lee la primera que falte de la entrada
estándar, un elemento por línea, y omite las líneas en blanco.

```sh
printf '%s\n' '2|AP almacén' '9|Enlace' | netbrida core-switch ports
```

netbrida termina con estado 0 si todo va bien. Devuelve 2 si la CLI rechaza la orden, por
ejemplo por una opción desconocida. Devuelve 1 si falla una función, incluso cuando rechaza un valor
como el de `net history --limit 0`. Una ejecución correcta con `--strict` que encuentra problemas
devuelve 3. [Monitor](#monitor) explica qué problemas abiertos cuentan para `monitor --once` y
`net monitor-events --strict`.

`netbrida completion bash|zsh|fish` imprime un guion de autocompletado para ese shell: completa las órdenes, los
nombres de equipo de la configuración, las funciones que ofrece la familia de cada equipo, sus parámetros y los
valores de `--type`, `--tag`, `--devices` y `--client`. Se carga desde el fichero de arranque del shell:

```sh
source <(netbrida completion bash)       # ~/.bashrc
source <(netbrida completion zsh)        # ~/.zshrc, después de compinit
netbrida completion fish | source        # ~/.config/fish/config.fish
```

## Monitor

`netbrida monitor` ejecuta en orden las auditorías seleccionadas con el intervalo de `global.monitor.every`.
Por defecto ejecuta `arp-watch`, `arp-audit`, `loop-audit` y `poison-audit`. Añade `unifi-audit` si
hay equipos UniFi configurados y `rogue-audit` si se ha definido alguna de `global.lan.dhcp_servers`,
`dns_servers`, `ipv6_routers`, `dhcpv6_servers`, `gateways` o `prefixes`, aunque sea una lista vacía.

Si `global.monitor.audits` contiene alguna entrada, sustituye a esa selección. Incluye ahí
`management-audit` para ejecutarla. Siempre que `canary.ports` tenga puertos se ejecuta también
`canary-audit`, que va justo después de `arp-audit` en el orden de ejecución. El monitor guarda los
problemas en `monitor.json`, en el directorio de estado y solo para el propietario. Puede avisar por
Slack y correo cuando empiezan, persisten o terminan.

```yaml
global:
  monitor:
    every: 5m                    # por defecto; de 1m a 24h
    audits:                      # esta selección sustituye a la predeterminada
      arp-watch: {}
      arp-audit: {}
      loop-audit: {interval: 10s}
      poison-audit: {}
      management-audit: {checks: [snmp, https, services]}   # solo si se lista
    canary:                      # puertos TCP que nada sirve: quien se conecta es una alerta
      addresses: [192.0.2.250]   # de este servidor; sin ellas, todas sus direcciones
      ports: [23, 445, 3389]
    severity: alert              # severidad mínima que se avisa: alert (por defecto) o warning
    remind: 6h                   # volver a avisar mientras dura un problema, 1h como poco; 0 (por defecto) nunca
    retention: 720h              # historial que se conserva, de 1h a 8760h (por defecto 30 días)
    slack:
      webhook_file: /etc/netbrida/secrets/slack.webhook
    email:
      server: smtp.example.net:587
      security: starttls         # por defecto; tls desde el primer byte; none para un relay sin login
      user: netbrida@example.net
      password_file: /etc/netbrida/secrets/smtp.pass
      from: netbrida <netbrida@example.net>
      to: [ops@example.net]
```

`audits` da a cada auditoría los parámetros de la función, con guiones bajos, como lo haría un cliente
MCP. El monitor lee el objeto JSON y rechaza `json`, `strict`, `warnings`, `stations` y `ports`.
`arp-watch` escucha el 80% del periodo salvo que `duration` diga otra cosa, 30 minutos como mucho, y
`arp-audit` se ejecuta justo después, así que lo que guardó la captura se informa enseguida. `recent` debe
ser al menos el doble de `every`; si no se da y el periodo pasa de media hora, pasa a ser el doble de
`every`.

Configura `global.monitor.canary` para escuchar en puertos TCP (`ports`) sin servicio. El monitor
cuenta las conexiones y las cierra sin intercambiar datos. Una conexión puede indicar un barrido,
un gusano o un cliente mal configurado. Para limitar la escucha, indica en `addresses` direcciones
IP ya asignadas a este servidor. Si omites `addresses`, escucha en todas las direcciones locales.
Permite el tráfico en el cortafuegos del servidor. Los puertos inferiores a 1024 requieren root
o `CAP_NET_BIND_SERVICE`. Si falla la apertura de alguna dirección o puerto, el monitor cierra
todas las escuchas, indica el motivo en `canary-audit` y lo reintenta en cada ciclo.

El monitor guarda las conexiones en `canary.json` dentro de `global.state` antes de cada
`canary-audit`. También guarda el último lote al sustituir o desactivar las escuchas durante una
recarga y al parar con SIGTERM o SIGINT. Para ello necesita poder escribir el estado. La parada
no inicia otra auditoría. Para consultar las conexiones guardadas tras parar el monitor, usa
`netbrida net canary-audit --recent 1h --json`. `netbrida monitor --once` ejecuta las auditorías
configuradas sin abrir puertos de escucha.

Una alerta o un aviso de `arp-audit`, `canary-audit`, `loop-audit`, `poison-audit`, `rogue-audit`,
`unifi-audit` o `management-audit` abre un problema. El monitor lo sigue por su nombre `problem`.
`arp-audit` informa de los hallazgos de `arp-watch`, así que de `arp-watch` solo se siguen los fallos.

El monitor avisa cuando un problema alcanza el umbral `severity` y cuando supera la mayor gravedad
ya comunicada. Si una alerta baja a aviso y vuelve a subir, no se repite la alerta. Configura
`remind` para repetir los avisos mientras el problema se mantenga en el umbral o por encima.

Un problema se cierra tras tres pasadas consecutivas en las que su auditoría lo buscó y no lo encontró.
Si falla la auditoría o hay algún equipo en `unanswered`, el recuento vuelve a cero para toda la
auditoría. Una entrada en `unchecked` reinicia el recuento para ese tipo de hallazgo. Si una señal
interrumpe la auditoría, el recuento queda como estaba. El monitor registra la resolución aunque nunca
haya puesto un aviso en la cola de ningún canal. En ese caso omite el aviso de cierre. También informa
del primer fallo de una serie y de la recuperación de la auditoría.

`slack` toma un webhook entrante `https` en `webhook` o, solo para el propietario, en `webhook_file`.
`email` envía por SMTP a `server` (host:puerto): `starttls` rechaza un servidor que no lo ofrezca, `tls`
sirve para el puerto 465, y `none` envía en claro a un relay que no pide login. `user` y `password` (o
`password_file`) inician sesión, siempre cifrada. En cada ciclo cada canal recibe un mensaje con sus
avisos, como mucho 20 líneas; un canal que falla los conserva, hasta 500, para el ciclo siguiente, y los
demás no repiten los suyos. El webhook y la contraseña SMTP se ocultan en el registro y en el historial,
como las demás contraseñas.

```sh
netbrida monitor                 # hasta SIGTERM o SIGINT, para supervise-daemon o systemd
netbrida monitor --once          # ejecuta un ciclo y guarda el estado
netbrida monitor --test-notify   # un mensaje de prueba por cada canal
```

`monitor --once` termina con estado 1 si falla una auditoría o la escritura final de `monitor.json`.
Si ambas operaciones tienen éxito, devuelve 3 si algún problema abierto alcanza el umbral de
`global.monitor.severity` (`alert` por defecto) y 0 en caso contrario. El umbral se aplica incluso
sin canales de aviso. El monitor continuo registra el fallo de escritura y vuelve a intentarlo en
el ciclo siguiente.

`netbrida net monitor-events` consulta la última pasada de cada auditoría, los problemas abiertos y
los eventos recientes. Los clientes MCP con acceso `read` llaman a `network_monitor_events`. El informe
oculta los nombres de equipos que el cliente no puede leer, incluso en el último error de entrega.
Usa `--json` para obtener un objeto JSON o `--open` para omitir la lista de eventos. Los eventos se
muestran del más reciente al más antiguo. Solo a esa lista se aplican `--since` (24h por defecto, de
1m a 8760h) y `--limit` (50 por defecto, de 1 a 500).

`net monitor-events --strict` devuelve 3 si hay problemas abiertos o auditorías fallidas que
coinciden con los filtros. También devuelve 3 si el monitor nunca ha guardado su estado o si han
pasado más de dos periodos desde la última escritura. La consulta incluye los avisos por defecto.
Para comprobar las alertas y los fallos de auditoría, ejecuta
`netbrida net monitor-events --open --severity alert --strict`. Añade `--audit loop-audit` para
consultar solo esa auditoría. La comprobación de antigüedad del estado se aplica siempre.

El registro va a la salida de error, una línea por pasada, fallo y entrega. Solo funciona un monitor por
directorio de estado; `--once` también toma el bloqueo. Antes de cada ciclo el monitor vuelve a leer el
fichero de configuración si cambió; un fichero que no carga deja el que está en uso, y mover `state` exige
reiniciarlo. `arp-watch` y `rogue-audit` necesitan root o `CAP_NET_RAW`. El monitor, el servidor MCP y cualquier otra
vigilancia que ejecute las auditorías sobre el mismo estado funcionan a la vez, pero con el mismo usuario,
porque el estado es solo del propietario, y con el mismo fichero de configuración y `recent`.
Ningún equipo puede llamarse `monitor`.

El [paquete de Gentoo](#gentoo) ya instala los dos servicios. Con cualquier otra instalación, copia el que necesites.
Ambos ejemplos presuponen las rutas `/usr/bin/netbrida` y `/etc/netbrida/netbrida.yaml`. Revísalas antes de habilitar
uno de ellos.

| Gestor de servicios | Destino de la copia del ejemplo | Activación en el arranque |
| --- | --- | --- |
| [systemd](examples/netbrida-monitor.service) | `/etc/systemd/system/netbrida-monitor.service` (0644) | `systemctl enable --now netbrida-monitor` también lo inicia de inmediato |
| [OpenRC](examples/netbrida-monitor.openrc) | `/etc/init.d/netbrida-monitor` (0755) | `rc-update add netbrida-monitor default` y después `rc-service netbrida-monitor start` para iniciarlo ahora |

## Historial

Cada ejecución de una auditoría de la LAN, desde la línea de órdenes, un cliente MCP o
[`netbrida monitor`](#monitor), registra lo que encontró en una base de datos SQLite: alertas, avisos y
cambios como un emparejamiento nuevo de una dirección y una MAC, con la boca del switch. El monitor añade sus
eventos: problemas abiertos, agravados, recordados y resueltos, auditorías que fallan y vuelven a funcionar,
y avisos que un canal no pudo entregar. Un hallazgo que se vuelve a notificar antes de un día desde la última
vez actualiza su entrada, con cuándo se vio por primera y por última vez y cuántas veces se notificó, así
que un problema que dura es una entrada; uno que vuelve más tarde, otra. Se configura en `global.history`:

```yaml
global:
  history:
    path: /var/lib/netbrida/state/history.db   # por defecto history.db en el directorio de estado
    retention: 8760h                     # cuánto dura una entrada tras su última notificación, 24h a 87600h
    disabled: false                      # true no registra nada; lo registrado se puede seguir leyendo
```

La primera ejecución que encuentra algo crea la base de datos, solo para el propietario, y escribe los
hallazgos con los secretos de la configuración enmascarados, como los muestra la salida; el monitor, la línea
de órdenes y el servidor MCP pueden escribirla a la vez. Una ejecución que no puede escribirla añade una nota
y sigue informando.

`netbrida net history` consulta la base de datos sin crearla ni modificarla. Los clientes MCP con acceso
`read` pueden usar `network_history`. Los resultados aparecen del más reciente al más antiguo. La consulta
abarca por defecto las 24h anteriores a `--until` o, si se omite, al momento actual. `--limit` muestra
100 entradas por defecto (de 1 a 10000).

`--since` y `--until` admiten una duración hacia atrás desde ahora, una fecha y hora locales o una marca
de tiempo RFC 3339 con zona horaria. Una fecha sin hora indica la medianoche local. El intervalo incluye
ambos extremos. Un hallazgo aparece si se vio por primera vez antes de `--until` o justo entonces y se
notificó por última vez a partir de `--since`. Con `--events`, la fecha del propio evento debe estar
dentro del intervalo.

`--ip` y `--mac` buscan la dirección actual o la anterior. `--where` busca parte del nombre del equipo
o del puerto y distingue mayúsculas de minúsculas. Por ejemplo, `sw-a` también coincide con `sw-ab`.
Para los clientes MCP solo cuenta el texto visible. Se puede encontrar un puerto aunque el nombre del
equipo esté oculto. El límite se aplica después de esta comprobación. `--severity` fija el nivel mínimo
(`info`, `warning` o `alert`). Usa `--kind` y `--audit` para acotar la búsqueda y `--json` para obtener
un solo objeto JSON.

```sh
netbrida net history --mac 00:00:5e:00:53:66 --since 720h   # lo que hizo un equipo en 30 días
netbrida net history --ip 192.0.2.80 --since 2026-12-01 --until "2026-12-02 08:00"
netbrida net history --where sw-a --severity warning        # lugares que contienen sw-a, desde aviso
netbrida net history --events --since 168h                  # eventos del monitor de la última semana
netbrida net history --events --where gi1 --limit 1 --json # último evento con gi1 en la ubicación
```

`netbrida net monitor-events` sigue mostrando los problemas abiertos y los últimos eventos que el monitor
guarda en su estado; el historial los guarda durante su retención y permite buscarlos.

## Métricas

`netbrida metrics` escribe lo que este servidor ya guarda en el formato de texto de Prometheus: el estado de
[`netbrida monitor`](#monitor) y el directorio de copias. No contacta con ningún equipo ni cambia nada, así que
puede ejecutarse cada minuto, como para el recolector textfile de node_exporter:

```sh
netbrida metrics | sponge /var/lib/node_exporter/textfile_collector/netbrida.prom
```

Todas son de tipo gauge, y sus etiquetas son solo nombres de la configuración y de netbrida, nunca una
dirección ni un mensaje:

| Métrica | Etiquetas | Valor |
| --- | --- | --- |
| `netbrida_monitor_last_save_timestamp_seconds` | | Cuándo guardó el monitor su estado. |
| `netbrida_monitor_period_seconds` | | Cada cuánto audita: va con retraso tras dos periodos. |
| `netbrida_audit_last_run_timestamp_seconds` | `audit` | Cuándo empezó la última pasada. |
| `netbrida_audit_last_run_duration_seconds` | `audit` | Cuánto duró. |
| `netbrida_audit_failed_runs` | `audit` | Pasadas seguidas que fallaron. |
| `netbrida_audit_findings` | `audit`, `severity` | Problemas de la última pasada; no está si falló. |
| `netbrida_audit_unanswered_devices` | `audit` | Equipos que no le respondieron; no está si falló. |
| `netbrida_open_problems` | `audit`, `severity` | Problemas que duran; `arp-audit` da los de `arp-watch`. |
| `netbrida_channel_waiting_notices` | `channel` | Avisos por entregar. |
| `netbrida_channel_failed_deliveries` | `channel` | Entregas seguidas que fallaron. |
| `netbrida_backup_last_timestamp_seconds` | `device` | Cuándo se hizo su última copia; 0 sin ninguna. |

La última abarca los equipos cuya familia tiene `backup`; un teléfono sin `family` configurada aparece cuando
tiene una copia. Lo que no se puede leer se omite y se avisa por la salida de error; si no se puede leer nada, o
no hay nada que contar, la orden falla. Ningún equipo puede llamarse `metrics`.

`metrics`, `net inventory` y `net hardening-audit` listan el directorio de copias una vez por ejecución.
Repite la orden para incluir los ficheros añadidos después de ese listado. Estas órdenes y MCP eligen la
última copia por la fecha y hora locales del nombre, por ejemplo `sw1-20260105-101010.cfg`. Agrupan los
ficheros que comparten nombre de equipo, fecha y hora. Omiten los ficheros vacíos, los enlaces simbólicos,
las fechas y horas inválidas y los ficheros cuyo sufijo difiere de los que escribe `backup` (`.cfg`, `.bin`,
`.swb`, `-config_1.bin`, `-config_2.bin`, `-startup-config`, `-system.cfg` o `-config.ini`).

## Servidor MCP

`netbrida mcp` sirve MCP por la entrada y la salida estándar. Se ejecuta en el servidor que llega a
los equipos, directamente o por SSH:

```sh
claude mcp add netbrida -- ssh root@gateway.example.net netbrida mcp
```

netbrida no sabe quién se conecta: los niveles son los de la configuración. Para dar otros a una
persona, se añade en `clients` y su clave SSH del servidor lleva una orden forzada que la nombra:

```text
restrict,command="/usr/bin/netbrida mcp --client helpdesk" ssh-ed25519 AAAA… helpdesk
```

La orden que envía su cliente MCP se sustituye, así que su entrada sigue siendo `ssh … netbrida mcp`.
`restrict` quita la shell, la terminal y los reenvíos: sin él y sin `command`, la clave abre una shell,
donde la línea de órdenes trabaja con `admin` y se pueden leer los ficheros de contraseñas.
`devices --client NOMBRE` muestra los niveles que recibe un cliente. Un cliente que se quita del
fichero pierde todas las herramientas en su siguiente petición.

El servidor ofrece `list_devices` y una herramienta por función, con el nombre `<tipo>_<función>`
(por ejemplo `switch_backup` o `network_snmp_sweep`). Cada herramienta enumera solo los equipos cuyo
nivel de acceso alcanza el de la función, y las funciones que ningún equipo permite no se ofrecen.
Las anotaciones marcan las herramientas de solo lectura y las destructivas.

Usa los nombres y los tipos del `inputSchema` de cada herramienta. Incluye `device` en las
herramientas de equipo y omítelo en las de red. `list_devices` no recibe argumentos. Usa guiones
bajos en los nombres de los parámetros y envía las listas como arrays de cadenas. Un elemento
`null` es inválido incluso donde se admite una cadena vacía. Los parámetros enteros admiten
valores como `3.0` y rechazan las fracciones, aunque se redondeen a un entero. Envía los números
y los booleanos sin comillas.

Por ejemplo, estos `params` de `tools/call` piden hasta cinco hallazgos, igual que
`netbrida net history --limit=5 --json`.

```json
{"name": "network_history", "arguments": {"limit": 5, "json": true}}
```

Algunas funciones solo leen salvo que sus argumentos pidan un cambio, como `bmc power` con `show` o
con `on`. Se ofrecen con el nivel de lectura, y una llamada que pide el cambio necesita el nivel
superior; sus anotaciones y su descripción siguen el nivel superior.

Para los programas, cada herramienta da en su `_meta` el nivel más alto que puede necesitar, `read`,
`backup`, `write` o `admin`, que las anotaciones no distinguen. Solo informa al cliente: el servidor
comprueba el nivel de cada llamada.

```json
{"name": "bmc_power", "_meta": {"io.github.inode64/access": "admin"}}
```

Todo resultado lleva su texto y, en `structuredContent`, un objeto JSON: `list_devices` da `devices` y
`network`; una función que escribe un objeto JSON, como las que tienen un parámetro `json` cuando vale
`true`, da ese objeto; y cualquier otra da su salida como `{"text": "…"}`. Una llamada que falla añade el
motivo en `error`.

Dentro de un mismo proceso `netbrida mcp`, una llamada a un equipo reutiliza la sesión que dejó en él la
anterior en vez de volver a entrar. Vale para la web de los switches con sesión, la consola TP-Link, la web
de Supermicro que usa `backup`, la web de los teléfonos y la conexión SSH de airOS. Una sesión espera dos
minutos la siguiente llamada y vive diez como mucho; se cierra al caducar y al terminar el servidor, y se guarda
como mucho una por equipo. Las funciones de nivel admin entran por su cuenta y no guardan nada, porque cierran
sesiones; `check` cierra la sesión guardada y entra de nuevo, porque debe probar la contraseña, y guarda la
nueva como una lectura. Una lectura que falla con una sesión guardada se repite una vez con un login nuevo; un
cambio no. La consola de APC, que admite una sola sesión que puede necesitar un operador, y las consolas de las
demás familias de switch siguen entrando y saliendo en cada llamada. La línea de órdenes siempre cierra la
sesión.

El servidor ofrece también recursos y prompts. `device://NOMBRE` necesita acceso `read` y muestra la entrada
del equipo en `list_devices`. Con acceso `backup` también enumera los ficheros de la [última copia](#métricas).
`backup://NOMBRE/latest` necesita acceso `backup` y devuelve una entrada por fichero. Cada petición vuelve a
consultar el directorio. Para los binarios y los ficheros de más de 1 MiB, la entrada indica el nombre, el
tamaño y el motivo por el que se omite el contenido. El tamaño incluye los bytes nulos del final.

En los ficheros de texto, netbrida oculta las contraseñas y la comunidad de la configuración. Como en las
transcripciones de `console`, también oculta los valores que siguen a claves o palabras que designan
contraseñas, secretos, claves, PSK o comunidades, los que siguen a la dirección en `snmp-server host` y los
que siguen a `auth`, `md5` o `sha` en `snmp-server user`.

Los prompts `port_down` (equipo y puerto), `maintenance_window` (equipos, opcional),
`ups_review` (equipo), `server_down` (BMC y, opcionales, la MAC del servidor y su SAI:
alimentación, eventos, sensores, puerto de switch y SAI), `radio_link_check` (las radios de los dos extremos: el
enlace de cada una, y los errores y el PoE de los puertos de switch que las alimentan) y `lan_problem`
(opcional, la interfaz de este servidor: bucles, ARP spoofing y direcciones usadas dos veces, servidores DHCP,
DNS y DHCPv6 y routers IPv6 no permitidos, equipos que contestan por nombres que no tienen, con
`monitor-events`, `loop-audit`, `arp-audit`, `arp-watch`, `rogue-audit`, `poison-audit` y los puertos que
señalan) son procedimientos cortos de solo lectura que nombran las herramientas a llamar en orden.

Para registrar las llamadas, indica una ruta absoluta del servidor en `global.mcp.log`. Si el
cliente tiene su propio `log`, esa ruta tiene prioridad. Sin ninguna de las dos rutas, el servidor
no registra las llamadas. Crea el fichero con modo `0600` y añade una línea JSON por llamada,
incluidas las rechazadas. Cada línea recoge la hora, el cliente, la herramienta, el equipo, los
argumentos, el resultado o error, los primeros 4 KiB de la salida, su tamaño y la duración.
También registra las recargas y las lecturas de `backup://NOMBRE/latest`, con la URI como herramienta.

El registro conserva los números JSON y oculta los secretos configurados en los textos, incluidos
los nombres de argumentos, clientes y equipos y las URI de los recursos. También se aplica la
[longitud mínima](#seguridad). Si dos nombres de argumentos quedan iguales tras ocultar un secreto,
el registro guarda una sola entrada con el valor `<HIDDEN>`. El registro sustituye el valor de un
parámetro secreto como `password` de `user-add` por `<SECRET>`, tenga la longitud que tenga.
En la salida y los errores se sigue aplicando la longitud mínima.

El servidor vuelve a leer el fichero de configuración antes de una petición cuando ha cambiado, así que un
equipo añadido se ofrece sin abrir otra sesión: las listas de herramientas y resources lo siguen, y se avisa al
cliente de que han cambiado. Un fichero que no carga, como uno guardado a medias o con un modo que deja leerlo a
otros, deja en uso la configuración anterior y se vuelve a probar en la siguiente petición. Una sesión guardada
de un equipo no se reutiliza tras una recarga; la siguiente llamada vuelve a entrar. SIGTERM o SIGINT terminan
las llamadas en curso, y el servidor cierra las sesiones que guarda antes de acabar.

Una llamada que trae un progress token recibe una notificación con cada línea de salida según la
escribe la función, y otra cada 15 segundos mientras dura, así que un cliente que se rinde tras un
minuto sin noticias ve avanzar `firmware`, `reboot`, `snmp-walk` y `snmp-sweep`.

## Familias

Los switches con sesión web tienen `detect` (reconoce la familia por la página de login, sin
entrar), `check` (entra y sale de la web, o de la consola con `--via console` en TP-Link nuevo),
`save`, `console` (telnet o SSH), `dialog` (un guion tipo «expect» por telnet) y `web` (entra y pide
páginas).

Todos los tipos de equipo comparten estas funciones, en las familias que las admiten:

| Función | Acceso | Qué hace |
| --- | --- | --- |
| `interfaces` | read | Switches (con contadores), BMC Supermicro y airOS: estado, velocidad y descripción. |
| `uptime` | read | Nombre, modelo, firmware y tiempo desde el último arranque. |
| `snmp` | admin | Muestra el estado del agente SNMP, o lo activa o desactiva y guarda; `fs-s3900` solo lo muestra. |
| `ports` | write | Switches: pone o quita descripciones de puerto, una línea `PUERTO\|texto` por puerto. |
| `port-state` | read / write | Switches: consultar, activar o desactivar una boca; verificar sin guardar. |
| `password` | admin | Cambia la contraseña por la de un fichero (que genera si no existe), la comprueba y la anota. |
| `backup` | backup | Descarga la configuración de arranque al directorio de copias. |
| `restore` | admin | Carga un fichero del directorio de copias; no en `fs-ies3110`. |
| `reboot` | admin | Reinicia sin guardar y espera a que el equipo vuelva. |
| `clock` | read | Lee el reloj del equipo y su deriva respecto a este servidor, con el margen de la petición. |
| `check` | read | Entra de nuevo con las credenciales configuradas, por `--via web` o `--via console`. |

`check` prueba las credenciales con un login nuevo, nunca con la sesión que dejó una llamada anterior.
La web es lo predeterminado en switches y BMC Supermicro (una petición Redfish, que no gasta ninguna de
las pocas sesiones web del BMC), y la consola en tarjetas APC (SSH si lo ofrecen, si no telnet) y radios
airOS (SSH). Las cámaras se comprueban por la API HTTP de su fabricante, con un solo intento. En
switches solo se comprueba la consola de TP-Link nuevo, porque las demás no distinguen un login
rechazado; un canal que una familia no puede comprobar falla como no soportado.

`clock` sirve para correlacionar logs: muestra la hora del equipo, la línea de la que se leyó, la de
este servidor y la diferencia, y la diferencia entre los desfases UTC cuando el equipo da el suyo. Un
equipo que no da desfase se compara como hora local de este servidor, por la hora que marca, también
en la hora que el cambio de horario repite o se salta; una fecha en la que no se sabe el orden de día
y mes se lee como la más cercana a hoy, con una nota. Los switches TP-Link legacy se
leen por la página de hora de la web y los demás por la consola (`show system-time` en TP-Link nuevos,
`show clock` en DGS-1510 y FS IES3110, la hora actual de `show version` en FS S3900, `show time` en
DGS-2000 y la línea System Time de `show switch` en DGS-1210); las tarjetas APC
con `date`, los BMC Supermicro por el manager de Redfish, las radios airOS con `date` por SSH y las
cámaras por su API HTTP. `time` pone y guarda la hora; `clock` solo la lee.

Un reloj en hora no delata un horario de verano mal puesto hasta que este empieza o acaba. Donde la
familia los lee, `clock` añade una línea `rule` que dice si la zona horaria y el horario de verano son
los de Europa central que pone `time`, o qué ajustes difieren: en las cámaras Dahua, `NTP.TimeZone` y
la tabla `Locales`; en las Reolink, el `timeZone` y el `Dst` de `GetTime`; en los switches DGS-1210, la
página de zona horaria de la web; en los TP-Link nuevos, `show system-time ntp` y `show system-time dst`, y
en los TP-Link legacy, la zona de la página de hora de la web y la de horario de verano
(`DstConfigRpm.htm`), donde `time` elige la regla europea que el switch trae predefinida.

Todas las familias de switch tienen además cinco funciones SNMP de solo lectura. Usan la comunidad de la
configuración, así que el agente SNMP del switch debe estar activo:

- `poe`: por puerto, si el PoE está activado, el estado de detección, la clase y los vatios, y el
  presupuesto de potencia. Los vatios por puerto salen de las MIB PoE de TP-Link y D-Link;
  POWER-ETHERNET-MIB no los tiene. En los switches D-Link DGS-1210 F el estado, la clase y los vatios
  salen de su propia tabla PoE, porque su POWER-ETHERNET-MIB da como «searching» los puertos que dan
  corriente.
- `diagnose-port --port IFNAME_O_INDICE [--interval 1s]`: diagnóstico de lectura de un puerto
  Ethernet, también disponible como MCP `switch_diagnose_port`. Reúne estado administrativo y de
  enlace, velocidad, contadores antes/después y crecimiento, VLAN, LLDP, MAC aprendidas, PoE y
  óptica. Un guion (`-`) indica que falta la lectura de un contador, que es inválida o que no se
  pudo calcular el crecimiento. Usa el `ifName` SNMP exacto o el `ifIndex` numérico, que puede
  diferir del número del panel.
  El intervalo predeterminado es un segundo, que es el mínimo, y el máximo es cinco minutos. Un
  reinicio o una discontinuidad invalida el crecimiento; se avisa si faltan los marcadores. Los
  apartados opcionales que fallen o no se soporten aparecen como no disponibles. LLDP vacío no
  demuestra que no haya un equipo conectado. Las MAC muestran el identificador de base de filtrado
  (`FDB`), que no tiene por qué ser una VLAN. Son evidencias actuales, no la explicación histórica
  de una caída.
  Ejemplo: `netbrida sw1 diagnose-port --port 7 --interval 10s`.
- `errors` muestra por puerto Ethernet los errores CRC (FCS) y los errores y descartes de entrada
  y salida acumulados desde el arranque o la puesta a cero. Con una sola muestra, el resumen cuenta
  un puerto solo si al menos un contador válido es positivo. Las lecturas ausentes o inválidas
  aparecen como `-`. Con `--interval` toma dos muestras (de `1s` a `5m`, en segundos si se omite la
  unidad). La tabla muestra los puertos donde crecieron los errores o descartes o el tráfico en
  algún sentido alcanzó el porcentaje de velocidad indicado por `--saturation` (de 1 a 100, 80 por
  defecto). Este umbral solo se aplica con `--interval`.
  Netbrida mide el tiempo entre los inicios de ambas muestras y comprueba cada sentido por
  separado antes de redondear los resultados. En un enlace de 100 Mbit/s, 80 Mbit/s de entrada
  alcanzan el umbral predeterminado. Con 40 Mbit/s de entrada y 40 de salida, ambos sentidos
  quedan por debajo del umbral.
  Cada tasa requiere dos lecturas válidas de su contador (`ifHCInOctets` o `ifHCOutOctets`).
  Si la segunda muestra carece de una velocidad de enlace válida, el puerto solo aparece en la
  tabla si aumentan los errores o descartes. Las tasas disponibles se muestran en Mbit/s sin porcentaje.
  Si Netbrida detecta un reinicio del agente, un retroceso del contador de tiempo o un cambio en
  la marca de discontinuidad del puerto, muestra `growth unknown`.
  Repite la medición para ese puerto.
- `optics`: diagnóstico de los transceptores (DOM/DDM), con temperatura, tensión, corriente de
  polarización y potencia transmitida y recibida en dBm, de las tablas de TP-Link, D-Link y FS.
- `vlans`: cada VLAN con su nombre y cuántos puertos la llevan, y después cada puerto con su PVID y las
  VLAN que envía sin etiqueta y con etiqueta, de Q-BRIDGE-MIB, o en los switches que no las publican
  ahí, de las tablas de VLAN de los D-Link DGS-1210 F (firmware 6.x) o de la MIB de VLAN de TP-Link en los
  JetStream. Las tablas de D-Link no tienen MIB publicada; se leyeron en switches que solo tenían la
  VLAN 1, así que sus puertos con etiqueta no se han visto en un switch real.

Cómo aplica el equipo un fichero restaurado depende de la familia. Los switches D-Link DGS-1210 y
TP-Link nuevos reinician para aplicarlo. Los D-Link DGS-1510, DGS-2000 y FS S3900 lo aplican en el
siguiente arranque: hay que reiniciarlos después, sin guardar. Los TP-Link legacy lo aplican al
momento o reinician. Un `backup` de TP-Link legacy solo se guarda cuando la respuesta tiene éxito y es
una configuración, que empieza por `!` y el modelo. Una página de error, aunque no sea HTML, se rechaza
y no se escribe nada. `restore` rechaza, antes de entrar, un fichero que no empiece así, de modo que una
página que guardó un netbrida anterior no se envía al switch.

El listado de bocas (`netbrida sw1 interfaces`, también `switch_interfaces` en MCP) incluye
`PORT`, `STATUS`, `SPEED`, `CONNECTION`, `CRC`, `IN-ERRORS`, `IN-DISCARDS`, `OUT-ERRORS`,
`OUT-DISCARDS` y `DESCRIPTION`. La web o consola aporta los nombres, estado administrativo y del enlace,
descripción y velocidad actual. El tipo de conexión procede del medio o PHY que declara el equipo
(cobre, fibra o 1000BASE-T, por ejemplo), con MAU-MIB como complemento. La velocidad por sí sola no
identifica el medio; no se presupone que una boca SFP sea fibra.

SNMP completa el listado con contadores acumulados desde el reinicio o puesta a cero y con descripciones
o velocidades que falten. Usa la comunidad configurada, asocia los nombres de interfaz sin ambigüedad
y no confunde el número de la boca con `ifIndex`. Los medios combo que comparten una interfaz SNMP
sin distinguirse quedan sin asociar. Un dato ausente, inválido o ambiguo se muestra como `-`, distinto
de un cero medido. Para obtener la velocidad por SNMP, `interfaces`, `diagnose-port` y
`errors --interval` usan primero `ifHighSpeed` (Mbit/s) si es positivo y en su defecto `ifSpeed`
(bit/s). Los agentes pueden indicar el máximo de `ifSpeed` (4294967295) en enlaces más rápidos.
Si `ifSpeed` vale cero o ese máximo y falta un `ifHighSpeed` válido, la velocidad queda indeterminada.
Si SNMP falla o no está configurado, se conserva el listado web/consola y se indica el motivo.
Las lecturas complementarias tienen un límite total de 15 segundos. Los contadores no son
tasas de error ni demuestran un fallo actual; `errors --interval 10s` permite comprobar si aumentan.

Control de una boca con el nombre exacto que muestra `interfaces`:

```sh
netbrida sw1 port-state --port Gi1/0/2
netbrida sw1 port-state --port Gi1/0/2 --state disable
netbrida sw1 port-state --port Gi1/0/2 --state enable
netbrida sw1 save
```

`show` es el valor predeterminado y requiere lectura; `enable` y `disable` requieren escritura en
MCP (`switch_port_state`). Cambia el estado administrativo, conservando el PoE. Una boca habilitada
puede estar sin enlace físico. Consulta el estado inicial, evita escrituras si ya coincide y verifica
el resultado. El cambio es inmediato; `save` es independiente y guarda toda la configuración en
uso. Deshabilitar el enlace de gestión puede cortar el acceso antes de verificarlo: en ese caso se
informa de un resultado sin verificar, sin darlo por correcto.

Las siete familias de switches admiten el comando con sus credenciales web/consola existentes.
TP-Link nuevo y el dialecto T2600G antiguo, DGS-1510 e IES3110 usan telnet; DGS-2000 consulta por
web y cambia por telnet. TP-Link antiguo de 2015, DGS-1210 y S3900 usan la web. DGS-1210 representa
Disabled en el ajuste de velocidad: habilitar selecciona negociación Auto y conserva MDI, control
de flujo y capacidades anunciadas. Se rechazan miembros de LAG de TP-Link antiguo. En DGS-2000,
si la velocidad está configurada como Disabled, hay que corregirla en el switch antes de usar este
comando. También se rechazan estados de puerto desconocidos.

Algunas funciones necesitan la consola:

- Los TP-Link nuevos usan telnet para `interfaces`, `uptime`, `snmp`, `ports` y `port-state`. Un switch que solo
  ofrece SSH no puede ejecutarlas.
- Los TP-Link legacy con la web de 2015 hacen `reboot` por la consola. Ese telnet contesta
  «Password required, but none set» y rechaza todas las sesiones, así que `reboot` falla en ellos.
- Tras varios logins fallidos, el telnet de TP-Link rechaza logins durante unos cinco minutos. Las
  conexiones al puerto 23 que se van sin entrar cuentan como fallos.
- En los D-Link DGS-2000, `disable clipaging` en una consola cambia la configuración en curso;
  netbrida no lo envía.

Las demás funciones dependen de la familia:

| Tipo | Familia | Funciones propias |
| --- | --- | --- |
| switch | `tplink-legacy` | configure, time, firmware, community |
| switch | `tplink-new` | time, json, firmware-tftp, poe-cycle, community |
| switch | `dlink-dgs1510` | time |
| switch | `dlink-dgs1210` | configure, time, security, firmware |
| switch | `dlink-dgs2000` | time, rpc-get |
| switch | `fs-s3900` | |
| switch | `fs-ies3110` | |
| switch | `mikrotik-swos` | check, uptime, backup, firmware |
| ups | `apc-nmc` | console, info, files, download, upload, firmware, status, self-test |
| bmc | `supermicro` | info, name, web, firmware, events, power, uid, sensors, boot, intrusion |
| radio | `airos` | exec, configure, link |
| camera | `dahua` | time |
| camera | `hikvision` | |
| camera | `reolink` | time |
| printer | `printer-mib` | status |
| printer | `sharp` | status, check, uptime, users, user-add, user-edit, user-delete, remote-panel |
| printer | `sharp` | address-book-fields, address-book, address-book-add, address-book-delete |
| printer | `kyocera` | status, address-book-fields, address-book, address-book-add, address-book-delete |
| nas | `synology` | status |
| nas | `qnap` | status, check, uptime |
| phone | `yealink` | sip-options, status, firmware, dns |
| phone | `grandstream` | sip-options, status, firmware, dns |
| phone | `panasonic` | sip-options |
| phone | `sip` | sip-options |
| unifi | `ap` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors, ssids |
| unifi | `ap` | adopt, reboot, poe-cycle, name, locate, firmware |
| unifi | `switch` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors |
| unifi | `switch` | port-profiles, adopt, reboot, poe-cycle, name, locate, firmware |
| unifi | `gateway` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors |
| unifi | `gateway` | port-profiles, adopt, reboot, poe-cycle, name, locate, firmware |

En MikroTik CSS106 con SwOS, `detect` reconoce la web y `check` y `uptime` consultan el equipo con HTTP
Digest. `backup` guarda una copia `.swb` que se puede restaurar desde la web. Para actualizar, descarga
de MikroTik la imagen para CSS106 y su fichero `.bin.sha256` en el directorio de copias. Por ejemplo,
`firmware --hardware CSS106-1G-4P-1S --version 2.20 --image swos-css106-2.20.bin` comprueba la placa,
la versión y el SHA-256, guarda una copia y carga el firmware primario antes de enviar la imagen.
Solo admite versiones estables 2.x más recientes. El reinicio corta el servicio. Netbrida comprueba
que vuelve el mismo número de serie con la versión solicitada y nunca repite la carga.

UniFi se gestiona directamente por HTTPS, sin agentes adicionales. `check` comprueba el acceso al sitio,
la versión de Network y la presencia de la MAC adoptada, incluso si el equipo está desconectado.
`status` muestra su estado, modelo, firmware y disponibilidad de actualización. `uptime` consulta la última
medición de la controladora. Todas las consultas requieren acceso `read`.

`interfaces` muestra los puertos o el enlace Ethernet de un AP. `poe` indica el estado de alimentación y
los vatios cuando están disponibles. `radio` muestra la banda, el canal y el ancho. `statistics` muestra
CPU, memoria y tasas del enlace en bits por segundo. `uplink` indica además la MAC del equipo superior
cuando se conoce. `clients` solo incluye estaciones que la controladora asocia directamente con este
equipo. `neighbors` lee la tabla LLDP de una sesión local. Los datos dependen del modelo y de la API.

Usa `net unifi-discover --controller primary` para listar los equipos adoptados antes de añadirlos a la
configuración. Requiere `admin` en la red y en todos los equipos de esa conexión.
`net fleet`, `net check`, `net inventory` y `net locate` consultan el inventario una vez por conexión y
ejecución, sin SNMP para UniFi. Solo incluyen equipos configurados con permiso de lectura.
`net locate` también busca clientes directos por MAC o IP.

Con una sesión local, `ssids` lista los SSID que comunica el AP, por radio, con el canal, el estado
y el número de clientes. En switches y gateways, `port-profiles` muestra los ajustes explícitos de
cada puerto y resuelve su perfil, red nativa, VLAN y política de etiquetado cuando están disponibles.
Ambas consultas son de solo lectura y omiten las claves y los demás perfiles del sitio.

Con una sesión local y acceso `write`, `name --name "Sala 1"` cambia el nombre en la controladora.
`locate --state on` activa el LED de localización y `locate --state off` lo desactiva si el equipo
informa de su estado. Ambas funciones verifican el cambio. El nombre en la configuración de Netbrida
se conserva.

Con acceso `admin` y una sesión local, `firmware --from VERSION` solicita la actualización ofrecida
por la controladora. Indica la versión instalada exacta que muestra `status`. Netbrida vuelve a comprobarla
y exige que el equipo esté en línea y tenga una actualización disponible. La controladora elige la versión.
La actualización puede interrumpir el servicio. Netbrida espera hasta 15 minutos a que el equipo vuelva
a estar en línea con una versión de firmware distinta.

Con acceso `admin`, `adopt` solo adopta la MAC configurada si está pendiente en ese sitio y espera a
que se conecte. `reboot` comprueba que el tiempo de actividad disminuye. Con acceso `write`,
`poe-cycle --port N` necesita un puerto que suministre energía y comprueba el corte y la recuperación.
Si la controladora pierde una transición o deja de responder, el cambio queda sin verificar. Netbrida
nunca repite la orden automáticamente.

En los BMC Supermicro, `events` muestra el registro de eventos del sistema (SEL) por Redfish, del más antiguo al
más reciente. `power` muestra el estado de alimentación del servidor con acceso read; `on`, `off` y `cycle`
necesitan admin. `off` pide al sistema operativo que se apague y espera hasta cinco minutos, y `--force` corta
la alimentación. Si el firmware no tiene PowerCycle, `cycle` corta la alimentación y la vuelve a dar, también si
la ejecución se cancela o se pierde una respuesta entre medias. `uid` muestra la luz de identificación con
acceso read, y `blink`, `on` y `off` necesitan write. `reboot` reinicia solo el BMC; el servidor sigue
encendido. `sensors` muestra las temperaturas y sus umbrales, los ventiladores, las fuentes con su redundancia y
la potencia que consume el servidor (Thermal y Power de Redfish) y el sensor de intrusión del chasis, y repite
al final las lecturas cuya salud no es OK y una intrusión. Si no hay ninguna, lo dice, y cuántos sensores no dan
lectura, como los de un servidor apagado. `boot` muestra el arranque forzado con acceso read; `--target pxe`,
`bios`, `cd`, `hdd`, `usb` o `none` lo fija para el siguiente arranque (para todos con `--persistent`) y
necesita admin. No reinicia nada: el servidor lo toma en su siguiente arranque. `uid` y `boot` releen el valor y
fallan si el BMC conservó el anterior.

`intrusion` muestra el sensor de intrusión del chasis de un BMC Supermicro (`PhysicalSecurity` del Chassis
de Redfish) con acceso read: `Normal`, o `HardwareIntrusion` desde que se abrió el chasis. El sensor sigue
activado hasta que alguien lo rearma, y mientras tanto la salud del chasis sigue OK: solo lo delatan
`intrusion` y `sensors`. `events` muestra cada apertura. `--state reset` lo rearma a `Normal` y necesita
admin. El BMC lo aplica unos segundos después (unos 4 con el firmware 1.68), así que netbrida espera hasta
30 segundos a que el sensor lea `Normal`; un chasis que sigue abierto lo vuelve a activar, y netbrida falla
diciéndolo. Las entradas de `events` se quedan, con una más por el rearme.

En los switches TP-Link, `community` añade la comunidad SNMP de solo lectura del `snmp` de su entrada, o si no de
`global.snmp`, si el switch no la tiene, con la vista por defecto, conserva las comunidades que tenga y guarda la
configuración de arranque; necesita acceso admin. Los TP-Link legacy la toman por la página de comunidades de la web
(16 caracteres como mucho), y los TP-Link nuevos y el T2600G por la consola (`snmp-server community`). Una comunidad
de ese nombre con otro acceso se deja como está, y la comunidad nunca aparece en la salida. Sin ella los switches no
responden por SNMP: la necesitan `fleet`, `poe`, `errors`, `vlans`, `locate` e `inventory`.

En los switches TP-Link nuevos, `poe-cycle --port Gi1/0/5` apaga y vuelve a encender el PoE de un puerto
por la consola (5 segundos por defecto, `--off` hasta 60), para reiniciar la cámara o el punto de acceso
que alimenta, y necesita write. Rechaza un puerto cuyo PoE no puede leer como activado, así que nunca da
corriente a un puerto que estaba apagado; una vez cortada, la vuelve a dar aunque falle un paso
posterior o se cancele la ejecución. No guarda la configuración. Las demás familias no tienen
`poe-cycle`.

En las tarjetas APC, `status` lee el SAI por SNMP con acceso read: modelo, número de serie y firmware, salida
(en línea o en batería, carga, tensión), tensión de entrada, batería (estado, carga, temperatura, autonomía), el
último autotest y las alarmas, de PowerNet-MIB y si no de UPS-MIB. Una salida que alimenta la carga desde la
red, como boost, trim o un modo de ahorro, no es una alarma. `self-test` lanza un autotest desde la consola de
la tarjeta (`ups -s start`) y necesita write; `status` muestra su resultado un minuto después. El
`password_file` de la tarjeta guarda solo la contraseña: el usuario sale de `user`.

En las tarjetas APC, `files` lista por FTP el directorio raíz o el indicado con `--dir`. Con acceso
`backup`, `download --remote event.txt` guarda el fichero en el directorio de copias con permisos
solo para el propietario. `upload --file RUTA` requiere acceso `admin` y usa el nombre del fichero local
salvo que se indique `--remote`. Subir una configuración aplica sus ajustes y subir firmware puede
reiniciar la tarjeta. Ambas transferencias usan FTP por defecto. Elige `--via scp` si la tarjeta solo
ofrece SCP. Para guardar `config.ini` como copia de configuración, usa `backup`. Este comprueba si el
puerto FTP responde y elige SCP si no responde.

`download` guarda los ficheros como `NOMBRE-download-AAAAMMDD-HHMMSS@FICHERO`. La `@` los deja fuera de
`backup://`. Las versiones anteriores usaban un guion en su lugar. Antes de dar a un cliente acceso a las
copias de un equipo llamado `ups1-download`, revisa los antiguos `ups1-download-AAAAMMDD-HHMMSS-config.ini`.
Una descarga manual de `ups1` y una copia de `ups1-download` seguían el mismo patrón. Comprueba su origen y
mueve las descargas manuales fuera del directorio de copias.

En impresoras, `status` lee por SNMP con acceso read las MIB estándar Printer-MIB y HOST-RESOURCES-MIB,
así que vale para impresoras de cualquier marca: modelo y número de serie, si está en reposo o
imprimiendo, el texto de su pantalla, su contador de páginas, el nivel de cada tóner, tinta o depósito
de residuos, los errores que detecta (como poco tóner o un atasco) y sus alertas activas con la bandeja o
el consumible al que se refieren. Las alertas que solo informan, como el encendido o el calentamiento
del fusor, se omiten. La familia es `printer-mib`, la predeterminada.

Una impresora de la familia `sharp` cuya entrada tiene contraseña propia se lee en su lugar por la web de
la impresora, solo por HTTPS, porque su formulario de login lleva la contraseña: `status` lee la página de
identificación (`main.html`: nombre, ubicación, estado actual y memo, tóner y bandejas de papel), la de
firmware (número de serie y paquete de firmware) y la primera tabla de la de contadores (los totales), y
los muestra con las palabras de la impresora, en el idioma de su web, así que no levanta alarmas propias.
`check` entra y sale una vez y `uptime` muestra el modelo, el número de serie y el firmware. El formulario
de login nombra sus campos con identificadores generados, así que netbrida los lee de la página. Una
Sharp sin contraseña propia se lee por SNMP, como `printer-mib`, y no ofrece `check` ni `uptime`.

Por la misma web, `users` lista las cuentas de usuario de una Sharp con su número, nombre, correo y grupo de
autoridad, con las palabras de la impresora; la web oculta los nombres de inicio de sesión y las contraseñas.
`user-add`, `user-edit` y `user-delete` requieren acceso write. `user-add` rechaza un nombre que ya existe y
toma la contraseña de un fichero solo del propietario, o directamente con `--password`, que en la línea de
órdenes queda en el historial de la shell y la ven en `ps` los demás usuarios del servidor. Con `--like`, da al
usuario nuevo los grupos de otro que ya existe: índice, organizaciones, límite de páginas, autoridad,
operaciones favoritas y autenticación; sin él, los valores predeterminados de la impresora. El nombre de inicio
de sesión es el nombre del usuario salvo que `--login` dé otro. `user-edit` y `user-delete` piden el número y el
nombre exacto que da `users`. `user-edit` cambia el correo y, con `--like`, da al usuario los grupos y la
autenticación de otro; envía el formulario como lo hace el navegador, así que el nombre de inicio de sesión y la
contraseña no cambian, y vuelve a leer el formulario para comprobar el cambio. `user-delete` marca solo esa
fila. `user-add` y `user-delete` vuelven a leer la lista para comprobar el cambio, y `user-add` también el
formulario del usuario nuevo: falla si la impresora guardó otro correo u otros grupos. La web no tiene ningún
ajuste para la pantalla de inicio de sesión rápido del panel (*Habilitar inicio de sesión rápido*), así que un
usuario dado de alta con `user-add` no aparece en ella: sus iconos, hasta 20, se registran solo en el panel
táctil, desde esa misma pantalla, que pide su propio nombre de inicio de sesión, correo y contraseña. Un usuario
registrado ahí recibe los valores predeterminados de la impresora, que `user-edit --like` puede igualar a los de
los demás.

```sh
netbrida sharp-printer users
netbrida sharp-printer user-add --name 'Jane Doe' --login jdoe --email jdoe@example.invalid \
  --password-file /root/jdoe.pass --like 'John Roe'
read -rs -p 'Contraseña: ' p; printf '%s' "$p" | netbrida sharp-printer user-add --name 'Jane Doe' \
  --password-file /dev/stdin; unset p
netbrida sharp-printer user-edit --id 17 --name 'Jane Doe' --email jane@example.invalid --like 'John Roe'
netbrida sharp-printer user-delete --id 17 --name 'Jane Doe'
```

El panel de una Sharp ofrece como destinos para escanear los contactos de su libreta, que van aparte de sus
cuentas de usuario: un usuario dado de alta con `user-add` no aparece entre ellos hasta que tiene también un
contacto. Una Sharp con contraseña propia atiende por su web las funciones de libreta de abajo. En ella
`address-book` lista los contactos de la primera vista de la libreta, todos de tipo `contact`, con su ID,
número de búsqueda, nombre y correo predeterminado. `address-book-add` admite solo un nombre y un correo; la
impresora da al contacto el primer número de búsqueda libre y los valores predeterminados de su formulario, y
los destinos SMB se rechazan. Con `--frequent` marca además la casilla del formulario que registra la
dirección en *Uso Frecuente*, los contactos que el panel muestra primero, y lee la ficha del contacto nuevo
para comprobarlo; `address-book-fields` incluye `frequent` cuando el formulario tiene la casilla. No es la
pantalla de inicio de sesión rápido, que muestra usuarios. `address-book-delete` pide el ID y el nombre
exacto que da `address-book`, y marca solo esa fila.

```sh
netbrida sharp-printer address-book
netbrida sharp-printer address-book-add --name 'Jane Doe' --email jdoe@example.invalid --frequent
netbrida sharp-printer address-book-delete --id 16 --name 'Jane Doe'
```

Por la misma web, `remote-panel` muestra, activa o desactiva el funcionamiento remoto del panel táctil de una
Sharp por VNC: la autoridad operativa del funcionamiento con software remoto, desde un cliente VNC en
cualquier PC, la del funcionamiento desde un PC específico, con el PC que nombra, y la del funcionamiento por
un usuario con contraseña, que activa el servicio técnico, con las palabras de la impresora. `enable` permite
el funcionamiento con software remoto y `disable` prohíbe los tres; ambos requieren acceso admin, como
`snmp`, y `show`, el predeterminado, acceso read. La función envía el formulario de configuración de
operaciones como lo hace el navegador, vuelve a leerlo para comprobar el cambio y no envía nada cuando la
impresora ya tiene el estado pedido. Después, un cliente VNC se conecta a la impresora, que escucha en el
puerto 5900; el manual de Sharp dice que alguien en la impresora acepta cada conexión en su panel y que solo
un equipo la maneja a la vez. La web numera los campos del formulario, y la función rechaza un formulario
cuyos campos de funcionamiento remoto no son los de las impresoras BP.

```sh
netbrida sharp-printer remote-panel
netbrida sharp-printer remote-panel --state enable
netbrida sharp-printer remote-panel --state disable
```

En Kyocera con Command Center RX, configura `family: kyocera` y `user` y `password_file` propios de la
impresora. `status` sigue usando SNMP. La libreta se gestiona por HTTPS con la confianza TLS configurada
en el dispositivo. `address-book` requiere acceso read y devuelve todas las páginas como JSON:
identificador, número de dirección, nombre, correo, host SMB, carpeta y usuario. Los grupos se listan
sin desarrollar sus miembros. Nunca se muestran contraseñas. El alta y el borrado requieren acceso
write; estas operaciones no gestionan cuentas de inicio de sesión ni cambian la autenticación.

`address-book-fields` consulta las capacidades y el formulario de la impresora elegida y devuelve los
campos que se pueden escribir, sus tipos, límites, obligatoriedad y dependencias de destino en JSON.
Solo muestra atributos implementados por netbrida y expuestos por ese equipo. Omite SMB cuando no está
disponible y rechaza formularios incompletos o desconocidos. El alta valida este esquema antes de
escribir y `--prompt` pregunta solo por los campos disponibles. Desde MCP, consulta
`printer_address_book_fields` antes de crear un contacto. Los límites cuentan unidades UTF-16 como
el formulario de la impresora, también para las contraseñas.

```sh
netbrida printer1 address-book-fields
netbrida printer1 address-book
netbrida printer1 address-book-add --prompt
netbrida printer1 address-book-add --name 'Escaneos oficina' --email scans@example.invalid \
  --host files.example.invalid --user scanner --path scans --password-file /run/secrets/scan-password
netbrida printer1 address-book-delete --id 22 --name 'Escaneos oficina'
```

Puedes indicar correo, destino SMB o ambos. SMB necesita host, usuario y carpeta compartida; la
contraseña opcional se lee de un fichero accesible solo por su propietario. `--prompt` pregunta por los
campos que falten en la línea de comandos; deja vacíos los opcionales. El alta rechaza nombres existentes,
elige un número libre y comprueba los datos guardados. El borrado exige el ID y nombre exactos del
listado, rechaza grupos y comprueba que el contacto haya desaparecido. Las escrituras no se reintentan
automáticamente: si el resultado queda incierto, consulta la libreta antes de repetirlas. El adaptador
admite firmware Command Center RX compatible; las libretas de Brother y HP aún no están implementadas.

En NAS, `status` lee por SNMP con acceso read el modelo, el número de serie y el firmware, el estado
general (estado, temperatura, fuentes de alimentación y ventiladores), cada volumen con su estado y su
espacio libre, y cada disco con su modelo, estado y temperatura, y lista las alarmas: un ventilador o una
fuente averiados, un volumen degradado o caído, un disco dañado o con mala salud. Los Synology responden
con las MIB SYNOLOGY-SYSTEM, DISK y RAID; los QNAP con las tablas de sistema de NAS-MIB, cuyos estados de
volumen y SMART se muestran con las palabras del NAS; un SMART `Warning` o `Abnormal` es una alarma.
Ninguna de las dos familias se distingue por su web ni por `sysDescr`, así que un `nas` necesita `family`.

Un QNAP cuya entrada tiene contraseña propia se lee en su lugar por la API web de QTS, solo por HTTPS,
porque QTS envía la contraseña solo en base64: `status` (con `authLogin.cgi` y después `manaRequest.cgi`,
`chartReq.cgi`, `qsmart.cgi` y `sysRequest.cgi`) añade el número de serie, la actualización de firmware
que ofrece QTS, el estado general, las temperaturas de CPU y de sistema con los umbrales de QTS y cada
ventilador del sistema; los volúmenes muestran su tipo de RAID y su espacio, y los discos el resumen
SMART de QTS. `check` entra y sale una vez y `uptime` muestra el nombre, el modelo, el número de serie, el
firmware y el tiempo encendido. QTS bloquea una dirección tras varios logins rechazados, así que cada
función entra una sola vez y sale al terminar. Sin contraseña propia, `status` lee SNMP y ese NAS no
ofrece `check` ni `uptime`.

En radios airOS, `link` muestra el enlace inalámbrico a partir de `mca-status` por SSH con acceso read:
modo, ESSID, frecuencia, ancho de canal, señal, ruido y su diferencia, CCQ, velocidades, airMAX y la
señal de cada cadena. En airOS 6 (firmware XM y XW) airMAX sale apagado, o encendido con su calidad y su
capacidad en porcentaje; otro firmware muestra sus valores de airMAX tal como vienen. Las versiones de
firmware nombran algunos valores de otra forma: el que falta sale como `-`, y `--raw` añade todas las
líneas de `mca-status`.

Para una `camera`, indica `dahua`, `hikvision` o `reolink` en `family` y configura las credenciales
del equipo. Las tres familias admiten `check`, `clock` y `uptime`. Esta última muestra el nombre,
modelo, número de serie y firmware. Netbrida no obtiene de estas API el tiempo que lleva encendida
la cámara. Dahua y Reolink dan la hora sin desfase UTC, así que `clock` la compara con la hora local
de este servidor.

Para probar la cámara de la entrada de la [configuración de ejemplo](examples/netbrida.yaml),
descomenta `cam1` en `devices` y adapta la dirección, las credenciales y la ruta del certificado.
Lee primero el reloj. Solo Dahua y Reolink permiten ajustarlo. Las escrituras en Hikvision están
pendientes de prueba en un equipo real.

```sh
netbrida cam1 clock
netbrida cam1 time    # Modifica el NTP, la zona horaria, el horario de verano y el reloj
```

`time` requiere acceso `write`. Activa NTP en el puerto 123 con la dirección de `global.server` o,
si se omite, la dirección de origen de la ruta a la cámara. Comprueba que esa dirección ofrece NTP
a la cámara. Configura la hora de Europa central (UTC+01:00, con horario de verano del último domingo
de marzo al último domingo de octubre) y copia la hora local de este servidor de inmediato, antes de
la siguiente consulta NTP.

Revisa las líneas `before` y `after`. La línea final `clock set to` aparece solo cuando netbrida ha
verificado los ajustes NTP, la zona horaria, el horario de verano y el reloj. La orden termina con
código 1 si falla la verificación o si la deriva absoluta, redondeada a segundos enteros, supera los
10 segundos. La lectura confirma los ajustes y la hora actual. La siguiente sincronización NTP queda
pendiente de comprobar.

Dahua usa `configManager.cgi` y `global.cgi?action=setCurrentTime`. Reolink recibe los objetos
originales con los campos solicitados modificados mediante `SetNtp` y `SetTime`. Si `GetNtp` y
`GetTime` no devuelven los tres objetos (`Ntp`, `Time` y `Dst`) con datos, netbrida se detiene antes
de escribir.

Dahua (`magicBox.cgi` y `global.cgi`) y Hikvision (ISAPI) usan HTTP Digest. Reolink abre una sesión
con token en `/cgi-bin/api.cgi` por HTTPS y la cierra al terminar. Las cámaras pueden bloquear la
cuenta o la dirección tras unos pocos accesos fallidos, así que netbrida se detiene al primer rechazo.

Los teléfonos IP y los adaptadores analógicos (`phone`) se leen por SIP: una petición OPTIONS por UDP al
puerto 5060, que no necesita cuenta ni login, así que no hace falta su contraseña y contestan los de
cualquier fabricante. `uptime` muestra el modelo y el firmware que el teléfono da en su User-Agent o su
Server, y `sip-options` la respuesta entera: el estado, cuánto tardó, la dirección desde la que se preguntó
y las cabeceras User-Agent o Server, Allow, Supported, Accept y Contact; `--port` pregunta otro puerto, como
el 5062 de la segunda línea de un Grandstream HT812. Un teléfono al que su aprovisionamiento dio otro
puerto, como algunas centralitas dan a cada Fanvil el suyo, lo pone en `sip.port`, y todas las funciones le
preguntan ahí. Un Yealink SIP-T42U con el firmware 108.87.0.20 solo contesta a una petición dirigida al usuario
de una de sus cuentas, normalmente su extensión: `sip.user` lo indica. Una petición sin respuesta se repite medio
segundo después, luego uno y dos segundos más tarde, y netbrida se rinde a los cuatro segundos. Cualquier
respuesta final, también un rechazo, dice que su pila SIP funciona; si está registrado solo lo sabe su servidor
SIP. Un teléfono que solo acepta SIP de su servidor solo contesta a un netbrida que se ejecute en él. Las
familias `yealink`, `grandstream` y `panasonic` nombran al fabricante, y `sip` a cualquier otro; sin `family`,
netbrida la toma del fabricante que nombra la respuesta.

La web de los teléfonos Yealink y de los adaptadores Grandstream se gestiona con el usuario y la
`password` o el `password_file` de la entrada del propio teléfono, nunca con la contraseña global, y con un
único intento de login, porque Yealink bloquea su web tras unos pocos logins rechazados. Los Yealink T2xG
tienen una web de servlets, por HTTP hasta el firmware 69.84 y solo por HTTPS desde el 69.86, que netbrida
reconoce por su formulario de login, y los T4xU y posteriores una API JSON por HTTPS; los dos certificados
suelen ser autofirmados (`tls.skip_verify`), y en las dos webs la contraseña va cifrada como la cifra su
página de login. Los adaptadores Grandstream HT81x se gestionan por HTTP, o por HTTPS
cuando lo rechazan o su dirección nombra ese puerto; desde el firmware 1.0.39 su login
pide también el usuario y la contraseña en base64, y cada cambio el token de la sesión. Los teléfonos
Panasonic y los de otros fabricantes no tienen funciones web.

- `check` entra y sale. `status` muestra el modelo, el firmware, la MAC, el tiempo encendido, la dirección
  IPv4, si hay una llamada en curso, y cada cuenta SIP de un Yealink o cada puerto de un adaptador con su
  usuario y su estado de registro; en un Yealink también la máscara, la puerta de enlace y los DNS en uso y el
  servidor de cada cuenta. Desde el firmware 1.0.39, la página de estado de un Grandstream sigue el idioma del
  adaptador: netbrida lee sus valores, que no lo siguen, y muestra el estado de los puertos como lo escribe la
  página. Un estado del gancho distinto de On Hook, o de Conectado en español, cuenta como llamada.
- `dns` muestra si el teléfono toma su dirección por DHCP y qué servidores DNS usa. Con
  `--servers 192.0.2.53,192.0.2.54` los fija, en lugar de los del DHCP cuando el teléfono toma su dirección por DHCP, y
  relee el ajuste; `--servers dhcp` vuelve a los del DHCP. Yealink admite dos servidores, y un adaptador
  Grandstream cuatro con DHCP y dos con dirección estática. Un Yealink T4xU cuya web es la versión 86 o
  posterior aplica el cambio en el acto; uno anterior, el T2xG y el Grandstream, en su siguiente arranque, y la
  salida lo dice. En Grandstream la función envía solo los campos de DNS y falla si cambió cualquier otro
  ajuste.
- `firmware --image FICHERO` instala un firmware de este equipo (un `.rom` del modelo en Yealink, un `.bin`
  en Grandstream) como lo hace su página de actualización: por trozos cuando un T4xU los pide. Espera a que
  el teléfono reinicie y falla si vuelve con la misma versión.
- `backup` guarda el `config.bin` cifrado de un Yealink o la configuración en texto de un Grandstream,
  contraseñas SIP incluidas, en el directorio de copias con permisos solo para el propietario; `restore` la
  carga, y el teléfono reinicia para aplicarla. `restore` rechaza una página web y, en un Grandstream, un fichero
  sin sus valores P, como el `.cfg` de un switch.
- `reboot`, `firmware`, `restore` y un cambio de `dns` rechazan un teléfono en llamada, y un adaptador cuya
  página de estado no lista ningún puerto que lo diga; los tres primeros esperan a que el puerto de la web
  vuelva a contestar.

Se probaron en teléfonos Yealink SIP-T42U (firmware 108.86.0.70, 108.86.0.90 y 108.87.0.20) y SIP-T27G
(69.84.0.15 y 69.86.0.165) y en un adaptador Grandstream HT812 (1.0.3.7 y 1.0.39.4); `firmware` pasó dos T27G
de 69.84.0.15 a 69.86.0.165, dos T42U a 108.87.0.20 pasando por 108.86.0.118, que Yealink pide para subir
desde V86 por la web, y el HT812 de 1.0.3.7 a 1.0.39.4. Según las notas de Grandstream, un HT812 con 1.0.39.4
o anterior no acepta 1.0.41.2 o posterior desde su página web, solo por aprovisionamiento en red. Un T27G con
69.84 cierra la conexión sin responder en cuanto tiene la imagen entera, y netbrida lo da por enviado: la
espera a su reinicio y la versión con la que vuelve dicen si la instaló. El HT812 contesta sus páginas CGI con
dos líneas de estado, la del servidor web y la de la página, y desde el firmware 1.0.39 con un error del shell
de la página entre ellas; netbrida se salta todo lo anterior a la de la página.

Las funciones de red, `netbrida net FUNCIÓN`, no necesitan equipo: `sadp` encuentra equipos Hikvision
por multicast, `snmp-sweep` y `snmp-walk` leen agentes SNMP, por su dirección, con la comunidad de `global.snmp`, y
`snmprec`, `sanitize`, `snmp-gap` y `snmp-gap-defs` convierten recorridos en ficheros snmprec y los
comparan, leyendo y escribiendo solo en el directorio de copias.

`--devices`, `--tag` y `--type` eligen los equipos de `fleet`, `check`, `clock`, `time-sync`, `backup` e
`inventory`, y `--devices` y `--tag` los switches de `locate`, `resolve`, `arp-audit` y `loop-audit`: un equipo debe
llevar todas las etiquetas dadas. Por MCP solo toman los equipos que el
cliente puede leer.

`fleet` muestra en una línea por equipo si responde, su familia y el tiempo que lleva encendido.
`--parallel` fija cuántos equipos consulta a la vez (8 por defecto, 32 como máximo). Para los equipos
UniFi consulta al controlador. Los teléfonos indican su modelo y firmware por SIP OPTIONS en `sip.port`
(5060 por defecto). Si un teléfono no contesta por SIP, figura como caído aunque tenga el puerto web
abierto. Para los demás equipos, `fleet` prueba primero por SNMP y después por el puerto TCP de la
dirección o, si se omite, por el 443 y luego el 80. Evita la consola porque algunos switches cuentan
una conexión telnet sin login como intento fallido. Solo SNMP aporta el estado de los puertos del
switch y las alarmas del SAI (PowerNet-MIB y UPS-MIB).

En un switch, `fleet` cuenta los enlaces Ethernet activos. `ports_down` cuenta los puertos habilitados
con descripción cuyo enlace está caído. También incluye los puertos habilitados con caída confirmada
cuando falló la consulta de sus descripciones. El detalle indica cuántos son estos últimos.

Si una columna SNMP de tipo de interfaz, estado administrativo o estado de enlace está vacía o
falla su lectura, el detalle muestra `ports not read`. Si solo faltan valores individuales o son
inválidos o desconocidos, muestra `incomplete port states` con el número de puertos Ethernet
afectados. Esos puertos quedan fuera de `ports_down`. Los demás siguen contando.

En `netbrida net fleet --json --strict`, una lectura incompleta deja `unread` a `true` en el equipo.
El total `unread` del informe cuenta equipos afectados, de modo que dos puertos incompletos del mismo
switch cuentan una vez. También cuentan las alarmas de SAI sin leer y los estados desconocidos de UniFi.
Ante estos problemas, la orden imprime el informe y termina con estado 3. Sin `--strict` muestra el
mismo informe y termina con estado 0.

`check` ejecuta el `check` de cada equipo configurado por la web y por la consola, y pide `sysName` a su agente
SNMP con la comunidad de la configuración; imprime una línea por equipo y después los fallos, como una
contraseña rechazada o un puerto de consola cerrado. Una web sin comprobación de login solo se sondea por TCP, y
una consola sin ella no se toca; un equipo sin login que comprobar que no responde ni por la web ni por SNMP, ni
por SIP si es un teléfono, también es un fallo. Cada equipo cuesta uno o dos logins: `--parallel` es 4 por
defecto, 16 como mucho. `fleet` y `check` admiten `--json`, que imprime un objeto JSON en vez de la tabla, y
`--strict`, que termina con estado 3 cuando el resumen encuentra un problema (un equipo que no responde, o no a
todo lo que se le pide, un puerto caído, una alarma de SAI, un login fallido), para la monitorización.

`clock` lee el reloj de cada equipo y ordena los resultados por la magnitud de la deriva respecto a
este servidor. `--max-drift` acepta una duración como `2m` o un número de segundos. Con el límite
predeterminado de `5s`, un adelanto o retraso de cinco segundos queda dentro del margen. La columna
RULE compara la zona horaria y el horario de verano con los de Europa central. `ok` indica que
coinciden, `wrong` que difieren, `unread` que falló la lectura y `-` que la familia no lee la regla.

`time-sync` requiere acceso `write` y ejecuta `time` si la deriva supera el límite o la regla es `wrong`.
Los switches toman la hora de este servidor por SNTP y guardan la configuración. Las cámaras Dahua y
Reolink usan NTP y ajustan la hora de inmediato. Una cámara dentro del límite de deriva y con la regla
correcta se omite aunque su servidor NTP sea incorrecto. Usa `time` en esa cámara para configurar y
verificar el servidor. Los switches `tplink-legacy` consultan la hora cada hora, el intervalo más corto
que admiten, porque un TL-SG5428 perdía siete segundos por hora entre consultas.
Los switches pueden tardar unos minutos en sincronizarse. Vuelve a comprobarlos con `clock`.

Si falla la lectura del reloj o de la regla, o falla `time`, `time-sync` termina con código 1 tras
procesar los demás equipos. Con `unread` y una deriva excesiva se intenta el ajuste y se mantiene el
código 1 aunque funcione. Cada equipo fallido cuenta una vez. Si hace falta corregir la hora y la familia
carece de `time`, el programa avisa para que la ajustes a mano.

`backup` requiere acceso `backup`, hace las copias solicitadas y enumera los fallos y las familias
sin función de copia. Si alguna copia falla, termina con código 1 tras procesar los demás equipos.
En ambas órdenes, la ausencia de una función en la familia no cuenta como fallo.

`inventory` lista modelo, número de serie y firmware por SNMP (la información de sistema de TP-Link,
PowerNet-MIB, ENTITY-MIB y, en último caso, `sysDescr`) y, con acceso `backup`, la fecha de la última copia.
Admite `--json`. Un equipo cuyo agente no responde, como una cámara o una radio airOS sin SNMP, toma
el modelo, el número de serie y el firmware de su
`uptime`, que entra en él, unos pocos equipos a la vez; uno cuyo agente no publica el número de serie, como un
switch D-Link DGS-1210, toma el de su `uptime` (en el DGS-1210, de la información del equipo de su web).

`locate` responde dónde está una MAC y qué switches son vecinos, por SNMP. Lee
la tabla de reenvío de cada switch configurado (Q-BRIDGE-MIB con la VLAN, si no BRIDGE-MIB) y sus vecinos
de LLDP-MIB. Con `--mac` (la dirección entera o una parte, con cualquier separador) imprime MAC, switch,
puerto y VLAN: primero los puertos sin vecino LLDP, donde cuelga el equipo, señalando los puertos con
varias direcciones (un switch no gestionado o un punto de acceso detrás), y después los puertos con
vecino, marcados como enlace de subida. Un vecino cuyo chassis ID de LLDP es la dirección buscada, como
una cámara o un teléfono que hablan LLDP, no se toma como enlace de subida. Cada línea añade el
fabricante de la dirección, de la lista OUI del IEEE del sistema (`/usr/share/hwdata/oui.txt`,
`/usr/share/ieee-data/oui.txt` o `nmap-mac-prefixes`), y el estado, la velocidad y la descripción del
puerto. `--ip` busca la MAC de una dirección IP en la tabla ARP de este servidor, si no en las de los
switches, y sigue como `--mac`. Siempre termina con los vecinos de cada switch y los switches que no
respondieron. El agente SNMP del switch debe estar activo.

Algunos switches, como varios modelos TP-Link, reparten las filas de su tabla de reenvío entre quienes la
recorren a la vez, sin dar ningún error. Las funciones que la leen (`locate`, `arp-learn`, `arp-audit`,
`loop-audit` y `contain`) se turnan en cada switch, también entre procesos, con un fichero de bloqueo por
switch en `locks`, dentro del directorio `state`; la que no puede escribir ahí lee sin esperar. Otro
programa que recorra la misma tabla en ese momento, como un sondeo de monitorización, sí puede quitarle
filas.

Todas las conexiones siguen la misma resolución: primero el nombre de un equipo configurado, después
las asignaciones DHCP locales actuales y finalmente DNS. Se aplica a las direcciones configuradas,
`locate --ip`, `wake --ip`, `resolve --ip`, `snmp-walk --host` y los equipos individuales de
`snmp-sweep --networks`. Los comandos de equipo y `--devices` admiten una IP o nombre que corresponda a
un único equipo configurado; conservan su familia, credenciales y permisos MCP. HTTP, SSH, SNMP, FTP y
Telnet usan esta resolución. Los certificados TLS y las claves SSH siguen comprobándose contra la
dirección original configurada.

Los comandos operativos rechazan varios candidatos IP/MAC, incluidos los nombres DNS con varias
direcciones; indica una dirección concreta o el nombre configurado para desambiguar. Los nombres DHCP
ignoran mayúsculas y el punto final. La declaración actual puede estar activa o caducada para permitir
Wake-on-LAN; una caducada solo cuenta si el nombre no tiene ninguna activa. Las concesiones reemplazadas o
libres y el historial guardado nunca eligen destinos automáticamente. Si la base DHCP seleccionada no se
puede leer, la operación falla. Cada invocación conserva una lectura de DHCP y reutiliza los destinos que
haya resuelto.

Configura hasta ocho servidores DNS mediante IPv4/IPv6 literales con puerto opcional:

```yaml
global:
  dns:
    servers: [192.0.2.53, '2001:db8::53', '192.0.2.54:5353']
    timeout: 2s
    disabled: false
```

Consulta todos los servidores configurados en paralelo, cada uno con su `timeout` (2s por defecto,
entre 10ms y 30s). Combina las respuestas y conserva qué servidores devolvieron cada una, aunque
coincidan. Un servidor que no responde no descarta los resultados de los demás. Los comandos operativos
rechazan el nombre si el conjunto contiene direcciones distintas. Sin servidores usa el resolvedor
del sistema, identificado como `system` porque no expone qué dirección respondió. Los servidores explícitos
sustituyen a los DNS del sistema; el resolvedor estándar sigue respetando el fichero local de hosts
y los dominios de búsqueda. Las respuestas obtenidas localmente sin contactar DNS llevan `source: local`
y `server` vacío. `disabled: true` desactiva DNS directo
e inverso y mantiene disponibles las IP configuradas y DHCP. `--local-only` omite SNMP pero permite DNS.
Las consultas inversas abarcan hasta 64 IP, cuatro simultáneas y un máximo conjunto de 10s; una nota
indica los resultados incompletos. Los PTR son etiquetas descriptivas: nunca conceden permisos ni
sustituyen la identidad con la que se autentica el equipo. Utiliza DNS de confianza y restringe quién
puede cambiar la base DHCP y la configuración.

```sh
netbrida net locate --ip office-pc
netbrida net wake --ip office-pc --broadcast 192.0.2.255 --dry-run
netbrida net snmp-walk --host printer.example.test --oids .1.3.6.1.2.1.1 --print
netbrida net snmp-sweep --networks printer.example.test
netbrida switch-dhcp-name interfaces
```

`resolve` relaciona direcciones IP, MAC y nombres DHCP. Elige exactamente un selector:

| Selector | Busca |
| --- | --- |
| `--ip DIRECCIÓN` | Una IPv4/IPv6 o nombre configurado/DHCP/DNS; muestra todas las direcciones coincidentes |
| `--mac DIRECCIÓN` | Una MAC o un fragmento, con cualquier separador; devuelve sus IP y nombres DHCP conocidos |
| `--name NOMBRE` | Nombre DHCP exacto, sin distinguir mayúsculas, más todas las respuestas DNS; devuelve IP y MAC |
| `--regex PATRÓN` | Una expresión regular que coincida con una IP, MAC, nombre DHCP o nombre PTR de DNS |

Las búsquedas por nombre combinan las concesiones DHCP y su historial con todos los DNS configurados,
aunque DHCP ya tenga el nombre. Tanto `--name NOMBRE` como `--ip NOMBRE` muestran las IP contradictorias
para poder diagnosticarlas.
Los nombres de resolución inversa se muestran aparte en `DNS PTR` y en el mapa JSON `dns`, indexado por IP;
no se guardan como nombres DHCP. El texto también muestra cada consulta DNS con servidor, nombre o IP
consultado, tipo de registro, respuestas y error. El JSON contiene ese detalle en `dns_responses`, en el
orden de configuración para cada consulta; el mapa `dns` mantiene los nombres PTR combinados. Las
respuestas vacías y los tiempos agotados quedan visibles por servidor. La búsqueda por nombre conserva
las direcciones múltiples y los nombres históricos. Las expresiones usan la sintaxis de Go: `(?i)` ignora
mayúsculas y `^`/`$` delimitan el inicio y el final. Las IP usan su forma canónica y las MAC,
minúsculas separadas por dos puntos, como
`00:00:5e:00:53:01`. Un nombre vacío no coincide con una expresión. Pon el patrón entre comillas en el
shell; los patrones vacíos o inválidos se rechazan antes de leer las fuentes.

Combina los vecinos IPv4/IPv6 y las direcciones locales de Linux
(Netlink), la caché ARP IPv4, las tablas de vecinos de los switches por SNMP (IP-MIB), las concesiones DHCP
locales y el historial guardado. Cada asociación muestra fuente, interfaz, estado, nombre y fechas
disponibles. Las rutas muestran por separado interfaz, IP de origen y puerta de enlace: la MAC del
router nunca se asigna al destino remoto. La interfaz SNMP es un `ifIndex`, no la boca del PC; para eso
se usa `locate`. `--local-only` omite SNMP y es incompatible con `--devices` y `--tag`. Las consultas
DNS siguen activas salvo que `global.dns.disabled` sea `true`. `--json` devuelve
`matches`, `routes`, `dhcp`, `dns`, `dns_responses` y `notes`, incluidas las fuentes no disponibles.
Conserva los conflictos.

DHCP usa `auto` por defecto y busca las rutas habituales de ISC DHCP y dnsmasq. Selecciona formato y
base con `--dhcp-type isc-dhcpd|dnsmasq --dhcp-db /ruta/absoluta`, o déjalos configurados mediante
`global.dhcp.type` y `global.dhcp.db`. `--dhcp-type none` excluye DHCP y su historial guardado. Repetir
el tipo configurado conserva su ruta. Cambiarlo descarta la ruta para esa consulta, salvo que también
se indique `--dhcp-db`. Usa ficheros de texto locales. No se admiten servidores remotos, SQL ni bases
binarias. Netbrida nunca modifica las concesiones ni reinicia DHCP. En ISC manda la última declaración
de cada IP. Las concesiones reemplazadas, libres y caducadas siguen siendo consultables. Netbrida no
intenta deducir una MAC de los DUID IPv6 de dnsmasq.

```sh
netbrida net resolve --ip 192.0.2.80 --local-only
netbrida net resolve --mac 00:53:01 --dhcp-type isc-dhcpd --dhcp-db /var/lib/dhcp/dhcpd.leases
netbrida net resolve --mac 00:53:01 --dhcp-type dnsmasq --dhcp-db /var/lib/misc/dnsmasq.leases --json
netbrida net resolve --name office-pc --local-only
netbrida net resolve --mac 00:00:5e:00:53:01 --local-only --json
netbrida net resolve --regex '(?i)^office-(pc|laptop)[0-9]+$' --local-only
netbrida net resolve --regex '^192\.0\.2\.(5[0-9]|60)$' --local-only --json
netbrida net resolve --regex '^00:00:5e:00:53:' --local-only
```

La herramienta MCP `network_resolve` acepta los mismos selectores como argumentos de texto: `ip`,
`mac`, `name` o `regex`. Por ejemplo, `{"name":"office-pc","local_only":true,"json":true}`.

Guarda asociaciones locales en `global.state/resolve.json` (por defecto `/var/lib/netbrida/state`),
de forma atómica, con permisos 0600 y límites de 16.384 asociaciones y 16 MiB. También consulta el
historial de las auditorías LAN sin cambiar su referencia inicial.

Para ver un cambio de nombre DHCP, consulta la MAC antes y después del cambio. Si `office-pc` pasa a
llamarse `office-pc2` con la misma IP y el nombre anterior desaparece del fichero de concesiones, la
consulta por MAC del ejemplo muestra ambos nombres. La entrada guardada de `office-pc` lleva
`"historical": true` y `"status": "history"`. Los cambios de mayúsculas y el punto final no crean
nombres nuevos. `wake` nunca utiliza nombres del historial.

Si un fichero contiene una IP de dnsmasq inválida o un campo de concesión ISC sin terminar, `resolve`
indica el error en `notes` y omite ese fichero de `dhcp`. Las demás fuentes y las coincidencias
guardadas siguen disponibles. Los resultados históricos conservan sus fechas. Repetir la búsqueda
no actualiza la última observación. `latest` señala la observación o transacción más reciente
conocida por IP, o por MAC al buscar una MAC, y conserva los empates.
Las búsquedas por nombre o expresión regular también agrupan `latest` por IP.
`last_seen` es la observación de caché o el `cltt` de ISC (en su defecto, `starts`); `observed_at` indica
cuándo netbrida leyó la fuente. dnsmasq no guarda la última transacción, por lo que esa fecha queda
vacía. La caducidad no se usa como última observación. Una concesión, vecino o ruta no demuestra que el
equipo esté conectado; no envía sondas. No puede recuperar asociaciones desaparecidas de todas las
fuentes antes de observarlas. Limita la consulta de rutas a 32 IP.

`wake` envía un [paquete Wake-on-LAN](https://manpages.debian.org/unstable/wakeonlan/wakeonlan.1.en.html),
como comando independiente de `resolve`. Indica una MAC unicast completa o `--ip DIRECCIÓN_O_NOMBRE`.
Un nombre DHCP aporta su MAC registrada, incluso si la asignación actual ha caducado: el PC apagado no
necesita seguir en ARP. Con una IP literal o un nombre que solo existe en DNS, consulta ARP local y las
tablas de vecinos de los switches; si falta la asociación o hay MAC contradictorias, no envía. El historial
guardado no elige destinos automáticamente. `--local-only`,
`--devices`, `--tag` y `--parallel` controlan esa consulta. No acepta fragmentos de MAC.

```sh
netbrida net wake --mac 00:00:5e:00:53:01 --broadcast 192.0.2.255 --dry-run
netbrida net wake --mac 00:00:5e:00:53:01 --broadcast 192.0.2.255
netbrida net wake --ip 192.0.2.80 --local-only
```

Usa UDP al puerto 9 por defecto; `--port` permite cambiarlo. Con una IP calcula el broadcast de la subred
local más específica que la contiene, sin suponer /24. Para una IP remota hay que indicar `--broadcast`.
Con solo MAC usa 255.255.255.255 por la ruta que elija el sistema; en servidores conectados a varias LAN,
indica el broadcast adecuado. `--dry-run` resuelve y muestra el destino sin enviar el paquete de encendido.
`--json` incluye MAC, destino, tamaño y si se ha enviado. El envío exige acceso write y la simulación read;
en MCP el permiso de red es `global.mcp.access`. El equipo debe tener Wake-on-LAN habilitado previamente
en su hardware y sistema operativo. Netbrida no cambia esos ajustes y enviar el paquete no confirma el arranque.

`arp-audit` vigila la tabla ARP de este servidor como arpwatch, solo leyendo. En cada pasada lee las
entradas completas de `/proc/net/arp` en las interfaces de `--interface` (por defecto todas las levantadas
con MAC y dirección IPv4) y, por SNMP, la tabla de reenvío, los vecinos LLDP y la tabla ARP (IP-MIB) de los
switches que puedes leer, que dicen de qué puerto cuelga cada MAC. Lo compara con lo que vieron las
pasadas anteriores, guardado en `lan.json` del directorio `state`, solo para el propietario; un fichero que
no reconoce la detiene en vez de sustituirlo. La primera pasada solo registra la línea base. Después avisa
de:

- alertas: una dirección de este servidor con otra MAC (`gateway-claimed`, la huella del ARP spoofing
  contra el router), una dirección cuya MAC cambió mientras la anterior la tenía dentro de `--recent`
  (`changed`, una hora por defecto) y una que volvió a una MAC que ya tuvo (`flip-flop`), en la tabla ARP
  de este servidor o en la de un switch;
- avisos: una MAC con varias direcciones (`multi-ip`), una MAC en una dirección IPv4 que nunca tuvo
  mientras tenía otra dentro de `--recent` que ya no tiene (`readdressed`: un equipo al que le cambiaron la
  dirección a mano, o que tomó una sin pedirla al DHCP), una dirección a la que la tabla ARP de un switch da
  otra MAC que la de este servidor (`conflict`, que también puede ser una entrada vieja del switch) y una
  dirección de `global.lan.dhcp_ranges` usada sin concesión (`no-lease`, más abajo);
- información: estaciones nuevas, señalando las MAC aleatorias, direcciones que el DHCP dio a otro equipo
  (la MAC anterior sin verse más de `--recent`) y MAC que pasaron a otro puerto de switch.

Las alertas se siguen mostrando durante `--recent`, así que una vigilancia que la lance cada pocos minutos
con `--strict` ve cada una; `--warnings` hace fallar también los avisos. `--stations` lista cada dirección
con su fabricante, puerto de switch y primera vez vista, y `--json` imprime un objeto. Las direcciones que
comparten o cambian de MAC a propósito van en `global.lan.expected`: una dirección VRRP y sus routers, un
hipervisor con varias direcciones, una radio que responde ARP por los equipos de detrás. Cada hallazgo de
un cambio dice las bocas de switch implicadas: de dónde cuelga ahora la MAC, según las tablas de reenvío, y
en su detalle dónde se vio por última vez la MAC a la que sustituye; un cambio en la tabla ARP de un switch
dice las dos en su detalle. `global.lan.change_exempt` lista, por MAC o por dirección o prefijo IPv4 o IPv6,
los equipos cuyos cambios no se avisan en absoluto (`changed`, `reassigned`, `flip-flop`, `conflict`,
`readdressed` y `multi-ip`), como un banco de pruebas o un grupo de máquinas virtuales; que otra MAC reclame
una dirección de este servidor sigue siendo una alerta. Desde este
servidor ve el ARP spoofing que envenena a este servidor, que necesita quien se pone en medio entre la LAN
y su router, pero no el envenenamiento entre otros dos equipos, cuyas tramas nunca le llegan. Las tablas ARP
de los switches que enrutan, guardadas en `lan.json` aparte para cada switch durante 30 días, muestran el
envenenamiento dirigido a ellos, como el de quien se pone en medio quitándole a un equipo su dirección en la
tabla de su router, y los cambios en redes en las que no está este servidor, donde verla por primera vez no es
un hallazgo. Sin switches, o sin comunidad, lee solo la tabla de este servidor.

Las tablas de reenvío de los switches dicen además qué equipos hay aunque este servidor nunca hable con ellos.
Cada MAC cuelga del puerto de acceso que tiene menos, uno sin vecino LLDP y que no está en `global.lan.uplinks`,
y `arp-audit` guarda las que vio en `lan.json` durante 30 días. No se dan los equipos para los que un puerto
listado es el que tiene menos, como este servidor y sus máquinas virtuales; de dos puertos con las mismas, el
que no está listado es el de acceso. Si solo se ve la estación por un enlace de subida, se desconoce su puerto
de acceso actual. La auditoría conserva el último puerto de acceso conocido y avisa de un traslado solo cuando
aprende otro distinto. Si añades ese puerto a `uplinks`, las auditorías olvidan la ubicación guardada y
conservan la estación y sus fechas. El primer puerto de acceso que se aprende después no cuenta como traslado.
La primera pasada que lee los switches, todos ellos, registra la línea
base, ya que sin uno tomaría por nuevos los equipos que cuelgan de él; después, una MAC aprendida por primera
vez es un aviso, `new-device`, con su puerto, su fabricante o que es aleatoria o administrada localmente, y su
dirección si la tiene la tabla ARP de este servidor, que se muestra durante `--recent`. Un puerto de acceso con
más MAC que `global.lan.max_port_macs` (4 por defecto) es un aviso, `crowded-port`: un switch pequeño, un hub o
un servidor con máquinas virtuales donde se esperaba un equipo. Un puerto con al menos 256 MAC y más de
`max_port_macs` genera una alerta `mac-flood`. Una inundación de MAC inventadas puede llenar la tabla
de reenvío del switch y hacer que envíe el tráfico de destino desconocido por todos los puertos.
`global.lan.shared_ports` lista los puertos a los que se conectan varios equipos a propósito, por ejemplo
a través de un punto de acceso. Estos puertos pueden generar la alerta `mac-flood`, pero la auditoría omite
`new-device` y `crowded-port` en ellos. La auditoría descarta las MAC de un puerto inundado.
Si un switch no responde, sus equipos pueden aparecer en el enlace que lleva a él. La auditoría
omite los recuentos por puerto en esa pasada.

`arp-learn` crea un inventario de las estaciones, como arpwatch aprende las suyas, y una vez creado, una MAC
que `arp-audit` o `arp-watch` ven y que no está en el inventario es un aviso, `new-station`, con su
dirección, fabricante, interfaz y la boca de switch de la que cuelga, que se muestra durante `--recent`; las
auditorías la añaden al inventario, así que cada estación es nueva una vez. Sustituye a `new-device`, que
incluye: oye también las estaciones de la tabla ARP de este servidor y de las capturas, y un cliente de un
puerto de `global.lan.shared_ports`, como un visitante de un punto de acceso, también es nuevo. Antes del
primer `arp-learn` ninguna estación es nueva y no se guarda nada, así que activarlo no satura los canales:
aprende como conocidas las estaciones de la tabla ARP de este servidor, las MAC que los switches aprendieron en
puertos de acceso salvo los inundados, y las que las auditorías guardaron en `lan.json` de los últimos 30
días, y después las auditorías siguen aprendiendo lo que ven durante `--duration` (24h por defecto, de `0s` a
720h), para que un equipo que solo está encendido parte del día no sea nuevo la primera mañana; `arp-audit` lo
anota mientras aprenden. `--macs` aprende solo las MAC que lista, como una estación nueva que aceptas, sin
tiempo de aprendizaje, `--list` muestra el inventario con cuándo se vio cada estación por primera y por última
vez, y `--forget` lo borra, lo que desactiva `new-station`. El inventario guarda una estación sin verse durante
un año, y 16384 como mucho. Aprender y olvidar exigen acceso `write`, porque deciden qué se avisa; listar,
`read`. `global.lan.known` lista equipos que nunca son nuevos, por MAC o por dirección o prefijo IPv4 o IPv6,
como una red de invitados; tampoco lo son los equipos de `global.lan.hosts`, las MAC de `global.lan.expected` ni
este servidor. [`netbrida monitor`](#monitor) sigue `new-station` como los demás hallazgos de `arp-audit`; al
ser un aviso, lo notifica con `global.monitor.severity: warning`.

```sh
netbrida net arp-learn --duration 24h            # aprende la LAN como está, y durante un día lo que se una
netbrida net arp-learn --macs 00:00:5e:00:53:66  # acepta una estación nueva
netbrida net arp-learn --list
```

`global.lan.dhcp_ranges` enumera los rangos IPv4 que reparte el servidor DHCP local. Usa
`primera-última`, una dirección o un prefijo. Cada auditoría lee los ficheros que selecciona
`global.dhcp`. Emite el aviso `no-lease` cuando una MAC usa una dirección de esos rangos y los
ficheros no contienen ninguna concesión para ese par. Por ejemplo, el servidor podría asignar a otro
equipo una IP configurada a mano. El aviso indica si otra MAC tiene ahora esa concesión. Cuentan las
concesiones caducadas porque las entradas ARP pueden durar más. Usa `global.lan.dhcp_exempt` para
autorizar excepciones por MAC, dirección IPv4 o prefijo.

Si falta la base o hay un error de lectura o de formato, `arp-audit` y `arp-watch` omiten los rangos,
explican el motivo en `notes` e incluyen `no-lease` en `unchecked`. [`netbrida monitor`](#monitor)
mantiene abiertos los avisos `no-lease` durante esas comprobaciones. Con `global.dhcp.type: none`,
los rangos se omiten por configuración, se indica el motivo y `no-lease` queda fuera de `unchecked`.
Para recibir avisos de `readdressed` y `no-lease`, configura `global.monitor.severity: warning`.

```yaml
global:
  dhcp:
    type: isc-dhcpd
    db: /var/lib/dhcp/dhcpd.leases
  lan:
    change_exempt: ['00:00:5e:00:53:40', 192.0.2.240/28]
    dhcp_ranges: [192.0.2.100-192.0.2.199]
    dhcp_exempt: ['00:00:5e:00:53:41']
```

`global.lan.hosts` lista equipos con la dirección y la MAC que deben tener, como una impresora, una cámara o
un servidor, y cada pasada los comprueba como alertas: otra MAC con la dirección de uno (`host-mac`), salvo
que `global.lan.expected` lo permita; su MAC con otra dirección y no la suya (`host-ip`); uno sin verse más de
`offline_after` (`host-offline`, 10 minutos por defecto, de 1m a 24h); y, para uno que nombra con `switch` y
`port` el puerto de acceso del que cuelga, su MAC aprendida en otro puerto (`host-port`): un equipo que se
queda la MAC de otro cuelga de otro sitio, y el switch la aprende donde envió por última vez. Sin `switch`
y `port` la auditoría solo muestra el puerto. Omite la comprobación si un switch no responde, si el
switch esperado no da una tabla de reenvío utilizable o si la MAC solo se localiza en un enlace de subida
configurado. `watch` limita las comprobaciones a una selección de `ip`, `mac`, `offline` y `port`.
Para saber quién tiene ahora esas direcciones, `arp-audit` envía un byte al puerto UDP 9 (discard)
de cada equipo local y de cada dirección local donde una tabla ARP sitúa su MAC. El kernel pregunta
por ARP y la auditoría espera las respuestas en `ip neigh` hasta 12 segundos, sin privilegios especiales.
Para un equipo de otra red, la auditoría consulta las tablas ARP y de reenvío de los switches.
Solo lo da por desconectado si respondieron todos.
[`netbrida monitor`](#monitor) sigue estas alertas como las demás, así que avisa de un equipo que cambia de
dirección o de MAC o queda offline, y de cuando vuelve.

`arp-watch` escucha las tramas ARP y el descubrimiento de vecinos IPv6 que llegan a este servidor durante
`--duration` (un minuto por defecto, de 5s a 30m), en las interfaces de `--interface` (con el mismo valor por
defecto, como mucho 16). Abre por interfaz sockets de paquetes que solo reciben, para lo que necesita root o
`CAP_NET_RAW`, y deja fuera las tramas que envía este servidor; un filtro en el núcleo se queda, del
tráfico IP, solo con el descubrimiento de vecinos y los redirects. Las solicitudes y los anuncios de vecino
reclaman direcciones IPv6 como ARP reclama las IPv4, los anuncios y las solicitudes de router reclaman su
origen, y la detección de direcciones duplicadas sondea. Ve lo que pasa entre dos pasadas de `arp-audit`,
como el ARP gratuito o un anuncio de vecino no solicitado, y avisa de:

- alertas: otra MAC que reclama una dirección de este servidor (`gateway-claimed`, diciendo si por
  petición, respuesta o ARP gratuito o con qué mensaje de descubrimiento de vecinos), una segunda MAC que
  reclama una dirección IPv4 o IPv6 en menos de un minuto (`conflict`) o la primera que vuelve
  (`flip-flop`, que es como se ve un ARP o neighbor spoofing en marcha), una trama de este servidor que
  vuelve por la interfaz que la envió (`own-frames`: un bucle, o alguien que usa su MAC), una interfaz que
  recibe `--storm` tramas ARP en un segundo (50 por defecto; las que el kernel descartó porque la captura
  se quedó atrás cuentan en el segundo en que lo dice), una MAC que pide más de `--scan` direcciones en un
  minuto o durante `--recent` (`arp-scan`, 100 por defecto) y un redirect ICMP o ICMPv6 hacia un router que
  `global.lan.gateways` (IPv4) o `ipv6_routers` (IPv6) no lista (`redirect`): un redirect lleva el tráfico
  de este servidor hacia un destino a otro router, que es lo que busca un man in the middle;
- avisos: una MAC que reclama varias direcciones IPv4 (`multi-ip`; un equipo IPv6 tiene varias por
  diseño) u otra que la que tenía dentro de `--recent` (`readdressed`), una dirección de
  `global.lan.dhcp_ranges` usada sin concesión (`no-lease`), un equipo que sondea una dirección de este
  servidor (`probe`, a punto de quedársela), un
  redirect mientras la lista de su familia no está puesta, y más de 4096 pares de dirección y MAC, o más
  peticiones ARP en un minuto de las que guarda el recuento de barridos, tras los que no sigue los nuevos
  (`flood`);
- información: tramas cuyo origen Ethernet no es la MAC por la que reclaman (`mismatch`, como las de una
  radio con ARP NAT), tramas de otra interfaz de este servidor en la misma LAN (`shared-lan`), y redirects
  hacia un router que la lista permite o que dicen que un destino está en el enlace.

Cada hallazgo sale una vez, con cuántas veces ocurrió. Al terminar, lo que vio se une al estado de
`arp-audit`, también las direcciones IPv6, frente a las pasadas anteriores de ambas: sus alertas y avisos
quedan como eventos, con el puerto de switch en el que las pasadas anteriores de `arp-audit` vieron cada MAC,
así que `arp-audit --strict` los muestra durante `--recent`, con el puerto que digan entonces los switches si
la captura no sabía ninguno. Una vigilancia puede
lanzar `arp-watch` sin `--strict` para alimentar el estado y dejar los avisos a `arp-audit`.
Las direcciones que dos routers comparten por VRRP, IPv4 o IPv6, van en
`global.lan.expected` con las MAC de ambos:

```yaml
global:
  lan:
    expected:
      - description: VRRP addresses of the two routers
        macs: ['00:00:5e:00:01:01', '00:00:5e:00:02:01', '00:00:5e:00:53:21', '00:00:5e:00:53:22']
        ips: [192.0.2.1, '2001:db8::1', 'fe80::1']
```

Un equipo pide por ARP las pocas direcciones con las que habla; uno que pide muchas en un minuto barre la
LAN en busca de equipos, como hacen arp-scan, nmap o netdiscover antes de un ataque, con peticiones o con
sondas sin dirección de origen. `arp-scan` cuenta las direcciones distintas que pide cada MAC en cualquier
minuto de la captura, y las suma en el estado entre pasadas durante `--recent`, así que un barrido más lento
que pide más de `--scan` en ese tiempo también es una alerta, que dice que es lento; el estado guarda de cada
MAC como mucho una dirección más que `--scan`, con cuándo la pidió por última vez. Solo suma lo que oyen las
capturas, no lo que pasa entre pasadas. Los equipos que barren a propósito, como la monitorización, o un
router que pregunta por muchos equipos, van en `global.lan.scanners`, por MAC o por dirección o prefijo
IPv4:

```yaml
global:
  lan:
    scanners: [192.0.2.5]
```

Mientras escucha, `arp-watch` oye también los mensajes DHCP que pasan y los anuncios de router, que
`rogue-audit` solo oye unos segundos: un socket de paquetes por interfaz cuyo filtro se queda solo con UDP a
los puertos de DHCP. Las ofertas y confirmaciones que un servidor envía por difusión y cada anuncio de router
se comprueban con las listas de `rogue-audit`, más abajo, y sus alertas y avisos (`rogue-dhcp`, `rogue-dns`,
`rogue-gateway`, `rogue-prefix`, `rogue-router`, indicando que los oyó `arp-watch`) se unen al estado, donde
`rogue-audit` los muestra durante su `--recent` y `arp-audit` los deja fuera, así que la vigilancia avisa una
sola vez de cada uno; sin ninguna lista no se comprueba nada. Los servidores responden a la mayoría de los
clientes por unicast, que nunca llega a este servidor, así que solo se oyen las respuestas por difusión. Los
discover y request de los clientes también cuentan: más de `--starvation` MAC de cliente distintas pidiendo
dirección en una interfaz en un minuto (100 por defecto) es una alerta, `dhcp-starvation`, que es como se ve
una herramienta que se queda con todas las direcciones del pool de un servidor, cada una desde una MAC
inventada; muchos equipos arrancando a la vez tras un corte de luz pueden parecerlo también.

`loop-audit` busca bucles de red por SNMP, solo leyendo: nunca activa el spanning tree ni la detección de
bucles de un switch, que cambia la topología y queda a tu cargo. Lee dos veces cada switch que puedes leer,
separadas por `--interval` (10s por defecto, de 1s a 5m), y avisa de:

- alertas: un puerto que recibe `--storm` broadcasts por segundo o más (500 por defecto), o `--multicast`
  multicasts por segundo o más (`multicast-storm`, 200 por defecto: las inundaciones de mDNS, SSDP e IGMP
  hacen daño con menos tramas, porque todos los equipos las reciben; los contadores no dicen el grupo); un
  puerto sin
  vecino LLDP que devuelve casi tantos broadcasts como recibe, al menos `--reflection` por segundo (10 por
  defecto), que es como se ve un bucle detrás de un puerto de acceso; una MAC que no deja de cambiar de
  puerto (`mac-flap`); una MAC de este servidor aprendida en un puerto que no es el camino hacia él
  (`own-mac`); un cambio del spanning tree durante el intervalo; un puerto STP roto; una raíz del spanning
  tree que no es `global.lan.stp_root` (`stp-root`); y un vecino LLDP que anuncia activada la capacidad de
  bridge o de router en un puerto que no listan `global.lan.uplinks` ni `shared_ports` (`lldp-bridge`), salvo
  los switches que lee y los teléfonos; nombra los switches de la configuración que no se han leído, porque
  puede ser uno de ellos;
- avisos: STP apagado en los puertos levantados (un puerto sin enlace se lee desactivado de todos modos,
  y a un miembro de un agregado con STP lo cubre el agregado, según `ifStackTable` o la columna LAG de
  TP-Link; un TP-Link SG3428 da el STP apagado en sus miembros), un cambio del spanning tree dentro de
  `--recent`, un bridge de este servidor con STP apagado y dos puertos o más, y un `mac-flap` de equipos que
  cambian de punto de acceso. Cuando una MAC se ha movido, su switch se lee dos veces más, separadas por
  `--interval` y como mucho 10s: en un bucle la MAC sigue moviéndose, y tras un cambio de punto de acceso se
  queda. Las MAC aleatorias o administradas localmente, como las de los teléfonos, son un aviso sin esas lecturas
  si no se ha movido ninguna otra, porque un bucle mueve también las demás. Las de máquinas virtuales de QEMU
  (`52:54:00`) y las de los equipos de `global.lan` son una alerta al primer movimiento, igual que una MAC que
  una lectura posterior no encuentra;
- información: los puertos que bloquea el STP, donde estaría un bucle.

Un puerto con vecino LLDP cuenta como enlace entre switches: ahí no se busca reflexión, y puede ser el camino
hacia este servidor. Por eso un switch o un router enchufado en un puerto de acceso, o un equipo que habla
LLDP para parecerlo, es una alerta propia, `lldp-bridge`, con el chassis ID, el nombre, el puerto y las
capacidades que anuncia (`lldpRemSysCapEnabled`). Los switches que lee loop-audit no son hallazgo, reconocidos
por el chassis ID (`lldpLocChassisId`) o la dirección de bridge que da cada uno, ni tampoco un vecino que
anuncia además la capacidad de teléfono, como hace un teléfono IP para el ordenador enchufado a él. Otro
switch o un punto de acceso puestos a propósito van en `shared_ports`. Un switch cuyos vecinos LLDP no se han
podido leer cuenta como uno que no respondió: en él no se buscan ni la reflexión ni los puertos de este
servidor.

El camino hacia este servidor es un puerto con vecino LLDP, un puerto de `global.lan.uplinks` o, si no, el
puerto donde la primera pasada encontró su MAC, que guarda el estado. Una primera pasada que la encuentra
en varios puertos, como haría un bucle, no guarda ninguno: cada uno es entonces una alerta hasta que
`global.lan.uplinks` diga cuál es. `--ports` lista cada puerto del bridge con su estado, su STP y los
broadcasts y multicasts por segundo de entrada y de salida. Un switch que no da su tabla de reenvío por
SNMP, como el TP-Link TL-SG5428, se queda sin la comprobación de MAC que saltan, como dicen las notas.
Tampoco la tiene uno cuya tabla nunca nombra un port-channel levantado, como el TP-Link SG3428: pone las
direcciones que aprende por él en puertos de acceso, así que `arp-audit` y `locate` dejan también fuera su
tabla, con una nota. Las tasas son una muestra de unos segundos: un bucle que va y viene puede caer entre
dos pasadas. No se leen las MIB de detección de bucles de cada fabricante.

Cada switch en el que funciona el STP dice cuál es el bridge raíz de su spanning tree, que una nota muestra
con su prioridad y los switches que lo dan. `global.lan.stp_root` nombra el que debe ser la raíz, un switch
de la configuración o la MAC de su bridge; cualquier otra raíz es una alerta, `stp-root`, una por raíz
aunque la den varios switches. Un equipo que envía identificadores de bridge mejores que los de la raíz,
como hace yersinia con prioridad 0, se convierte en raíz y hace pasar por él el tráfico entre los switches;
lo mismo pasa con un switch conectado con una prioridad más baja, que corta enlaces al cambiar el árbol. Si
el switch de `stp_root` no responde, la raíz queda sin comprobar, con una nota.

Con MSTP cada instancia tiene su propia raíz, que da la IEEE8021-MSTP-MIB (`ieee8021MstpDesignatedRoot`):
donde un switch la da, una nota muestra la raíz de cada instancia y los switches que la dan, y una que no es
la que `stp_instance_roots` nombra para la instancia, o si no `stp_root`, también es una alerta `stp-root`,
como cuando las instancias reparten la carga entre dos switches. Un switch con STP que no da esa MIB, como
uno con un spanning tree por VLAN (PVST) o con una MIB de MSTP propia del fabricante, queda anotado: solo se
lee su raíz común.

```yaml
global:
  lan:
    stp_root: core-switch
    stp_instance_roots: {2: core-switch-b}
```

`rogue-audit` busca servidores DHCP y DNS, routers IPv6 y servidores DHCPv6 que no figuran en
`global.lan.dhcp_servers`, `dns_servers`, `ipv6_routers` ni `dhcpv6_servers`. En cada interfaz que audita
difunde un DHCP discover desde la MAC de la interfaz, como hace un cliente que busca dirección, pidiendo a los
servidores que difundan sus ofertas, y desde su dirección IPv6 de enlace local una solicitud de router y un
DHCPv6 solicit, y lee las respuestas durante `--duration` (5s por defecto, de 1s a 30s, lo que da margen a un
servidor que hace ping a una dirección antes de ofrecerla, como dnsmasq durante 3s); nunca pide la
dirección ofrecida, así que no se toma ninguna concesión, pero los servidores registran el discover y el
solicit. Un socket de paquetes los envía y lee las respuestas, lo que necesita root o `CAP_NET_RAW` y dice la
MAC de la que llegó cada una: la de un relay cuando el servidor está en otra red. Lee también lo que envía este
equipo, y difunde el discover otra vez por la pila IP, así que un servidor DHCP que corre en él, cuyas ofertas
salen por la interfaz y nunca entran, se lista y se comprueba como cualquier otro, con la MAC de la interfaz,
tanto si lee el cable, como el servidor de ISC, como si lee un socket UDP, como dnsmasq. A un router o a un
servidor DHCPv6 de este equipo no se le pregunta así: solo se le oye si se anuncia por su cuenta mientras la
auditoría escucha. Un dnsmasq que sirve varias de las interfaces auditadas hace ping a una dirección tras otra,
así que necesita unos 3s más de `--duration` por cada una. Una oferta DHCP se comprueba
por su identificador de servidor, y por la MAC de la que llega cuando su servidor está en la red: uno
permitido por dirección cuya oferta llega desde otra MAC que la que da a esa dirección la tabla ARP de este
servidor es un servidor ajeno que tomó su identificador o comparte su dirección, como puede hacer un router
doméstico. Una respuesta DHCPv6 se comprueba por la dirección de la que llega, la del relay si la reenvía.
Un servidor de las listas, o uno comprometido, puede dar a los equipos otra pasarela u otro resolver, así que
también se comprueba lo que anuncian: los DNS de las ofertas, de los anuncios de router (RDNSS) y de las
respuestas DHCPv6 contra `dns_servers`, los routers de las ofertas (opción 3) contra `gateways`, y la
dirección que da una oferta o una respuesta DHCPv6 y los prefijos que anuncia un router contra `prefixes`. Se
envía una consulta DNS (los servidores de nombres de la raíz) a cada dirección de las redes de esas
interfaces, unas cien por segundo y hasta /22 cada una, para ver quién responde; un detector de intrusiones
puede tomarlo por un escaneo.

Sus hallazgos son alertas: `rogue-dhcp` para un servidor DHCP que no figura, con lo que ofrece, `rogue-dns`
para un DNS que no figura y responde o que anuncia un servidor, `rogue-gateway` para un router que no está en
`gateways` y anuncia una oferta, `rogue-prefix` para un servidor que permiten las listas y da a los equipos una
dirección o un prefijo fuera de `prefixes` (uno que no figura ya dice lo que da en su propia alerta),
`rogue-router` para un router que no figura y
se anuncia, con la ruta, los prefijos y los DNS que da a los equipos, y `rogue-dhcpv6` para un servidor DHCPv6
que no figura y contesta, con las direcciones y los DNS que ofrece: lo que hace mitm6 para quedarse con el
servidor de nombres de los Windows, que prefieren IPv6. Un DNS que solo rechaza consultas, un router que no da
a los equipos ruta, prefijo ni DNS y un servidor DHCPv6 que no ofrece nada son avisos. Se lista cada servidor
oído, con las pasarelas que anuncian las ofertas, con `allowed`, `rogue`, o `unchecked` si su lista no está
definida, y su MAC (la de un DNS o una pasarela, si la tiene la tabla ARP); `netbrida net locate --mac`
encuentra luego su puerto de switch.

`dhcp_servers` admite MAC o direcciones o prefijos IPv4, y un servidor que figura por su MAC no se comprueba
contra la tabla ARP, como necesita uno que ofrece desde otra MAC que la de su identificador, por ejemplo una
pareja de routers que comparten una dirección VRRP; `dns_servers` admite direcciones o prefijos IPv4 e IPv6,
así que los resolvers IPv6 que anuncian los routers también deben figurar ahí; `gateways`, direcciones o
prefijos IPv4; `prefixes`, prefijos IPv4 e IPv6, los de las redes y los que anuncian los routers, así que una
LAN que da direcciones IPv6 lista ambos; `ipv6_routers` y `dhcpv6_servers`, MAC o direcciones o prefijos IPv6,
porque los routers se anuncian desde direcciones de enlace local, que a menudo se forman con la MAC. Una lista
que no está definida no comprueba nada; una definida pero vacía no permite ninguno, como `dhcpv6_servers: []`
en una LAN sin DHCPv6. Una interfaz sin dirección IPv6 de enlace local solo se pregunta por DHCP, con una
nota. Las alertas y avisos que `arp-watch` sacó de los servidores que oyó mientras escuchaba también se
muestran durante `--recent` (una hora por defecto), salvo los que ya dice esta pasada, así que no se escapa
un servidor que responde solo de vez en cuando.

```yaml
global:
  lan:
    dhcp_servers: [192.0.2.2]
    dns_servers: [192.0.2.2, 192.0.2.3, '2001:db8:1::53']
    gateways: [192.0.2.1]
    prefixes: [192.0.2.0/24, '2001:db8:1::/48']
    ipv6_routers: ['00:00:5e:00:53:01']
    dhcpv6_servers: []
```

`poison-audit` busca equipos que contestan consultas LLMNR, NBT-NS o mDNS por nombres que no tiene ningún
equipo, como hacen los envenenadores tipo Responder: un Windows que no resuelve un nombre por DNS pregunta a
la LAN, y el envenenador que contesta se lleva su conexión y las credenciales que envía. Desde la primera
dirección de cada interfaz que audita pregunta un nombre aleatorio por LLMNR (224.0.0.252), por mDNS
(224.0.0.251, escuchando también en el grupo, donde contestan algunos envenenadores) y por NBT-NS, en difusión
en su red (no en una /31 ni /32), y lee las respuestas durante `--duration` (2s por defecto, de 1s a 30s).
Pregunta también por `wpad` de las mismas formas: un navegador o Windows lo pide para encontrar el proxy web de
la LAN, así que un envenenador que solo contesta a ese nombre, como se puede configurar Responder, sigue
llevándose el tráfico web de los equipos. Desde la dirección IPv6 de enlace local de la interfaz, si la tiene,
vuelve a preguntar ambos nombres por LLMNR (ff02::1:3) y mDNS (ff02::fb), pidiendo direcciones IPv6, como hacen
los equipos que prefieren IPv6. Ningún equipo tiene ese nombre, así que cada respuesta es una alerta,
`name-poison`, con los protocolos por los que llegó para cada nombre y la MAC del equipo, al que pregunta por
ARP si la tabla ARP no la tiene, o para una dirección IPv6 la que se lee de ella cuando se formó con la MAC
(EUI-64); una respuesta que repite la pregunta y contesta con el nombre de su propio equipo, como hacen algunos
respondedores mDNS a cualquier consulta, no es una respuesta. Un equipo que de verdad se llama `wpad` también
contesta, y los equipos toman de él su proxy: si debe serlo, mejor que lo den el DNS o el DHCP. No necesita
privilegios, pero un cortafuegos de este servidor debe dejar pasar las respuestas: llegan desde el equipo que
contesta, no desde la dirección de multidifusión o difusión preguntada. Las respuestas mDNS enviadas al grupo
necesitan el puerto 5353, que comparte un respondedor mDNS de este servidor como Avahi; si no se puede
compartir, una nota dice que esas respuestas no se oyen.

`net unifi-audit` genera una alerta por equipo desconectado, aislado o con error de adopción
(`unifi-offline`) y un aviso por actualización de firmware disponible (`unifi-update`). El monitor
sigue cada problema por el nombre configurado. Si falla la controladora, falta el equipo o se desconoce
su estado, queda en `unanswered` para mantener abiertos los problemas existentes. Usa `--json` para
obtener el informe o `--strict` para salir con estado 3 si hay alertas. Añade `--warnings` para incluir
también los avisos en esa decisión.

`management-audit` comprueba, de solo lectura, cómo se gestionan los equipos de la configuración, los que eligen
`--devices`, `--type` y `--tag`, por defecto todos, `--parallel` a la vez (8 por defecto). `--checks` elige entre
las cuatro comprobaciones, por defecto todas:

- `snmp`: pide al agente de cada equipo sysObjectID con las comunidades de fábrica `public` y `private`, un GET y
  nada más, y da como alerta, `factory-community`, una que contesta: con ella cualquiera en la red lee el equipo, y
  con `private` a menudo cambia su configuración. La comunidad con la que netbrida lee el equipo no se pregunta, con
  una nota si es una de ellas. Un equipo cuenta cada comunidad que rechaza como una petición SNMP fallida, y puede
  enviar un trap `authenticationFailure`.
- `services`: telnet (tcp/23) y HTTP (tcp/80) que aceptan conexiones en un equipo que según
  `global.closed_services` debe tenerlos cerrados, salvo los que lista su `open_services`, como una tarjeta de
  SAI cuya única web es HTTP, son alertas, `telnet-open` y `http-open`: sus logins cruzan la red en claro. Un
  puerto 80 que a `GET /` solo contesta con una redirección a `https://` está cerrado. Telnet solo se sondea
  donde debe estar cerrado, porque los switches TP-Link cuentan las conexiones telnet sin login como logins
  fallidos: uno que se deja abierto se sondea, y se cuenta, en cada pasada.
- `ssh`: lee la clave SSH de cada equipo en tcp/22, con los algoritmos `ssh` de su configuración, y corta la
  conexión dentro del intercambio de claves, antes de cualquier login, así que el servidor anota una conexión
  cerrada antes de autenticarse. La clave no se comprueba con `known_hosts`, que sí usan los logins.
- `https`: lee el certificado que presenta el equipo en el puerto de su `address`, o si no en tcp/443, sin
  fiarse ni desconfiar de él, así que uno autofirmado o caducado se lee como cualquier otro.

`management.json` en el directorio `state` guarda la primera clave y el primer certificado que presenta cada
equipo en su dirección, con una nota que nombra los equipos guardados; uno distinto después es una alerta,
`ssh-host-key` o `https-certificate`, con la huella guardada en `previous`, que sigue informándose durante
`--recent` (1 hora por defecto) mientras el nuevo ocupa su lugar: un equipo reiniciado de fábrica o sustituido,
un firmware nuevo, un certificado renovado o un equipo en medio. Un equipo cuya dirección cambia en la
configuración empieza de nuevo, y uno que ofrece varios tipos de clave puede presentar otro tras actualizar el
firmware, que también es un cambio. Un equipo que no contesta a ninguna comprobación, ni por SNMP con la
comunidad configurada ni por TCP en el puerto de su web, aparece en `unanswered`.

```yaml
global:
  closed_services: [telnet, http]
devices:
  rack-ups:
    address: 192.0.2.20
    type: ups
    open_services: [http]        # su única web
```

`canary-audit` consulta las conexiones guardadas por el canario del [monitor](#monitor). Cada
origen visto dentro de `--recent` (1h por defecto, de 1m a 168h) genera una alerta `canary`.
El detalle agrupa los puertos por dirección local e indica el total de conexiones y la hora de
la última. La MAC procede de la tabla ARP local o del último par registrado por `arp-audit`.
`where` muestra el último puerto del switch registrado para esa MAC. Un origen detrás de un
router normalmente carece de ambos datos.

En JSON, `listening` recoge las últimas escuchas registradas. Queda vacío tras una parada ordenada
o si no hay puertos configurados. `hits` contiene un registro por origen, dirección local y puerto
TCP en cada lote. El mismo grupo puede aparecer en varios lotes. Se muestra mientras su última
conexión esté dentro de `--recent`. Los orígenes permitidos en `global.lan.scanners` siguen en
`hits` y generan una nota en lugar de una alerta. La herramienta MCP `network_canary_audit`
acepta `{"recent":"1h","json":true}`.

Cada lote admite hasta 1.024 grupos distintos. Una nota indica si se omitieron conexiones.
`canary.json` guarda hasta 4.096 registros y al actualizarse descarta los grupos de más de siete días.

`hardening-audit` dice qué protecciones tiene encendidas cada switch, sin preguntar a ninguno: lee la copia de
configuración más reciente de cada uno, las que guarda `net backup`, de los switches que eligen `--devices` y
`--tag`, por defecto todos aquellos sobre los que tienes acceso `backup`. Una protección apagada es un aviso.
`--checks` elige entre las cinco, por defecto todas:

- `dhcp-snooping`: DHCP snooping, o el filtro de servidores DHCP de los switches que lo tienen. Apagada,
  `no-dhcp-snooping`: un equipo en cualquier puerto puede servir DHCP.
- `arp-inspection`: inspección dinámica de ARP. Apagada, `no-arp-inspection`: un equipo en cualquier puerto
  puede contestar ARP por la dirección de otro.
- `bpdu-guard`: BPDU guard, o BPDU protection como lo llama D-Link. Apagada, `no-bpdu-guard`: un switch
  enchufado a cualquier puerto puede quedarse con la raíz del spanning tree.
- `storm-control`: un límite a las tramas de broadcast, multicast o unicast desconocido. Apagada,
  `no-storm-control`: un bucle o un equipo averiado inunda toda la VLAN.
- `management`: un límite a las direcciones que gestionan el switch. Apagada, `management-open`: cualquier
  equipo llega a su web, su consola y su agente SNMP. Donde la configuración nombra las direcciones, una que
  `global.management` no lista, un prefijo o un rango es `management-wide`.

Lee los lenguajes de configuración de cinco familias, que reconoce por cómo nombra cada uno sus puertos:
`tplink` (`tplink-legacy` y `tplink-new` escriben el mismo), `dlink-dgs1510`, `dlink-dgs2000`, `fs-s3900` y
`fs-ies3110`. Una protección que se pone puerto a puerto cuenta como encendida cuando la tiene algún puerto, y
la tabla dice en cuántos de los de la configuración, troncales y enlaces incluidos: ningún hallazgo dice que a
algún puerto de acceso le falte. En un `dlink-dgs1510` o un `fs-s3900`, cuyo límite de gestión es una lista de
acceso, las direcciones no se comparan, y una que solo está en la web, en las consolas o en SNMP cuenta como
encendida. Un switch sin copia, uno sobre el que no tienes acceso `backup` y uno cuya copia no es una
configuración de esas, como la binaria de un `dlink-dgs1210` o una página que el switch mandó en su lugar, sale
como no leído, en `unanswered`, con una nota. La auditoría sabe lo que tenía la copia cuando se hizo, que
muestra la columna `BACKUP`: haz antes copias nuevas. `--strict` falla con alertas, y estos son avisos: añade
`--warnings`.

```sh
netbrida net backup --type switch
netbrida net hardening-audit --checks bpdu-guard --checks storm-control --strict --warnings
```

En el objeto JSON de `arp-audit`, `arp-watch`, `canary-audit`, `loop-audit`, `poison-audit`, `rogue-audit`,
`unifi-audit`, `management-audit` y `hardening-audit`
cada hallazgo lleva un `problem`: un nombre que se mantiene de una pasada
a otra mientras dura el problema, para que una vigilancia lo siga. Deja fuera lo que cambia entretanto, como
cuál de dos MAC reclamó antes una dirección, el puerto donde se vio por última vez una MAC que salta o las tasas
de una tormenta, así que un bucle que mueve muchas MAC es un solo problema de su switch. `unanswered` lista los
switches que no respondieron o que no dieron todo lo que lee, como sus vecinos LLDP o el final de una tabla,
cuyos hallazgos pueden faltar; en `loop-audit`, también el que respondió a la primera lectura y no a la segunda,
en `management-audit` los equipos, y en `hardening-audit` los switches cuya configuración no leyó. `unchecked`
lista los tipos de hallazgo que la pasada no pudo buscar: `no-lease` sin las concesiones DHCP, `host-mac`, `host-ip`
y `host-offline` cuando falló la pregunta por ARP, y `storm`, `multicast-storm` y `reflection` cuando el agente SNMP
de un switch se reinició entre las dos lecturas.
Si hay switches configurados y ninguno da una tabla de reenvío utilizable, `arp-audit` marca como pendientes
`host-port`, `new-device`, `crowded-port` y `mac-flood`. En ese caso `loop-audit` marca `own-mac` y `mac-flap`.
Este último necesita dos lecturas del mismo switch.
Aunque otros switches den sus tablas, `arp-audit` incluye `host-port` en `unchecked` si un equipo vigilado
solo se localiza en un enlace de subida o si su switch quedó fuera de la consulta o no dio una tabla
utilizable. Así el monitor evita contar esa pasada como limpia para los problemas `host-port` abiertos.
La auditoría sigue avisando de los puertos de acceso incorrectos que ha podido comprobar.

`contain` lleva de un hallazgo al puerto del switch. Toma la MAC que da un hallazgo de `rogue-audit`,
`poison-audit`, `arp-audit` o `canary-audit` (`--mac`), o una dirección que tiene una sola MAC (`--ip`),
encuentra el puerto de acceso del que cuelga el equipo y propone apagarlo. No cambia nada salvo que
`--confirm` repita el switch y el puerto que nombró la propuesta: entonces ejecuta ahí `port-state` con
`--state disable`, que necesita acceso `write` a ese switch. `port-state` comprueba el cambio y no lo guarda,
así que un reinicio del switch vuelve a encender el puerto, igual que `port-state --state enable`. Nada
ejecuta `contain` por su cuenta: el monitor no lo hace, y un cliente MCP tiene que preguntarte antes.

Lee por SNMP las tablas de reenvío de todos los switches que puedes leer y toma el puerto sin vecino LLDP que
tiene menos MAC, como hace `arp-audit`. SNMP y la web o la consola de un switch nombran el mismo puerto de
formas distintas (`gigabitEthernet 1/0/5` y `Gi1/0/5`, `Slot0/5` y `5`), así que pregunta a la función
`interfaces` de ese switch y toma un nombre solo si encaja un único puerto. Rechaza, y dice por qué:

- un puerto de `global.lan.uplinks` o de `shared_ports`, y uno con más MAC que `global.lan.max_port_macs`
  (4 por defecto), que puede llevar a un switch que netbrida no lee. Las demás MAC de un puerto que sí
  propone se listan, porque también se quedan sin red;
- un puerto con tantas MAC como el de otro switch que también aprendió el equipo: uno de ellos lleva al otro
  switch, y `global.lan.uplinks` dice cuál;
- este servidor, un equipo de la configuración cuya dirección tiene esa MAC en la tabla ARP de este servidor o
  de un switch, o en una concesión de su servidor DHCP, y un servidor o un router que permiten `dhcp_servers`,
  `dns_servers`, `gateways`, `ipv6_routers` o `dhcpv6_servers` de `global.lan`, por su MAC o por una dirección
  así. El rechazo nombra la tabla: un equipo que responde por la dirección de un router se ve ahí igual. Un
  equipo configurado por un nombre que no resuelve solo da un aviso;
- una dirección que tienen dos MAC, que es lo que deja un equipo que responde por otro: indica `--mac`;
- una búsqueda en la que un switch no respondió, porque el equipo puede colgar detrás de él, o no dio entera su
  tabla ARP, porque el equipo puede ser un router o un servidor que solo esa tabla delata; una MAC que ningún
  switch aprendió en un puerto sin vecino LLDP; y un puerto cuyo nombre no puede dar con certeza. Un switch que
  responde y no da una tabla de reenvío de la que fiarse solo da un aviso, porque el equipo puede colgar de él;
- un `--confirm` que nombra otro puerto que aquel del que cuelga el equipo ahora, como cuando se ha movido.

```sh
netbrida net contain --mac 00:00:5e:00:53:66
netbrida net contain --mac 00:00:5e:00:53:66 --confirm "sw1 Gi1/0/5"
netbrida sw1 port-state --port Gi1/0/5 --state enable    # volver a encenderlo
```

Estas funciones se han probado con equipos reales, de lectura salvo que la tabla diga otra cosa (las de
switch que cambiaron un equipo real van después). El resto solo se ha probado con equipos simulados,
incluidas casi todas las que cambian un equipo:

| Familia | Probadas con equipos |
| --- | --- |
| `tplink-legacy` | detect, check, backup, interfaces (web y consola del T2600G), uptime, snmp show, clock |
| `tplink-new` | detect, check, json (load y read), interfaces, uptime, snmp show, backup, poe, vlans, clock |
| `dlink-dgs1510` | detect, check, console, interfaces, uptime, snmp show, backup |
| `dlink-dgs1210` | detect, check, backup, console, web, interfaces, uptime, snmp show, poe, errors, clock |
| `dlink-dgs2000` | detect, check, rpc-get, interfaces, uptime, snmp show, backup |
| `fs-s3900` | detect, check, interfaces, uptime, snmp show, backup, clock |
| `apc-nmc` | info (telnet y SSH), files (FTP), download (SCP), uptime, snmp show, backup |
| `supermicro` | info, interfaces, uptime, snmp show, backup, sensors, boot (show), intrusion (show y reset) |
| `airos` | exec, interfaces, uptime, snmp show, backup |

`backup` falla en un BMC Supermicro con firmware 3.78.04. El BMC escribe el fichero, pero su descarga
responde «File Not Found» a las mismas peticiones que funcionan con el firmware 3.89. Los firmware
probados sin problemas son 1.82, 3.89 y 01.74.26. El firmware 3.78.04 además rechaza el login web tras
cuatro en unos 20 minutos, aunque cada uno haya cerrado sesión.

De las funciones de red, `locate` (con `--mac` y con `--ip`), `inventory` y `check --json` se han
probado con switches reales. `clock` se ha leído en un TP-Link SG2210MP 4.20 y en switches D-Link
DGS-1210 F1 (firmware 6.33, cuya consola no tiene `show time`). `time-sync` ha puesto en hora un TP-Link
TL-SG5428 (`tplink-legacy`) que iba siete horas adelantado y un TP-Link SG3428 (`tplink-new`) en 2007, y
`time` el horario de verano europeo del TL-SG5428, tras lo que `clock` leyó los dos con su `rule` seguida.
`community` ha añadido la comunidad de solo lectura a los dos, que no tenían ninguna, y la encontró en una
segunda pasada.

Las auditorías de la LAN se han lanzado en un servidor cuya LAN tiene esos dos switches, ambos con STP
apagado. `arp-audit` registró una línea base de doce estaciones en un bridge de Linux y una interfaz
normal, con el puerto de switch de cada una, y después no encontró cambios. `loop-audit` avisó del STP
apagado en los dos switches y leyó las tasas de broadcast y multicast de cada puerto. El TL-SG5428 no da
su tabla de reenvío por SNMP. El SG3428 la recorre a veces desordenada, numera ahí sus puertos sin el
49152 de sus puertos de bridge y pone las direcciones que aprende por su port-channel en puertos de
acceso, y no siempre en los mismos: al principio pareció que el bridge del servidor saltaba entre dos
puertos (`mac-flap` y `own-mac`). netbrida acepta lo primero y deja fuera, con una nota, la tabla de un
switch que nunca nombra un port-channel levantado. `arp-watch` escuchó en las dos interfaces durante dos
minutos.

`hardening-audit` ha leído configuraciones guardadas de switches reales de los cinco lenguajes, veinte en
total, y ha reconocido el lenguaje de cada una; las dos protecciones que esos switches tenían encendidas, el
DHCP snooping y el filtro DHCP de TP-Link, se leen de ellas. Las líneas que encienden las demás salen de las
referencias de órdenes de los fabricantes: no se ha leído ninguna configuración real que las tenga.

El canario de `netbrida monitor` solo ha escuchado en un equipo de desarrollo, y `contain` solo se ha ejecutado
contra switches simulados: no ha apagado ningún puerto de uno real. Los nombres que SNMP da a los puertos,
que empareja con los de `interfaces`, se leyeron en switches reales de siete familias.

`fleet` se ha usado en redes reales. `clock` en las demás familias, `optics`, `events`, `power`, `uid`,
`status`, `self-test`, `poe-cycle`, fijar `boot`, la reutilización de sesiones y las notificaciones de progreso
solo se han probado con equipos simulados. Las respuestas de consola de `show system-time`, `show clock`,
`show version` y `show time` las lee un lector genérico de fechas; solo los formatos del FS IES3110, el FS
S3900, el TP-Link SG2210MP y el DGS-1210 vienen de switches reales, así que `clock` muestra la línea que
leyó para poder comprobarla.

`status` de impresoras se ha ejecutado en diez impresoras reales, nueve Kyocera y un HP Designjet; la
familia `sharp` (`check`, `uptime`, `status`, `users`, `user-add` y `user-delete` por la web), en una Sharp
BP-50C26 real con firmware 03.01, y `users`, `user-add`, `user-delete` y las cuatro funciones de libreta en ella
y en una BP-50M26 con firmware 05.13, como `remote-panel`, que permitió y prohibió el funcionamiento con
software remoto en las dos y dejó como estaban los demás ajustes del formulario; `user-edit`, solo contra una
impresora simulada. Las familias de NAS por SNMP solo se han probado con agentes simulados construidos a
partir de sus MIB; la API web de QTS (`check`, `uptime` y `status`), en un QNAP TS-431XeU real con QTS 4.5.4. `check`,
`uptime` y `clock` se han ejecutado en cámaras Dahua (firmware 2.820 y 2.622) y Reolink (RLC-820A 3.1 y
Duo 2 PoE 3.0) reales, y `time` en una Dahua con firmware 2.622 que estaba en el año 2000 y una RLC-820A
3.1 que iba 29 minutos atrasada: las dos quedaron con la hora de este servidor. El horario de verano se
ha configurado pero aún no se ha visto en efecto, lo que requiere esperar a marzo. La línea `rule` se ha
leído en un TP-Link SG2210MP 4.20, en switches D-Link DGS-1210 F1 y en esas cámaras: las Dahua 2.820
venían con el horario de verano por las fechas de un año, casi todas de finales de mayo a finales de
octubre, y las Reolink con él desactivado. Hikvision solo se ha
probado con cámaras simuladas; su respuesta sin credenciales (el desafío Digest) viene de una real.

`netbrida functions` muestra los parámetros y el nivel de acceso de cada función.

## Seguridad

- Netbrida sustituye las contraseñas, los tokens de sesión y las comunidades SNMP por `<PASSWORD>`,
  `<TOKEN>` y `<COMMUNITY>` en la salida y los mensajes de error. Esto incluye los formatos de URL,
  JSON y HTML y los valores partidos entre líneas de una tabla de consola. Los valores que ocupan
  menos de tres bytes tras quitar los espacios de los extremos quedan visibles.
- Los informes JSON ocultan los secretos en los textos y las claves dinámicas antes de codificarlos.
  Los nombres de campos fijos, los números y los booleanos se conservan aunque coincidan con un
  secreto. Si dos claves quedan iguales, la orden falla antes de imprimir el objeto. Lee las etiquetas
  con un analizador JSON porque los signos de menor y mayor pueden aparecer como secuencias de escape.
- netbrida lee las contraseñas de la configuración o de ficheros accesibles solo por su dueño, no de la línea
  de órdenes. La única excepción es `--password` del `user-add` de Sharp, que `--password-file` evita.
- El canario de `netbrida monitor` abre los puertos que lista `global.monitor.canary` y no sirve nada en
  ellos: cierra cada conexión sin leer ni escribir un byte, y guarda una cuenta acotada de quién se conectó.
- `arp-learn` decide qué estaciones son conocidas, así que aprender u olvidar exige acceso `write`: con `read`
  un cliente MCP podría dar por conocido un equipo suyo. No cambia nada en los equipos.
- El [historial](#historial) guarda las direcciones y las MAC de la LAN durante su retención, solo para el
  propietario, con los secretos de la configuración enmascarados antes de escribirlos.
- `contain` apaga un puerto de switch solo si `--confirm` nombra el puerto que encontró, con acceso `write` a
  ese switch, y nunca un puerto de `global.lan.uplinks` o de `shared_ports`; ni el monitor ni ninguna auditoría
  lo ejecutan.
- Las claves SSH se verifican con `known_hosts` antes de autenticarse, también en las copias SCP.
  `management-audit` lee claves y certificados sin verificarlos, para compararlos con los que guardó, y no
  inicia sesión en ningún sitio; el aviso de CodeQL al leer certificados lleva un comentario `codeql[...]`.
- HTTPS verifica los certificados con el almacén del sistema o el `tls.ca_file` del equipo, salvo en los
  equipos cuya configuración pone `tls.skip_verify`. El hallazgo de CodeQL de ese ajuste lleva un
  comentario `codeql[...]` que deja constancia de esa revisión.
  Se mantienen las versiones y los cifrados TLS antiguos que requieren algunos firmware, y solo esos
  equipos repiten con TLS 1.1 como máximo una negociación rechazada. Usa netbrida solo en redes de gestión
  de confianza.
- Los cambios de contraseña en airOS conservan su formato MD5-crypt (`$1$`), que es débil para almacenar
  contraseñas. Las dos alertas de hash de CodeQL corresponden a esa misma compatibilidad; un comentario
  `codeql[...]` en cada línea deja constancia de esa revisión.
  La [guía de automatización de airOS](https://forum.unimus.net/viewtopic.php?t=1372) advierte de que otros
  formatos pueden impedir el acceso. Un algoritmo más fuerte requiere comprobar el soporte del firmware;
  netbrida rechaza sustituir por MD5-crypt un hash de otro formato en `system.cfg`. Protege las copias que
  contienen hashes y utiliza contraseñas aleatorias largas y únicas; esto no convierte MD5-crypt en un algoritmo moderno.
- En los D-Link DGS-1210 algunos manejadores de formularios modifican el equipo incluso con `GET`, y
  uno dejó un switch sin web hasta reiniciarlo. netbrida solo hace POST a los manejadores; con la
  función `web`, pide solo páginas y los scripts de datos que cargan.
- Las funciones que pueden dejar fuera la gestión (`security`), reiniciar un equipo o cambiar su
  firmware necesitan acceso `admin`.

## Desarrollo

| Orden | Para qué |
| --- | --- |
| `make tools` | Instala en `bin/` las herramientas de análisis fijadas (versiones en `tools/versions.mk`). |
| `make check` | Análisis estático, comprobaciones de seguridad, compilación y pruebas; lo mismo que CI. |
| `make deadcode` | Detecta código inaccesible, auxiliares sin uso y funciones que solo usan las pruebas. |
| `make lint-production` | Comprueba declaraciones y parámetros sin contar las llamadas de las pruebas. |
| `make fmt` | Formatea el código Go. |
| `make test` | Ejecuta las pruebas con el detector de carreras y deja la cobertura en `bin/coverage.out`. |
| `make fuzz FUZZ_PACKAGE=./internal/x FUZZ_TARGET=FuzzX` | Fuzzing de un objetivo. |

`make check` ejecuta cuatro pasos a la vez, o uno a uno con `GATE_JOBS=1`, y reinstala las herramientas
cuando cambian sus versiones.

Los objetivos nativos de [fuzzing de Go](https://go.dev/doc/security/fuzz/) cubren transcripciones de consola,
fechas, octetos SNMP, conversión de walks, saneado, tramas ARP y paquetes IP capturados y ocultamiento de
secretos entre escrituras. Las semillas se ejecutan con `make test`; `make fuzz-smoke FUZZ_TIME=5s` descubre y
ejecuta todos los objetivos por separado. Para prolongarlo:
`make fuzz FUZZ_PACKAGE=./internal/secret FUZZ_TARGET=FuzzMaskerWrites FUZZ_TIME=5m`.
La caducidad de sesiones, el ajuste del reloj de las cámaras y las notificaciones periódicas MCP usan
[synctest](https://pkg.go.dev/testing/synctest), con tiempo simulado. La suite habitual también compila el
ejecutable y comprueba MCP mediante stdin/stdout. También comprueba los dos README: sus configuraciones deben
cargarse, sus órdenes y la tabla de familias deben coincidir con el catálogo de funciones, y la traducción debe
conservar la estructura.

Los laboratorios independientes se instalan en `bin/`, sin dependencias nuevas en producción:

```sh
make tools-lab
make test-snmpsim
make test-inspector
make test-toxiproxy
make test-mitmproxy
make test-netem
```

- [snmpsim](https://docs.lextudio.com/snmpsim/): sirve el fichero sintético
  `tools/fixtures/snmp/public.snmprec` por UDP y comprueba GET, objetos ausentes, Counter64, GETBULK
  y el diagnóstico completo con un agente independiente de gosnmp. Se pueden añadir grabaciones
  saneadas por modelo/firmware; las expectativas automáticas usan `public`. Las escrituras siguen
  necesitando validación con equipos reales.
- [MCP Inspector](https://github.com/modelcontextprotocol/inspector): enumera las herramientas del
  ejecutable y llama a `list_devices` con una configuración temporal. La versión v2 fijada requiere
  Node `^22.23.4`, `^24.22.1` o `>=26.12.1`.
- [Toxiproxy](https://github.com/Shopify/toxiproxy): comprueba HTTP antes, durante y después de
  introducir latencia y cortes TCP. El transporte web debe cancelar las peticiones retrasadas
  y volver a funcionar tras retirar el fallo.
- [mitmproxy](https://docs.mitmproxy.org/stable/overview/features/): reproduce una captura nativa
  generada desde `tools/fixtures/http.json` y la consulta con el transporte HTTP de netbrida.
  `tools/http-replay.py` convierte registros JSON revisados (método, ruta relativa, estado, tipo y
  cuerpo) en capturas reproducibles y rechaza campos adicionales. Las capturas privadas se guardan
  fuera del repositorio. Antes de crear fixtures hay que eliminar credenciales, cookies, tokens,
  identificadores y direcciones privadas de rutas y cuerpos, y ejecutar los controles de privacidad
  y secretos. El conversor no sanea capturas arbitrarias. Netbrida ignora las variables de proxy;
  para investigar una web se usa la dirección de un proxy inverso en una configuración temporal.
- [netem](https://man7.org/linux/man-pages/man8/NetEm.8.html): crea espacios de nombres de usuario y
  red privados, comprueba snmpsim, introduce pérdida UDP del 100%, verifica la cancelación y vuelve a
  comprobar la comunicación al retirar el fallo. Requiere Linux, `unshare`, `ip`, `tc`, espacios de
  nombres de usuario y soporte netem en el kernel. Solo modifica el loopback del espacio desechable.
  Si falta un requisito, el laboratorio falla explícitamente, sin omitir la comprobación.

Los laboratorios escuchan en loopback, usan datos temporales y cierran sus procesos al terminar.
Se ejecutan como usuario normal. Son opcionales y separados de `make check`; sus pruebas Go se
omiten cuando no se proporciona un extremo de laboratorio. No necesitan equipos de producción.

El código se organiza por tipo de equipo y familia: `internal/device/<tipo>/<familia>/` contiene las
funciones de una familia, `internal/transport/` los protocolos e `internal/action` el catálogo de
funciones que comparten `internal/cli` e `internal/mcpserver`.

## Licencia

netbrida es software libre con licencia **GPL-3.0-or-later**. Puedes redistribuirlo y
modificarlo según la versión 3 de la Licencia Pública General de GNU o cualquier versión
posterior. Se distribuye sin ninguna garantía. Consulta [LICENSE](LICENSE).
