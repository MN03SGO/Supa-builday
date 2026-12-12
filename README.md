# CyberMirror

**Inspecciona, comprende y sigue la evolución de la seguridad de tus sistemas.**

CyberMirror es una herramienta de código abierto para Linux que ejecuta comprobaciones de seguridad desde la terminal, guarda auditorías locales y permite comparar sus resultados. Está dirigida a desarrolladores, administradores, equipos de seguridad y estudiantes que trabajan sobre sistemas propios o expresamente autorizados.

El motor, la CLI y el historial funcionan localmente y no requieren cuentas ni servicios externos. El inspector web se conecta al objetivo indicado; inspeccionar un sistema remoto requiere conectividad con ese sistema. CyberMirror complementa otras herramientas y no sustituye una auditoría profesional.

## ¿Por qué CyberMirror?

Revisar un sistema es solo el primer paso: también hay que entender los hallazgos, saber qué se puede corregir y comprobar qué cambió después. CyberMirror reúne esas tareas en un flujo local que puede usarse desde la terminal o integrarse en scripts.

El proyecto se encuentra en una etapa inicial. Sus comprobaciones son parciales y sus resultados deben interpretarse dentro del alcance de cada revisión.

## Capacidades actuales

- Inspección pasiva de una URL HTTP o HTTPS y comprobaciones básicas del sistema Linux local.
- Informes con severidad, evidencia y recomendaciones, disponibles en texto, JSON, JSONL, Markdown y SARIF.
- Historial SQLite local y comparación de hallazgos nuevos, persistentes, resueltos o desconocidos.
- Archivo de alcance para autorizar explícitamente los objetivos remotos.
- Umbrales y códigos de salida para utilizar los resultados en scripts y procesos de integración continua.

Las comprobaciones concretas y sus límites se detallan en [Qué comprueba y qué no](#qué-comprueba-y-qué-no). Las ideas aún no implementadas están en el [roadmap](ROADMAP.md).

## Instalación

Requisitos: Linux, Python 3.10 o superior y `pip`. La inspección de servicios y actualizaciones usa `systemd` y APT cuando están disponibles.

```bash
git clone https://github.com/MN03SGO/Supa-builday.git
cd Supa-builday
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
cybermirror --help
```

## Uso rápido

Para probar el flujo con un servicio local de tu propiedad, inicia un servidor en otra terminal:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Después, desde el entorno virtual:

```bash
cybermirror scan http://127.0.0.1:8000 --label inicial
cybermirror scan http://127.0.0.1:8000 --label segunda
cybermirror history --target http://127.0.0.1:8000
cybermirror diff inicial segunda
cybermirror diff --format json
cybermirror system --format jsonl --no-save
cybermirror modules list
```

El primer ejemplo analiza únicamente el servidor local. Para un objetivo remoto autorizado, prepara primero un archivo de alcance como se explica a continuación. `system` analiza el equipo Linux local. `modules info NOMBRE` describe las comprobaciones incluidas.

## Alcance autorizado

El motor rechaza los objetivos remotos que no estén expresamente incluidos en un archivo de alcance. Por defecto usa `$XDG_CONFIG_HOME/cybermirror/scope.txt`, o `~/.config/cybermirror/scope.txt` si la variable no está definida. También puedes elegir un archivo con `--scope`:

```text
# Ejemplo: sustituye estos valores por activos autorizados
servidor.example
https://aplicacion.example:8443/app
192.0.2.0/24
```

```bash
cybermirror scan https://aplicacion.example:8443/app --scope ./scope.txt
```

Cada línea admite un host exacto, una URL base o una red CIDR; `#` inicia un comentario. Un host autoriza ese nombre en cualquier puerto; una URL restringe esquema, puerto y ruta, incluyendo rutas hijas. Las redes CIDR solo coinciden con direcciones IP literales, no con nombres resueltos por DNS. El análisis de `localhost`, de las direcciones IPv4 `127.0.0.0/8` y de la dirección IPv6 `::1` está exento del archivo de alcance. Otras direcciones, como `192.0.2.1`, requieren autorización explícita. Para evitar rutas ambiguas se rechazan credenciales en URL, rutas con codificación porcentual y segmentos `.` o `..`. El alcance no demuestra que tengas autorización: debes obtenerla antes de analizar.

## Historial y comparación

`scan` y `system` guardan sus ejecuciones automáticamente en `$XDG_DATA_HOME/cybermirror/cybermirror.db` o `~/.local/share/cybermirror/cybermirror.db`. Se crea el directorio de la aplicación con permisos 0700 y la base de datos con 0600. Usa `--db RUTA` o `CYBERMIRROR_DB` para cambiar la ubicación; la opción tiene prioridad. `--no-save` evita guardar y `--label TEXTO` añade una etiqueta no numérica. Una etiqueta solo puede usarse una vez por objetivo; si se repite entre objetivos, indica `--target` o utiliza los IDs al comparar.

`system` identifica el equipo como `host:<hostname>`, usando el nombre local en minúsculas. Si el nombre cambia, las ejecuciones quedan bajo objetivos distintos. Las auditorías antiguas guardadas como `localhost` se conservan y no se atribuyen automáticamente a una máquina concreta.

`history [--target OBJETIVO] [--limit N] [--db RUTA]` muestra primero las ejecuciones más recientes. `diff [A B] [--target OBJETIVO] [--format text|json] [--db RUTA]` compara dos IDs o etiquetas, con A anterior a B. Sin A y B, compara las dos últimas ejecuciones del objetivo indicado o del objetivo de la ejecución más reciente. Ambas deben corresponder al mismo objetivo normalizado.

Cada comprobación registra `pass`, `fail` o `unknown`. Su huella combina módulo, identificador de comprobación, objetivo normalizado y elemento revisado. La comparación muestra **new** (nuevo), **regression** (`pass` → `fail`), **persistent** (persiste un fallo; se indica si cambió la severidad), **resolved** (`fail` → `pass`) o **unknown** (no se pudo verificar un fallo anterior). Una comprobación sin resultado en la segunda ejecución queda como desconocida, incluso si el módulo terminó correctamente. Los errores de módulo de la segunda ejecución aparecen en una sección independiente.

Al abrir una base de datos anterior, CyberMirror la migra a la versión 4 y conserva sus hallazgos. Solo recupera estados respaldados por los datos existentes; no supone que una comprobación ausente haya pasado.

La huella no demuestra que un problema se haya corregido: refleja únicamente las comprobaciones que se pudieron realizar en ambas ejecuciones.

## Formatos y uso en scripts

`scan`, `system` y `report` admiten `--format text|json|jsonl|md|sarif`. JSON contiene el informe completo y todos los estados; los demás formatos muestran únicamente las comprobaciones `fail` como hallazgos e indican los resultados `unknown` y su motivo por separado. JSONL añade registros de tipo `check_unknown`; SARIF los presenta como notificaciones. El texto es el formato por defecto. Los resultados van a stdout; los errores y mensajes de progreso van a stderr. `--quiet` silencia el progreso y `--verbose` muestra el estado de los módulos. El texto solo usa color en una terminal y respeta `NO_COLOR`.

```bash
cybermirror scan http://127.0.0.1:8000 --format jsonl | jq .
cybermirror scan http://127.0.0.1:8000 --output informe.json
cybermirror report informe.json --severity medium --format md
cybermirror diff --format json > cambios.json
```

`--output` guarda el informe completo en JSON con independencia del formato de stdout. Los informes de versiones anteriores que carecen de `check_id` o `subject` no son compatibles con el nuevo modelo; conserva una copia si necesitas consultarlos con una versión anterior.

`--fail-on` en `scan`, `system` y `report` acepta una severidad: `informational`, `low`, `medium`, `high` o `critical`. En `report`, el umbral se aplica después de `--severity`. `diff` devuelve 1 si hay hallazgos nuevos o regresiones; con `--fail-on any`, también si hay persistentes. Los desconocidos no se consideran resueltos.

| Código | Significado |
| --- | --- |
| 0 | Ejecución correcta; no se alcanzó el umbral solicitado. |
| 1 | Se alcanzó el umbral de hallazgos o la condición de `diff`. |
| 2 | Argumentos, selección de ejecuciones o comparación inválidos. |
| 3 | Error de módulo, de conexión web, de archivo de informe o de almacenamiento. |
| 4 | El motor rechazó el objetivo por alcance ausente, inválido o insuficiente. |

Los errores de ejecución tienen prioridad sobre los umbrales. Un resultado `unknown` por sí solo no convierte el módulo Linux en error; una respuesta HTTP que no pueda obtenerse sí devuelve 3.

## Qué comprueba y qué no

- **Web:** realiza una petición GET sin seguir redirecciones; revisa HTTPS, el certificado TLS y la presencia de algunos encabezados. La presencia de un encabezado no demuestra que su configuración sea efectiva.
- **Linux:** revisa configuración SSH, cuentas, permisos, parámetros sysctl y, según el perfil, red, firewall, montajes, servicios de seguridad y archivos. Los resultados incluyen severidad, confianza, evidencia, remediación, verificación y referencias.
- No explora rutas, no ejecuta explotación automática, no identifica todas las vulnerabilidades y no sustituye la revisión humana. No hay importadores ni plugins externos implementados.
- Los informes y la base de datos pueden revelar información sensible. Restringe su acceso y evita compartirlos sin autorización.

### Catálogo de comprobaciones

Generado con `cybermirror checks list --format md` mediante `python scripts/gen_checks_doc.py`; no lo edites a mano.

<!-- checks:start -->
| check_id | Module | Severity | Confidence | Root | Enabled by | Verify |
| --- | --- | --- | --- | --- | --- | --- |
| `web.http_unencrypted` | web_inspector | medium (varies: low, medium) | high | no | always | `curl -sI <URL>` |
| `web.http_response` | web_inspector | informational | medium | no | always | `curl -sI <URL>` |
| `web.http_to_https_redirect` | web_inspector | medium | high | no | HTTP URL with --follow-redirects | `curl -sIL --max-redirs 5 <URL>` |
| `web.strict_transport_security_missing` | web_inspector | medium | high | no | HTTPS response | `curl -sI <URL> \| grep -i strict-transport-security` |
| `web.content_security_policy_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -i content-security-policy` |
| `web.permissions_policy_missing` | web_inspector | low | medium | no | HTML response | `curl -sI <URL> \| grep -i permissions-policy` |
| `web.referrer_policy_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i referrer-policy` |
| `web.x_content_type_options_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i x-content-type-options` |
| `web.framing_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -iE 'x-frame-options\|content-security-policy'` |
| `web.cookies_insecure` | web_inspector | medium | high | no | always | `curl -sI <URL> \| grep -i set-cookie` |
| `web.cookies_cache_control` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE 'set-cookie\|cache-control'` |
| `web.cors_permissive` | web_inspector | high (varies: low, high) | high | no | always | `curl -sI <URL> \| grep -i access-control-allow` |
| `web.server_disclosure` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE '^(server\|x-powered-by):'` |
| `web.tls_invalid` | web_inspector | high | high | no | HTTPS URL | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_expiring` | web_inspector | low (varies: low, high) | high | no | HTTPS URL | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_version` | web_inspector | high | high | no | HTTPS URL | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_cipher` | web_inspector | medium | medium | no | HTTPS URL | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_legacy_protocols` | web_inspector | high | high | no | HTTPS URL with --profile deep | `openssl s_client -tls1_1 -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `sys.unsafe_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/passwd /etc/shadow` |
| `sys.ssh.permit_root_login` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitrootlogin '` |
| `sys.ssh.password_authentication` | system_inspector | medium | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^passwordauthentication '` |
| `sys.ssh.empty_passwords` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitemptypasswords '` |
| `sys.ssh.x11_forwarding` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^x11forwarding '` |
| `sys.ssh.max_auth_tries` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^maxauthtries '` |
| `sys.ssh.weak_algorithms` | system_inspector | high (varies: low, high) | high | yes | profiles: basic, standard, deep | `sshd -T \| grep -E '^(ciphers\|macs\|kexalgorithms) '` |
| `sys.ssh.directory_permissions` | system_inspector | medium | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh` |
| `sys.ssh.host_key_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh/ssh_host_*_key` |
| `sys.files.cron_permissions` | system_inspector | high | high | no | profiles: standard, deep | `stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null` |
| `sys.accounts.uid_zero` | system_inspector | high | high | no | profiles: basic, standard, deep | `awk -F: '$3 == 0 {print $1}' /etc/passwd` |
| `sys.accounts.empty_passwords` | system_inspector | critical | high | yes | profiles: basic, standard, deep | `sudo awk -F: '$2 == "" {print $1}' /etc/shadow` |
| `sys.accounts.service_shells` | system_inspector | medium | medium | no | profiles: basic, standard, deep | `awk -F: '$3 > 0 && $3 < 1000 {print $1, $3, $7}' /etc/passwd` |
| `sys.accounts.sudo_nopasswd` | system_inspector | high | medium | yes | profiles: basic, standard, deep | `sudo grep -R -n NOPASSWD /etc/sudoers /etc/sudoers.d` |
| `sys.network.exposed_listeners` | system_inspector | low (varies: low, medium) | high | no | profiles: standard, deep | `ss -tln` |
| `sys.network.firewall` | system_inspector | medium (varies: medium, high) | medium | yes | profiles: standard, deep | `sudo nft list ruleset; sudo ufw status; sudo iptables -S` |
| `sys.kernel.kernel_randomize_va_space` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/randomize_va_space` |
| `sys.kernel.kernel_kptr_restrict` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/kptr_restrict` |
| `sys.kernel.kernel_yama_ptrace_scope` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/yama/ptrace_scope` |
| `sys.kernel.net_ipv4_conf_all_rp_filter` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/conf/all/rp_filter` |
| `sys.kernel.net_ipv4_tcp_syncookies` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/tcp_syncookies` |
| `sys.kernel.fs_suid_dumpable` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/fs/suid_dumpable` |
| `sys.mount.tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /tmp` |
| `sys.mount.var_tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /var/tmp` |
| `sys.mount.dev_shm` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /dev/shm` |
| `sys.kernel.mac_enforcement` | system_inspector | high | medium | no | profiles: standard, deep | `sudo aa-status --json; getenforce` |
| `sys.kernel.auditd` | system_inspector | low | high | yes | profiles: standard, deep | `sudo auditctl -s` |
| `sys.system.automatic_updates` | system_inspector | medium | medium | no | profiles: standard, deep | `apt-config dump \| grep -E 'Update-Package-Lists\|Unattended-Upgrade'` |
| `sys.files.unexpected_suid_sgid` | system_inspector | high (varies: low, medium, high) | medium | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type f -perm /6000 -print` |
| `sys.files.world_writable_directories` | system_inspector | high | high | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type d -perm -0002 ! -perm -1000 -print` |
| `sys.package_updates` | system_inspector | low | medium | no | profiles: standard, deep | `apt list --upgradable` |
<!-- checks:end -->

### Resultados por sujeto

Las comprobaciones con varios elementos generan un resultado por elemento, con su propio `subject` y huella, para que `diff` detecte elementos nuevos y resueltos: escuchas expuestas (`tcp:<dirección>:<puerto>`), SUID/SGID y directorios escribibles por todos (ruta), shells de servicio (cuenta), y permisos de cron y de claves SSH (ruta). Solo los fallos se desglosan; sin fallos hay un único resultado `pass` de resumen. Cada comprobación genera como máximo 200 resultados; el resto se resume en un resultado con subject terminado en `:overflow`. Las supresiones y las listas permitidas coinciden con el `subject` mediante glob. En `diff`, un sujeto que desaparece cuenta como resuelto solo si la ejecución nueva evaluó la comprobación completa (sin `unknown` ni resumen `:overflow`). Los historiales anteriores se conservan sin reinterpretarse: al migrar, sus ejecuciones se marcan como agregadas y, al compararlas con una ejecución granular, los sujetos agregados antiguos y los nuevos sujetos de esa misma comprobación se muestran como `unknown`, no como resueltos ni nuevos. Un `pass` explícito con la misma identidad sigue contando como resuelto.

### Perfiles Linux

`cybermirror system --profile basic|standard|deep` selecciona el alcance. `basic` revisa SSH, cuentas, permisos básicos y sysctl; `standard` (predeterminado) añade red, firewall, cron, montajes, auditoría, control de acceso, actualizaciones y recorrido de rutas de sistema; `deep` amplía el recorrido a archivos de usuarios y temporales. Sin root, las comprobaciones que requieren privilegios son `unknown`. La lectura alternativa de SSH sin `sshd -T` tiene confianza media y no determina todas las condiciones `Match`. El estado del firewall no demuestra que todas sus reglas sean adecuadas; la clasificación de cuentas de servicio utiliza `UID_MIN` o 1000 por defecto.

Los valores sysctl se leen directamente de `/proc/sys`; los permisos de claves SSH, cron y `/etc/shadow` se consultan mediante metadatos. Estas comprobaciones no requieren root si las rutas son accesibles; leer las contraseñas de `/etc/shadow` sí requiere root. Los puertos se consultan con `ss -tln` sin privilegios y se intenta obtener el proceso con `ss -tlnp`; el nombre puede no estar disponible. Las escuchas generales son de severidad `low`; puertos o procesos conocidos de administración y bases de datos son `medium`. El recorrido de archivos también funciona sin root, pero puede quedar incompleto por permisos o límites: conserva los fallos encontrados y solo devuelve `pass` cuando termina.

Si UFW o iptables tienen una política entrante denegatoria verificable y no hay una regla de aceptación para un puerto, la escucha se informa con severidad `low` como bloqueada por defecto. En IPv6 solo se aplica esa reducción cuando UFW indica cobertura IPv6. Si las reglas no se pueden interpretar, se conserva la severidad y la evidencia explica la incertidumbre; esta evaluación no garantiza la inaccesibilidad desde todas las redes.

Para exceptuar escuchas autorizadas usa `--listener-allowlist ARCHIVO`, con entradas como `port:443`, `port:1714-1764`, `process:nginx` o `subject:tcp:127.0.0.1:*` (glob sobre el subject), una por línea; se admiten comentarios con `#`. `allowed_listener_ports` (puertos o rangos como `"1714-1764"`) y `allowed_listener_processes` en `config.toml` se suman a esas excepciones. Una excepción de proceso solo se aplica cuando se pueden identificar todos los procesos asociados. Una lista ilegible o inválida produce `unknown`.

La comprobación de shells de servicio excluye por defecto las cuentas `postgres`, `sync`, `shutdown` y `halt`. `--service-account-allowlist ARCHIVO` sustituye esa lista con un nombre o glob por línea (por ejemplo `svc-*`); admite comentarios con `#`. `service_shell_exceptions` en `config.toml` añade excepciones. Una lista vacía elimina todas las excepciones y una lista ilegible produce `unknown`.

Para SSH, `PermitRootLogin` admite como estados seguros `no`, `without-password`, `prohibit-password` y `forced-commands-only`. Los algoritmos débiles predeterminados se notifican con severidad baja cuando se puede establecer su procedencia; los configurados explícitamente y los claramente rotos se notifican con severidad alta. Si no puede determinarse la procedencia de un algoritmo cuyo riesgo depende de ella, la comprobación queda como `unknown`.

AppArmor se considera activo cuando tiene al menos un perfil en `enforce` o `kill`; la evidencia también cuenta los perfiles en `complain` y `unconfined`. Si AppArmor está habilitado pero la auditoría no tiene root, se informa `unknown` porque no se pueden comprobar los modos de sus perfiles. SELinux en `enforcing` también satisface la comprobación. Las recomendaciones de sysctl explican posibles efectos sobre depuradores, rutas asimétricas, diagnóstico o `systemd-coredump`.

La ausencia de `auditd`, `auditctl` o `unattended-upgrade`, así como la falta de ajustes APT de actualización automática, se informa como `fail`. Los errores de permisos o de ejecución que impiden verificar su estado se informan como `unknown`.

El recorrido `standard` inspecciona `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt` y `/etc`; `deep` añade `/home`, `/tmp` y `/var/tmp`. Resuelve y deduplica las raíces, pero no sigue enlaces simbólicos dentro del recorrido, no cruza sistemas de archivos y excluye montajes de red. Omite siempre `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.cache`, `.cargo` y `target`; `--exclude-path RUTA` añade exclusiones absolutas y puede repetirse. `--walk-max-entries` limita cada raíz a 2 000 000 de entradas por defecto; `--walk-timeout` limita el recorrido completo a 120 segundos. Una raíz que agota su presupuesto de entradas no interrumpe a las demás. Un recorrido incompleto conserva los fallos encontrados; sin infracciones devuelve `unknown` e indica las raíces afectadas.

La lista base predeterminada de SUID/SGID para Debian 13 incluye `/usr/bin/passwd`, `/usr/bin/su`, `/usr/bin/sudo`, `/usr/bin/mount`, `/usr/bin/umount`, `/usr/bin/chsh`, `/usr/bin/chfn`, `/usr/bin/gpasswd`, `/usr/bin/newgrp`, `/usr/bin/pkexec`, `/usr/sbin/unix_chkpwd`, `/usr/bin/crontab`, `/usr/bin/chage`, `/usr/bin/expiry`, `/usr/bin/ssh-agent`, `/usr/bin/dotlockfile`, `/usr/bin/fusermount3`, `/usr/lib/polkit-1/polkit-agent-helper-1`, `/usr/lib/xorg/Xorg.wrap`, `/usr/lib/openssh/ssh-keysign` y `/usr/lib/dbus-1.0/dbus-daemon-launch-helper`. Para reemplazarla, pasa `--suid-allowlist ARCHIVO` con una ruta absoluta o glob por línea (por ejemplo `/opt/vendor/bin/*`) y comentarios opcionales con `#`; `suid_baseline` en `config.toml` añade rutas o globs. Una lista ausente o inválida produce `unknown`; adapta la base a tu distribución.

Para archivos fuera de la lista, CyberMirror consulta en modo de lectura `/var/lib/dpkg/info/*.list` y guarda los resultados en memoria durante la auditoría. Un archivo propiedad de un paquete se informa con severidad `low`; uno sin propietario, con `high`. Si no es posible comprobar la procedencia, se usa `medium` y confianza `low`. Los metadatos de paquetes no prueban que un archivo sea seguro.

## Formatos de scope

El archivo de alcance (`--scope` o `~/.config/cybermirror/scope.txt`, respetando `XDG_CONFIG_HOME`) admite una entrada por línea y comentarios con `#`:

- URL base: `http://host:port/path` o `https://example.test/app`
- `host:puerto`: `api.example.test:8443` o `[::1]:8443`
- Nombre de host: `example.test`
- Dirección IP: `192.0.2.10`
- Subred CIDR: `198.51.100.0/24`

Las direcciones de loopback (`localhost`, `127.0.0.0/8`, `::1`) están exentas. Una entrada con sintaxis inválida devuelve un error propio con el número de línea (`invalid scope entry on line N: ...`) y nunca se informa como fuera de alcance.

## Configuración y supresiones

La configuración de usuario vive en `~/.config/cybermirror/config.toml` (respeta `XDG_CONFIG_HOME` y `CYBERMIRROR_CONFIG`). Precedencia: **CLI > variables de entorno > `config.toml` > valores por defecto**. Consulta la configuración efectiva con `cybermirror config show`.

```toml
profile = "standard"
fail_on = "medium"
walk_max_entries = 1000000
walk_max_seconds = 90.0
```

Las supresiones de riesgo aceptado viven en `~/.config/cybermirror/suppressions.toml` y se gestionan con `cybermirror suppress add|list|remove|prune`. Se aplican al presentar resultados, en `--fail-on` y en `diff` (`SUPPRESSED`), pero **nunca** modifican lo que se guarda en SQLite ni ocultan errores de módulo o resultados `unknown`:

```toml
[[suppressions]]
check_id = "sys.mount.tmp"
subject = "/tmp"
reason = "Desktop environment requires executing helpers from /tmp"
expires = "2027-06-01"
created = "2026-12-12"
```

Ejemplo de ejecución en cron con `--fail-on medium` y supresiones:

```cron
0 3 * * 1 /path/to/.venv/bin/cybermirror system --quiet --fail-on medium --suppressions ~/.config/cybermirror/suppressions.toml
```

## Desarrollo

Para probar las comprobaciones Linux con archivos de prueba, usa `cybermirror system --root RUTA`. La ruta debe ser un directorio existente distinto de `/`; los enlaces simbólicos de las raíces del recorrido se resuelven dentro del fixture y no se siguen enlaces en sus contenidos. El informe identifica la raíz con `test_root` y un objetivo `test-root:`, y señala que no corresponde al sistema real. En JSONL se antepone una línea de metadatos. En este modo no se ejecutan comandos del anfitrión ni se guarda la auditoría en el historial desde la CLI; las comprobaciones que necesitan comandos quedan como `unknown`. Desde Python, `SystemSecurityInspector(root=..., runner=...)` permite inyectar un ejecutor de pruebas con métodos `which` y `run`.

```bash
pytest -q
ruff check cybermirror tests
```

Algunas pruebas crean servidores en loopback y requieren permiso para abrir sockets locales. Consulta [arquitectura](docs/architecture.md), [contexto](docs/contexto-proyecto.md), [roadmap](ROADMAP.md), [contribución](CONTRIBUTING.md) y [seguridad](SECURITY.md). Licencia [MIT](LICENSE).
