# Roadmap

Este documento separa lo que ya está implementado de lo que solo se ha propuesto. Las propuestas no tienen fechas comprometidas. Cada incorporación debe mantener el uso autorizado, la ejecución local, la ausencia de explotación automática y resultados verificables (`pass`/`fail`/`unknown` con evidencia, remediación, `verify` y referencias).

## Hecho (0.2.0)

- **Motor y modelo:** registro explícito de módulos, control de scope previo y fail-closed, resultados `pass`/`fail`/`unknown` validados, huellas estables y metadatos del informe.
- **Inspector web:** HTTPS y TLS (certificado, caducidad configurable, versión, cifrado y protocolos heredados en `deep`), redirecciones dentro del scope con evaluación de la respuesta final, cabeceras de seguridad evaluadas por valor y solo donde aplican, cookies, Cache-Control, CORS, divulgación de versiones y crawl pasivo del mismo origen.
- **Inspector Linux:** perfiles `basic`/`standard`/`deep`; SSH, cuentas, sudo, sysctl, escuchas con contexto de firewall (UFW, nftables, iptables), montajes, MAC, auditd, actualizaciones, cron, SUID/SGID con procedencia dpkg y directorios escribibles, con un resultado por sujeto.
- **Historial:** SQLite local privado con migraciones que no reinterpretan los datos y `diff` con estados new, regression, persistent, resolved, unknown y suppressed.
- **Operación:** `config.toml` estricto con precedencia, supresiones con caducidad, `checks list`, formatos text/JSON/JSONL/Markdown/SARIF, códigos de salida para CI y ejemplos de cron y systemd.
- **Proyecto:** CI con pytest y ruff en Python 3.11–3.14, análisis no bloqueante con bandit y pip-audit, CHANGELOG, plantillas de issue y PR, y guía para añadir comprobaciones.

## Propuesto (no implementado)

- **Importadores:** leer resultados XML de `nmap -oX` y JSONL de Nuclei como hallazgos con su propio `check_id` y `subject`, sin ejecutar esas herramientas.
- **Plugins:** explorar ejecutables `cybermirror-<nombre>` en `PATH`, con un protocolo JSON explícito, validación estricta de resultados y sin carga dinámica de código Python.
- **Vista atacante/defensor (`attacker_view`, `--view red|blue`):** presentar los mismos resultados ordenados por explotabilidad o por esfuerzo de remediación. Solo cambiaría la presentación, nunca las comprobaciones ni su intrusividad.
- **Comparación entre hosts:** comparar la misma comprobación en varios equipos (por ejemplo, desviaciones respecto a una referencia). Hoy `diff` solo compara ejecuciones del mismo objetivo.
- **Distribuciones:** validar y adaptar las comprobaciones Linux a Fedora/RHEL (rpm, dnf), Arch y Alpine, que hoy pueden dar `unknown`.

Estas propuestas no implican compatibilidad actual con los formatos mencionados ni ejecución automática de herramientas externas.
