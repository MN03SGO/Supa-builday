# CyberMirror — Open Source Security Toolkit

CyberMirror es una herramienta de terminal para Linux que inspecciona sistemas autorizados y genera informes locales. Complementa herramientas especializadas y no sustituye una auditoría profesional.

## Instalación

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Uso

```bash
cybermirror modules list
cybermirror system --output reports/system.json
cybermirror scan http://127.0.0.1:8000 --output reports/web.json
cybermirror report reports/web.json
```

El inspector web realiza una petición GET sin seguir redirecciones y revisa HTTPS, TLS y encabezados. El inspector local revisa permisos básicos, inventario de servicios y actualizaciones APT con índices locales. Usa únicamente objetivos propios o autorizados.

`scan`, `system` y `report` admiten `--format text|json|jsonl|md|sarif`; los resultados van a stdout y los errores o mensajes de progreso a stderr. `--quiet` silencia el progreso y `--verbose` muestra el estado de los módulos. Los informes pueden contener información sensible.

Los códigos son 0 para ejecución correcta, 1 cuando se alcanza el umbral `--fail-on` o `diff` encuentra cambios nuevos, 2 para argumentos o comparaciones inválidas, 3 para errores de ejecución, lectura o almacenamiento y 4 cuando el alcance no autoriza el objetivo. En `diff`, `--fail-on any` también devuelve 1 si hay hallazgos persistentes. Los errores tienen prioridad sobre el umbral de severidad.

Los objetivos remotos requieren un archivo `--scope` o `$XDG_CONFIG_HOME/cybermirror/scope.txt` (por defecto `~/.config/cybermirror/scope.txt`), con un host, URL base o CIDR por línea. Los hosts autorizan cualquier puerto; las URL restringen esquema, puerto y ruta. CIDR solo coincide con direcciones IP literales. El equipo local y las direcciones de loopback no requieren archivo. Por seguridad se rechazan rutas con codificación porcentual o segmentos `.` y `..`.

## Pruebas

```bash
pytest -q
```

Las pruebas que abren servidores locales necesitan permiso para usar sockets. Consulta [contexto y rumbo](docs/contexto-proyecto.md), [contribución](CONTRIBUTING.md) y [seguridad](SECURITY.md).
