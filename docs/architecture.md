# Arquitectura local

CyberMirror es una CLI Python para Linux. El núcleo registra explícitamente los inspectores incluidos, verifica el alcance antes de ejecutarlos, valida cada hallazgo y reúne resultados y errores en un informe. Los módulos reciben un objetivo y devuelven resultados; una excepción de módulo no detiene automáticamente a los demás.

## Componentes

- `cybermirror/cli`: comandos, opciones, códigos de salida y presentación.
- `cybermirror/core/engine.py`: registro, control previo del alcance, ejecución y estado de módulos.
- `cybermirror/core/scope.py`: reglas para hosts, URL base y CIDR; falla de forma cerrada para objetivos remotos fuera de alcance.
- `cybermirror/core/models.py`: informe, hallazgos y resultados de comprobación `pass`, `fail` o `unknown`. La huella SHA-256 usa módulo, identificador de comprobación, objetivo normalizado y elemento revisado, sin detalles que puedan cambiar como evidencia o severidad.
- `cybermirror/core/storage.py`: historial SQLite local, transacciones, claves foráneas y migración de la base de datos a `PRAGMA user_version = 4`.
- `cybermirror/core/comparison.py`: comparación por huella y estado explícito; un fallo no se considera resuelto sin un resultado `pass` posterior.
- `cybermirror/core/output.py`: formatos de informes para terminal y herramientas externas.
- `cybermirror/modules`: inspectores web y Linux, con un catálogo explícito.

Las comprobaciones incompletas se registran como `unknown` sin marcar el módulo como fallido; solo un resultado `pass` posterior permite considerar resuelto un hallazgo. SQLite guarda los estados de módulo junto con cada ejecución. Los errores y el progreso se escriben en stderr; los resultados, en stdout.

El archivo de configuración de tiempos de espera iniciado en `core/config.py` todavía no está conectado a una opción de CLI. Los módulos externos, importadores y plugins son propuestas futuras; no se ejecuta código externo automáticamente.
