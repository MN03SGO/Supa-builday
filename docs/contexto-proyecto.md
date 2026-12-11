# CyberMirror: contexto, propósito y rumbo

## Qué es y por qué existe

CyberMirror es una herramienta de terminal para Linux, abierta y local, orientada a la auditoría de sistemas propios o expresamente autorizados. Busca que desarrolladores, administradores, estudiantes y equipos de seguridad puedan ejecutar comprobaciones, comprender los hallazgos y seguir su evolución.

Nació como un MVP y continúa como proyecto de código abierto. El planteamiento original se conserva en [contexto.md](../contexto.md). La motivación es facilitar la revisión defensiva y el aprendizaje práctico; la herramienta complementa herramientas especializadas y no sustituye una auditoría profesional.

## Finalidad

CyberMirror busca ayudar a responder qué se pudo inspeccionar, qué se encontró, cómo abordar los hallazgos y qué cambió entre dos revisiones. Mantiene una perspectiva útil para equipos ofensivos y defensivos sin ejecutar explotación automática. La autorización y el alcance real de cada comprobación son esenciales.

## Qué tenemos

- Un motor Python que valida hallazgos y comprueba el alcance antes de ejecutar módulos.
- Una CLI para analizar una URL o el sistema Linux local, revisar informes, consultar el historial y comparar ejecuciones.
- Dos inspectores: comprobaciones web pasivas y comprobaciones locales Linux limitadas.
- Hallazgos con identificadores estables, huellas SHA-256 y un modelo versionado.
- Almacenamiento SQLite local y comparación de hallazgos nuevos, persistentes, resueltos o desconocidos cuando una revisión no pudo completarse.
- Salida en texto, JSON, JSONL, Markdown y SARIF, además de pruebas y documentación.

El funcionamiento local no requiere cuentas ni servicios externos. El análisis de una URL remota sí requiere conectividad con el objetivo y un alcance configurado. Las comprobaciones son parciales y sus resultados requieren interpretación humana.

## Hacia dónde puede crecer

El rumbo propuesto es mejorar la precisión de las comprobaciones y la utilidad de los reportes, incorporar gradualmente hardening Linux y explorar importación de resultados y plugins controlados. [ROADMAP.md](../ROADMAP.md) enumera propuestas concretas sin fechas. Las decisiones de público prioritario y sostenibilidad siguen abiertas.

Consulta el [README](../README.md) para capacidades y limitaciones, [arquitectura](architecture.md) para los componentes, [contribución](../CONTRIBUTING.md) y [seguridad](../SECURITY.md).
