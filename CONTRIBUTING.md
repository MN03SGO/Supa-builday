# Contribuir

Gracias por ayudar a construir CyberMirror. Abre un issue para propuestas grandes y mantén los cambios pequeños y verificables. Usa solo objetivos propios o autorizados y evita pruebas intrusivas.

1. Crea un entorno virtual e instala `python -m pip install -e '.[dev]'`.
2. Añade pruebas locales, sin depender de servicios externos, para cambios de comportamiento.
3. Ejecuta `pytest` y documenta las limitaciones y comandos afectados.
4. Envía un pull request que explique el problema, los cambios y las pruebas.

Los módulos se registran explícitamente y deben devolver hallazgos compatibles con `Finding`; no se ejecuta código ni YAML externo automáticamente. No incluyas secretos, datos reales de auditorías ni dependencias innecesarias. Sigue el [código de conducta](CODE_OF_CONDUCT.md).
