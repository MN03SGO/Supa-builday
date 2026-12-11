# Roadmap propuesto

Estas ideas no están implementadas ni tienen fechas comprometidas. Cada incorporación debe mantener el uso autorizado, la ejecución local y resultados verificables.

- Ampliar las comprobaciones de hardening Linux: configuración SSH, parámetros `sysctl`, archivos SUID o escribibles por cualquiera, usuarios sin contraseña, tareas cron y firewall. Definir alcance y permisos antes de implementar cada revisión.
- Añadir un importador de resultados XML de `nmap -oX`.
- Añadir un importador de resultados JSONL de Nuclei.
- Explorar plugins de estilo Git, llamados `cybermirror-<nombre>` y disponibles en `PATH`, con un protocolo explícito y validación de resultados.

Estas propuestas no implican ejecución automática de herramientas externas ni compatibilidad actual con sus formatos.
