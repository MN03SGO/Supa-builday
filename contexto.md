# CyberMirror — Contexto del proyecto y roadmap de la hackathon

## 1. Contexto general

Estoy participando en el **Supabase Builder Day San Salvador**, un reto individual de desarrollo con una duración de 90 minutos.

**Fecha:** 10 de diciembre de 2026.  
**Tiempo disponible:** 90 minutos.  
**Objetivo:** desarrollar un MVP funcional, diferenciador y demostrable, con potencial de quedar entre los mejores proyectos del evento y continuar evolucionando después como proyecto open source.

No quiero crear otra aplicación genérica de dashboards, cuestionarios de seguridad o interfaces generadas por IA. Quiero construir una herramienta técnica que pueda convertirse en un proyecto de software libre utilizado y mejorado por una comunidad.

## 2. Nombre e identidad

**Nombre:** CyberMirror.

**Propuesta de identidad:**

CyberMirror — Open Source Security Toolkit.

**Descripción:**

Un ecosistema modular de herramientas open source para evaluar, analizar y fortalecer la seguridad de sistemas, redes y aplicaciones.

**Filosofía:**

Think like an attacker. Defend like a professional.

CyberMirror debe conectar las perspectivas de Red Team y Blue Team:

- Red Team: identificar superficies de exposición, analizar configuraciones y comprender posibles escenarios de compromiso.
- Blue Team: interpretar hallazgos, fortalecer configuraciones, reducir riesgos y mejorar la capacidad de respuesta.

No pretende reemplazar herramientas consolidadas como Nmap, OWASP ZAP, Nuclei o Metasploit. Busca complementarlas mediante un motor modular, integraciones y resultados normalizados.

## 3. Justificación y problemática

El proyecto toma inspiración del contexto de ciberseguridad de El Salvador:

- El artículo de Infobae del 4 de febrero de 2026 sobre ataques informáticos y la importancia de la ciberseguridad para el desarrollo nacional.
- Los Guacamaya Leaks de 2022, que expusieron grandes volúmenes de información de instituciones salvadoreñas.
- Las filtraciones y ataques atribuidos a Ciberinteligencia SV.
- La exposición de datos personales, la falta de controles, el phishing, la suplantación y la limitada capacidad de respuesta ante incidentes.

Estos casos sirven como contexto para justificar la importancia de fortalecer las capacidades defensivas. No se deben presentar todas las atribuciones como hechos técnicamente confirmados ni utilizar información filtrada para realizar pruebas.

También se busca que CyberMirror tenga impacto educativo: estudiantes, desarrolladores, administradores de sistemas y profesionales puedan aprender, desarrollar módulos y contribuir a una herramienta real.

## 4. Referencias e inspiración

### Herramientas open source existentes

- OWASP Nettacker: auditoría y reconocimiento automatizado.
- mitmproxy: análisis e interceptación de tráfico HTTP/HTTPS.
- Metasploit Framework: framework modular de pruebas de penetración.
- OWASP ZAP: auditoría de aplicaciones web.
- Nuclei: detección mediante plantillas.
- SQLmap: pruebas de inyección SQL.
- Gobuster y ffuf: descubrimiento de recursos.
- Hashcat y John the Ripper: auditoría de contraseñas.
- Aircrack-ng y Wifite2: auditoría inalámbrica.
- theHarvester y Sherlock: OSINT.

No buscamos duplicar sus funcionalidades.

### Documento de proyectos Red Team

Se compartió el documento «100 Red Team Projects for Pentesters and Network Managers», que presenta proyectos organizados en cinco niveles:

1. Básico: servidores TCP/UDP, chat, transferencia de archivos, cifrados y Netcat.
2. Esencial: escáneres de puertos, fingerprinting, enumeración y herramientas web.
3. Ataques avanzados de red: análisis pasivo, honeypots, captura de paquetes y conceptos de seguridad.
4. Análisis de datos y networking: PCAP, OpenCV, firewall, gateway, enumeración DNS y subdominios.
5. Criptografía, ingeniería inversa y post-explotación.

Se utilizará como inspiración educativa y técnica, priorizando capacidades defensivas y laboratorios autorizados.

## 5. Arquitectura propuesta

La visión a largo plazo es un ecosistema híbrido:

### CyberMirror Core

Motor independiente de la interfaz web y de Supabase.

Responsabilidades:
- Cargar y administrar módulos.
- Ejecutar comprobaciones.
- Validar resultados.
- Normalizar hallazgos.
- Calcular niveles de riesgo.
- Generar reportes.

### CyberMirror CLI

Interfaz principal para ejecutar auditorías desde Linux.

Ejemplo conceptual:

`cybermirror scan --target laboratorio.local`

`cybermirror modules list`

`cybermirror report --format json`

Los comandos son ejemplos de la interfaz deseada, no funcionalidades ya implementadas.

### CyberMirror Modules

Módulos independientes que la comunidad pueda crear y mantener.

Primeros módulos previstos:

1. `network-inspector`: inventario y revisión de servicios en redes autorizadas.
2. `web-security`: comprobaciones pasivas de HTTPS, certificados y encabezados HTTP.
3. `packet-analyzer`: análisis de archivos PCAP.
4. `exposure-inspector`: revisión de exposición de información pública.
5. `system-inspector`: revisión de configuraciones locales de Linux.

### CyberMirror Web

Interfaz web para consultar auditorías, administrar organizaciones y visualizar resultados.

### Supabase

Se utilizará para:
- Auth.
- PostgreSQL.
- Almacenamiento de reportes.
- RLS.
- Sincronización de resultados.

**Decisión arquitectónica importante:** el Core debe funcionar independientemente de Supabase. La plataforma será opcional para el funcionamiento local de la CLI.

## 6. Tecnología recomendada para el MVP

- Python: Core, módulos y CLI.
- Typer o argparse: CLI.
- Pydantic: validación de modelos y resultados.
- PyYAML: definición de módulos.
- pytest: pruebas.
- JSON: formato inicial de resultados.
- GitHub: repositorio y colaboración.
- Supabase: integración opcional para la demo web.

No se debe intentar implementar toda esta tecnología si compromete la entrega de los 90 minutos. Priorizar el funcionamiento de un flujo completo.

## 7. Módulos iniciales para la hackathon

Construir solamente dos módulos funcionales:

### Módulo 1: Web Security Inspector

Comprobaciones pasivas de:
- HTTPS.
- Certificados TLS.
- Encabezados HTTP de seguridad.
- Configuraciones web visibles.

Debe trabajar sobre un objetivo de laboratorio propio o autorizado.

### Módulo 2: System Security Inspector

Comprobaciones locales de Linux:
- Permisos de archivos relevantes.
- Servicios activos.
- Actualizaciones pendientes, cuando sea posible detectarlas de forma segura.
- Configuraciones básicas de seguridad.

Ambos deben producir resultados compatibles con el mismo modelo de hallazgos.

## 8. Formato de módulos

Se busca que en el futuro los colaboradores puedan crear módulos mediante una especificación YAML.

Ejemplo conceptual:

```yaml
id: web-security-headers
name: Web Security Headers
category: web-security
version: 1.0.0

metadata:
  author: CyberMirror Community
  severity: informational

scope:
  requires_authorization: true
  passive: true

checks:
  - id: content-security-policy
    description: Verificar la presencia de CSP
    expected: present

remediation:
  - Configurar encabezados HTTP de seguridad.
  - Revisar la política CSP antes de aplicarla.
```

El motor debe validar el esquema, ejecutar comprobaciones implementadas y normalizar los resultados. No ejecutar código arbitrario aportado por módulos externos.

## 9. Roadmap de 90 minutos

El objetivo es entregar un flujo completo, no una arquitectura empresarial.

| Tiempo | Actividad | Resultado esperado |
|---|---|---|
| 00–10 min | Crear repositorio, estructura y entorno | Proyecto ejecutable |
| 10–25 min | Implementar Core y modelo de resultados | Motor básico |
| 25–45 min | Implementar Web Security Inspector | Primer módulo funcional |
| 45–60 min | Implementar System Security Inspector | Segundo módulo funcional |
| 60–70 min | CLI y generación de reporte JSON | Flujo completo |
| 70–80 min | Interfaz o integración mínima con Supabase | Visualización de resultados |
| 80–90 min | Pruebas, README y demostración | MVP presentable |

### Prioridad si el tiempo se reduce

1. Core funcional.
2. Un módulo realmente ejecutable.
3. CLI funcional.
4. Resultados estructurados.
5. Segundo módulo.
6. Interfaz web.
7. Documentación y detalles visuales.

Es mejor entregar una herramienta técnica pequeña que funcione de verdad que una interfaz amplia sin funcionalidad real.

## 10. Roadmap posterior a la hackathon

### v0.1 — MVP

- Core.
- CLI.
- Dos módulos.
- Resultados JSON.
- Documentación inicial.

### v0.2 — CLI ampliada

- Gestión de módulos.
- Configuración.
- Reportes más completos.
- Instalación sencilla en Linux.

### v0.3 — Integraciones

- Nmap.
- OWASP ZAP.
- Nuclei.
- Importación de resultados de herramientas externas.

Las integraciones deben utilizar interfaces controladas, permisos explícitos y objetivos autorizados.

### v0.4 — Ecosistema comunitario

- Catálogo de módulos.
- Plantillas.
- Validación de módulos.
- Pull Requests.
- Guías para colaboradores.
- Traducciones.

### v0.5 — Plataforma web

- Autenticación.
- Organizaciones.
- Historial de auditorías.
- Comparación de resultados.
- Reportes visuales.

### v1.0 — Framework estable

- API documentada.
- CLI estable.
- Arquitectura modular.
- Pruebas automatizadas.
- Documentación completa.
- Comunidad activa.

## 11. Open source y comunidad

Desde el comienzo, preparar:

- `README.md`
- `LICENSE`
- `CONTRIBUTING.md`
- `CODE_OF_CONDUCT.md`
- `SECURITY.md`
- `docs/`
- `tests/`

Considerar licencia MIT o Apache-2.0, revisando las dependencias.

El objetivo es facilitar contribuciones de:
- Estudiantes.
- Desarrolladores.
- Administradores de sistemas.
- Investigadores de seguridad.
- Profesionales Red Team y Blue Team.

No queremos que las contribuciones dependan de modificar el Core: crear módulos, reglas, pruebas y documentación también debe ser una forma válida de participar.

## 12. Seguridad y límites

CyberMirror debe diseñarse para uso legítimo y autorizado.

- No ejecutar pruebas contra objetivos de terceros sin autorización.
- No implementar malware, ransomware, botnets, robo de credenciales o mecanismos de persistencia.
- No ejecutar explotación automática en el MVP.
- No almacenar contraseñas ni datos personales innecesarios.
- Preferir comprobaciones pasivas y laboratorios controlados.
- Validar entradas y limitar permisos de ejecución.
- Documentar alcance y autorización de cada evaluación.

## 13. Qué espero del siguiente chat

Quiero que actúes como arquitecto de software y compañero técnico durante el desarrollo.

No quiero seguir debatiendo indefinidamente la idea: necesitamos comenzar a construir.

Primero:
1. Evalúa si el alcance cabe realmente en 90 minutos.
2. Reduce funcionalidades si es necesario.
3. Define una estructura mínima de repositorio.
4. Elige dependencias imprescindibles.
5. Establece un flujo de demostración.
6. Comienza la implementación paso a paso.

Durante el desarrollo:
- Explica cada decisión técnica.
- Proporciona comandos compatibles con Linux.
- Evita código innecesariamente complejo.
- No inventes funcionalidades que todavía no hemos implementado.
- Prioriza código ejecutable y comprobable.
- Mantén la arquitectura preparada para crecer como open source.

**Objetivo final de la hackathon:** presentar CyberMirror como el inicio de un toolkit open source real, con una CLI, un Core modular y módulos de seguridad funcionales, capaz de seguir evolucionando después del evento.

**Frase del proyecto:**

Think like an attacker. Defend like a professional.

**No construir un clon de Nmap, ZAP o Metasploit. Construir un ecosistema modular que pueda integrarse con ellos y facilitar que la comunidad cree nuevas capacidades defensivas.**