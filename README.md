# CyberMirror — Open Source Security Toolkit

*Think like an attacker. Defend like a professional.*

CyberMirror es un toolkit defensivo modular para reunir comprobaciones de seguridad y recomendaciones en un formato común. Su primer objetivo es facilitar auditorías pequeñas, reproducibles y autorizadas, sin sustituir Nmap, OWASP ZAP ni otras herramientas especializadas. El Core y la CLI funcionan sin Supabase.

## Funcionalidades

- Inspector web: una solicitud HTTP GET sin seguir redirecciones; verifica disponibilidad, uso de HTTPS, certificado TLS y presencia de encabezados de seguridad. HTTPS usa además una conexión TLS verificada para consultar la fecha de vencimiento.
- Inspector local Linux: revisa permisos básicos de `/etc/passwd` y `/etc/shadow`, cuenta servicios activos con systemd y consulta actualizaciones APT usando índices locales, cuando están disponibles. No instala ni modifica nada.
- Motor con registro explícito de módulos, validación Pydantic, aislamiento de errores y hallazgos normalizados.
- Informes JSON y sincronización opcional en PostgreSQL de Supabase, con autenticación por contraseña y políticas RLS por usuario. `audits` muestra el historial propio.
- Interfaz web para iniciar sesión, consultar auditorías sincronizadas, revisar hallazgos y descargar informes JSON.

Analiza únicamente sistemas propios o con autorización expresa. Los informes pueden contener objetivos y detalles sensibles; protégelos y sincronízalos solo si está permitido.

## Requisitos e instalación

Linux y Python 3.10 o posterior. Para el inspector local, systemd y APT son opcionales. Desde la raíz del repositorio:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
cybermirror --help
```

## Uso

```bash
cybermirror version
cybermirror info
cybermirror web  # Abre http://127.0.0.1:8765
cybermirror scan http://127.0.0.1:8000 --output reports/web.json
cybermirror scan https://sitio-autorizado.example --output reports/web.json
cybermirror system --output reports/system.json
pytest
```

La CLI muestra los hallazgos por severidad. Un fallo de conexión es un hallazgo y no significa que se hayan realizado las comprobaciones de encabezados. Los errores internos de módulo se registran y producen un código de salida distinto de cero. `--output` crea directorios si hace falta y sobrescribe el archivo indicado.

Ejemplo de un hallazgo dentro del informe (los identificadores y fechas se generan en cada ejecución):

```json
{
  "id": "d66bcd0e-c7c4-4021-9b0b-fd84065700d2",
  "module": "web_inspector",
  "title": "HTTP is not encrypted",
  "description": "The requested URL uses HTTP, so traffic can be read or modified in transit.",
  "severity": "medium",
  "target": "http://127.0.0.1:8000/",
  "evidence": "Scheme: http",
  "remediation": "Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
  "timestamp": "2026-12-10T18:00:00Z"
}
```

El objeto raíz incluye `target`, `started_at`, `completed_at`, `findings` y `errors`. Las severidades son `informational`, `low`, `medium`, `high` y `critical`.

## Supabase opcional

1. Crea un proyecto propio de Supabase, habilita Auth por correo y contraseña y crea un usuario confirmado. Habilita la Data API para el esquema `public`.
2. Ejecuta una sola vez en el SQL Editor del proyecto el contenido de [la migración](supabase/migrations/20261210000000_audits.sql). La tabla almacena el informe como JSONB; RLS permite insertar y leer solamente filas del usuario autenticado. No se han implementado organizaciones ni operaciones de actualización o borrado desde la CLI.
3. Configura el origen HTTPS del proyecto y su clave **publishable** (o `anon` heredada). No uses claves `secret` ni `service_role`:

```bash
# Si aún no existe, crea el archivo de configuración:
[ -f .env ] || cp .env.example .env
# Edita .env con la URL y clave publicable del proyecto.
cybermirror scan http://127.0.0.1:8000 --output reports/web.json --sync
cybermirror system --sync
cybermirror login  # Guarda una sesión en el llavero del sistema.
cybermirror upload reports/web.json  # Envía un informe existente, sin repetir el análisis.
cybermirror audits
cybermirror show 1 --output reports/recuperado.json  # Sustituye 1 por un ID de tu historial.
cybermirror logout  # Cierra la sesión actual.
```

El archivo `.env` está ignorado por Git y debe tratarse como configuración local; CyberMirror lee sus valores desde el directorio actual sin ejecutar el archivo. Las variables de entorno tienen prioridad. Sin una sesión guardada, cada operación solicita correo y contraseña en el terminal. `cybermirror login` guarda los tokens de acceso y renovación en un llavero del sistema compatible, nunca la contraseña; las operaciones posteriores reutilizan la sesión y renuevan el acceso cuando sea necesario. `cybermirror logout` intenta revocar la sesión actual y elimina los tokens locales; si no puede confirmar la revocación, informa del error. Los tokens de acceso ya emitidos pueden seguir siendo válidos hasta su vencimiento. Se necesita un llavero compatible y desbloqueado (por ejemplo, Secret Service o KWallet en Linux); si no hay un backend compatible, se puede seguir usando el inicio manual en cada operación. `--sync` envía el informe completo, incluidos objetivo y evidencia. Si falla la sincronización, el archivo creado con `--output` sigue disponible y la CLI devuelve error. `audits` muestra hasta 20 informes propios; `show` permite consultar o descargar uno por su ID. Para verificar las políticas en el proyecto, ejecuta [la comprobación RLS](supabase/tests/verify_rls.sql) en el SQL Editor después de sincronizar al menos una auditoría. La prueba simula identidades y revierte su transacción; no modifica informes. No sustituye una prueba de extremo a extremo con dos usuarios reales.


## Interfaz web y Vercel

Para ejecutarla localmente, configura `.env`, ejecuta `cybermirror web` y abre **http://127.0.0.1:8765**. El servidor solo escucha en tu equipo. Inicia sesión en el navegador con tu usuario de Supabase Auth; la sesión web es independiente de la sesión de la CLI y vive únicamente en la memoria de la pestaña. Al recargar o cerrar la pestaña, hay que iniciar sesión otra vez. El navegador consulta los datos directamente con el token del usuario y las políticas RLS existentes.

Para preparar el frontend en Vercel:

1. Importa este repositorio en Vercel, con directorio raíz del proyecto y preset **Other**. `vercel.json` configura el build y la carpeta de salida.
2. Añade las variables de entorno `SUPABASE_URL` y `SUPABASE_PUBLISHABLE_KEY` con la URL del proyecto y su clave publicable (o `anon` heredada). **No uses la clave secret ni service_role**. El build publica estos dos valores porque el navegador los necesita; el acceso a los informes sigue protegido por Auth y RLS.
3. Despliega y abre la URL de Vercel. La interfaz muestra solo auditorías ya sincronizadas por la CLI. No ejecuta análisis desde el navegador.

El build estático admite proyectos alojados en `*.supabase.co`. Para probarlo en local, carga las dos variables y ejecuta `node scripts/build-frontend.mjs`; genera los archivos en `dist/`. Requiere Node.js. El despliegue externo requiere configurar tu proyecto y variables en Vercel; no se realiza automáticamente desde la CLI de CyberMirror.

## Arquitectura

`cybermirror/core` contiene modelos y motor; `modules` implementa los dos inspectores; `cli` presenta resultados y `integrations` encapsula Supabase. Los módulos se registran explícitamente: no se descubre ni ejecuta código externo automáticamente. Cada módulo implementa `name` y `scan(target)`, devolviendo hallazgos o diccionarios validados por el Core. PyYAML se incluye para la futura especificación de módulos, que todavía no se carga ni se ejecuta.

## Limitaciones

- La verificación web es puntual y pasiva; no explora rutas, no sigue redirecciones y no comprueba recursos posteriores. URLs con credenciales, parámetros de consulta o fragmentos se rechazan para evitar guardar secretos accidentalmente.
- Los encabezados se evalúan principalmente por presencia: no se comprueba que su contenido sea seguro o eficaz. Los hallazgos requieren revisión humana; no son prueba de explotación. HSTS solo se evalúa para HTTPS.
- TLS usa el almacén de confianza del sistema y una segunda conexión; no se evitan errores de certificado. El resultado depende del instante y servidor que responda.
- Los permisos de archivos son solo una revisión parcial; no se inspeccionan ACL, configuraciones SSH, versiones ni vulnerabilidades. Systemd y APT pueden no estar disponibles, y los índices APT pueden estar desactualizados. No necesita privilegios elevados.
- No hay cuentas locales, Supabase Storage, sincronización automática, registro de usuarios, MFA, organizaciones ni integración con Nmap/ZAP/Nuclei. La interfaz web no ejecuta análisis y requiere iniciar sesión de nuevo al recargar. El proyecto Supabase y sus políticas deben configurarse por separado.

## Roadmap y contribuciones

Próximos pasos: ampliar pruebas de aislamiento RLS en una instancia Supabase, mejorar comprobaciones y reportes, definir un esquema YAML seguro, incorporar adaptadores controlados y ampliar la interfaz web. Consulta [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) y [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licencia MIT.
