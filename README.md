# CyberMirror — Open Source Security Toolkit

**Think like an attacker. Defend like a professional.**

CyberMirror es un toolkit defensivo y modular para inspeccionar sistemas autorizados, reunir hallazgos y orientar su remediación. Combina un motor y una CLI en Python con una interfaz web para consultar auditorías sincronizadas mediante Supabase.

El Core funciona sin servicios externos. Supabase es opcional para analizar y exportar informes locales; es necesario para sincronizar informes y utilizar la interfaz web. CyberMirror complementa herramientas especializadas como Nmap, OWASP ZAP y Nuclei: no pretende reemplazarlas.

> Analiza únicamente sistemas propios o para los que tengas autorización expresa. Los informes pueden contener objetivos y detalles sensibles; protégelos y sincronízalos solo cuando esté permitido.

## Qué incluye

- **Web Security Inspector:** comprueba una URL HTTP/HTTPS mediante una solicitud GET sin seguir redirecciones. Revisa HTTPS, el certificado TLS y la presencia de encabezados de seguridad.
- **System Security Inspector:** revisa permisos básicos de `/etc/passwd` y `/etc/shadow`, cuenta servicios activos con systemd y consulta actualizaciones APT usando índices locales, cuando están disponibles.
- **Core modular:** registra módulos explícitamente, valida hallazgos con Pydantic, registra errores y consolida resultados.
- **CLI:** descubre los módulos incluidos, ejecuta análisis, revisa informes locales y permite sincronizar, consultar y descargar auditorías.
- **Interfaz web:** muestra las auditorías sincronizadas del usuario autenticado, sus hallazgos y recomendaciones; permite descargar el informe JSON.
- **Supabase:** utiliza Auth, PostgreSQL, la Data API y Row Level Security (RLS) para guardar y aislar los informes por usuario.

## Requisitos

- Linux y Python **3.10 o superior**.
- Una cuenta y un proyecto Supabase para la sincronización y la interfaz web.
- Un llavero del sistema compatible y desbloqueado para guardar la sesión de la CLI; si no está disponible, puedes autenticarte en cada operación.
- Node.js para construir el frontend de Vercel. No se necesita Node.js para ejecutar el servidor web local.
- `systemd` y APT son opcionales; el inspector local informa cuando no están disponibles.

## Instalación

```bash
git clone https://github.com/MN03SGO/Supa-builday.git
cd Supa-builday
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
cybermirror --help
```

La opción `dev` instala pytest. Para instalar solo las dependencias de ejecución utiliza `python -m pip install -e .`.

## Uso local de la CLI

Los siguientes comandos funcionan sin Supabase:

```bash
cybermirror version
cybermirror info
cybermirror system --output reports/system.json
cybermirror scan https://sitio-autorizado.example --output reports/web.json
```

Para probar el inspector web sin depender de un sitio externo, inicia un servidor de prueba en una terminal:

```bash
mkdir -p /tmp/cybermirror-demo
python3 -m http.server 8000 --bind 127.0.0.1 --directory /tmp/cybermirror-demo
```

En otra terminal, desde el directorio del proyecto y con el entorno virtual activado:

```bash
cybermirror scan http://127.0.0.1:8000 --output reports/web.json
cybermirror report reports/web.json
cybermirror report reports/web.json --severity medium
cybermirror report reports/web.json --format json > reports/copia.json
cybermirror report reports/web.json --fail-on high
```

Detén el servidor de prueba con **Ctrl+C**. `modules list` muestra los módulos incluidos y `modules info` describe su alcance y comprobaciones. `report` permite revisar un JSON existente sin ejecutar otro análisis ni conectarse a Supabase; `--severity` filtra los hallazgos mostrados sin modificar el archivo. La CLI agrupa los hallazgos por severidad. Un fallo de conexión también es un hallazgo: en ese caso no se revisan los encabezados. Los errores internos de módulo se registran y producen un código de salida distinto de cero. `--output` crea los directorios necesarios y sobrescribe el archivo indicado.

### Uso en scripts y CI

`scan`, `system` y `report` aceptan `--fail-on` con una severidad. El comando devuelve **2** si encuentra al menos un hallazgo de esa severidad o superior, y **0** si no alcanza el umbral. El orden es `informational`, `low`, `medium`, `high`, `critical`. Sin `--fail-on`, los hallazgos por sí solos no producen error. Los errores de módulo, archivo o sincronización devuelven **1** y tienen prioridad; los argumentos inválidos también pueden devolver **2**.

El informe y, si se solicita, la sincronización se realizan antes de aplicar el umbral. En `report`, `--severity` limita los hallazgos sobre los que se calcula `--fail-on`, sin modificar el archivo original. `report --format json` emite únicamente el informe JSON en la salida estándar, incluso si el umbral o un error de módulo provoca una salida distinta de cero.

## Configuración de Supabase

1. Crea un proyecto Supabase. Habilita el acceso por correo y contraseña en Auth, crea un usuario confirmado y habilita la Data API para el esquema `public`.
2. Ejecuta **una sola vez** en el SQL Editor el contenido de [la migración de auditorías](supabase/migrations/20261210000000_audits.sql). Crea `public.audits`, sus permisos y las políticas RLS.
3. Crea tu configuración local sin sobrescribir una existente:

   ```bash
   [ -f .env ] || cp .env.example .env
   ```

4. Edita `.env` con el origen HTTPS y la clave **publishable** del proyecto, o la clave `anon` heredada:

   ```dotenv
   SUPABASE_URL='https://TU-PROYECTO.supabase.co'
   SUPABASE_PUBLISHABLE_KEY='TU-CLAVE-PUBLICABLE'
   ```

No uses claves `secret` ni `service_role` en la aplicación o en Vercel. La clave publishable identifica la aplicación y es visible para el navegador; la identidad del usuario y las políticas RLS restringen el acceso a sus datos. `.env` está ignorado por Git. La CLI lee el archivo del directorio actual sin ejecutarlo; las variables de entorno existentes tienen prioridad.

### Cómo se usan los servicios

| Servicio | Uso en CyberMirror |
|---|---|
| Supabase Auth | Autentica al usuario por correo y contraseña y emite los tokens de sesión. |
| PostgreSQL | Almacena cada informe completo como JSONB en `public.audits`. |
| RLS | Permite a cada usuario autenticado insertar y leer sus propias auditorías. |
| Data API | Permite a la CLI y al navegador consultar los informes autorizados. |

No se han implementado organizaciones ni operaciones de actualización o borrado de informes desde la CLI.

### Sesión y sincronización

Para evitar introducir las credenciales en cada comando, inicia sesión una vez:

```bash
cybermirror login
```

La CLI solicita correo y contraseña en la terminal y guarda los tokens de acceso y renovación en un llavero del sistema compatible, no la contraseña. Reutiliza la sesión y renueva el acceso cuando es necesario. Si no hay un llavero compatible, omite `login`: la CLI solicitará las credenciales en cada operación.

```bash
# Analizar y sincronizar un objetivo autorizado.
cybermirror scan http://127.0.0.1:8000 --output reports/web.json --sync

# Analizar y sincronizar el sistema local.
cybermirror system --output reports/system.json --sync

# Subir un informe existente sin repetir el análisis.
cybermirror upload reports/web.json

# Consultar el historial y recuperar un informe.
cybermirror audits
cybermirror show 1 --output reports/recuperado.json

# Cerrar la sesión actual.
cybermirror logout
```

Sustituye `1` por un ID mostrado por `cybermirror audits`. El historial muestra hasta 20 informes propios. `--sync` y `upload` envían el informe completo, incluidos el objetivo y la evidencia. Si falla `--sync`, el archivo escrito con `--output` sigue disponible.

`logout` intenta revocar la sesión actual en Supabase y elimina los tokens locales; si no puede confirmar la revocación, informa del error. Un token de acceso ya emitido puede seguir siendo válido hasta su vencimiento.

Para verificar RLS en el proyecto, ejecuta [la comprobación RLS](supabase/tests/verify_rls.sql) en el SQL Editor después de sincronizar al menos una auditoría. Simula identidades y revierte la transacción. Esta comprobación no sustituye una prueba completa con dos usuarios reales.

## Interfaz web

Con Supabase configurado, inicia el servidor local:

```bash
cybermirror web
```

Abre **http://127.0.0.1:8765** e inicia sesión con tu usuario de Supabase Auth. Para usar otro puerto, ejecuta `cybermirror web --port 9000`. El servidor escucha únicamente en el equipo local; detenlo con **Ctrl+C**.

La interfaz permite ver hasta 20 auditorías sincronizadas, seleccionar una, buscar hallazgos, filtrarlos por severidad y descargar su JSON completo. Consulta Supabase directamente con el token del usuario y las políticas RLS existentes. La sesión web es independiente de la sesión de la CLI y solo permanece en la memoria de la pestaña; al recargar o cerrarla debes iniciar sesión de nuevo.

La web **no ejecuta análisis**. Primero ejecuta y sincroniza un informe desde la CLI.

## Despliegue del frontend en Vercel

El repositorio incluye `vercel.json` y un build estático para Vercel:

1. Importa el repositorio en Vercel, selecciona la raíz `./` y el preset **Other**.
2. En **Environment Variables**, agrega `SUPABASE_URL` y `SUPABASE_PUBLISHABLE_KEY` con los valores de tu proyecto. No incluyas contraseñas, claves `secret` ni `service_role`.
3. Ejecuta el despliegue y abre la URL asignada por Vercel.

El archivo `vercel.json` configura el build `node scripts/build-frontend.mjs` y el directorio de salida `dist`. El build estático admite proyectos alojados en `*.supabase.co`. La URL y la clave publishable se incluyen en la configuración que recibe el navegador; la privacidad de los informes depende de Supabase Auth, los permisos y RLS.

Para comprobar el build localmente con Node.js, carga primero las variables desde tu `.env` y ejecuta:

```bash
set -a; source .env; set +a
node scripts/build-frontend.mjs
```

Esto genera `dist/`; no despliega el sitio. El proyecto y sus variables deben configurarse en Vercel por separado.

Si el build indica que `SUPABASE_URL` falta o no es válida, revisa la variable en **Settings → Environment Variables** de Vercel. Su valor debe ser únicamente `https://<project-ref>.supabase.co` y debe estar habilitada para **Production**. Tras modificar una variable, crea un nuevo despliegue para que se aplique.

## Formato de los informes

El objeto raíz incluye `target`, `started_at`, `completed_at`, `findings` y `errors`. Cada `Finding` incluye identificador, módulo, título, descripción, severidad, objetivo, evidencia, remediación y fecha. Las severidades permitidas son `informational`, `low`, `medium`, `high` y `critical`.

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

Este ejemplo representa un hallazgo dentro de `findings`; los identificadores y fechas reales se generan en cada ejecución.

## Arquitectura

```text
cybermirror/
├── core/          # Motor y modelos independientes de la CLI y Supabase
├── modules/       # Inspectores web y Linux
├── cli/           # Comandos y presentación en terminal
├── integrations/  # Supabase y sesión opcional de la CLI
└── web/           # Servidor local y frontend estático
supabase/          # Migración y comprobación RLS
scripts/           # Build del frontend para Vercel
tests/             # Pruebas automatizadas
docs/              # Documentación de arquitectura
```

Los módulos Python se registran explícitamente y devuelven hallazgos validados por el Core. El catálogo de módulos incluidos está en `cybermirror/modules/catalog.py`; no descubre ni instala módulos externos. No se ejecuta código externo automáticamente. PyYAML está incluido para una futura especificación de módulos, que todavía no se carga ni se ejecuta.

## Pruebas

```bash
pytest -q
```

Las pruebas usan servidores locales y respuestas simuladas, sin depender de servicios externos. Las pruebas web requieren sockets locales disponibles; la prueba del build de Vercel se omite si Node.js no está instalado.

## Limitaciones

- El análisis web es puntual y pasivo: no sigue redirecciones, explora rutas ni realiza pruebas de explotación. Rechaza URLs con credenciales, consultas o fragmentos.
- Los encabezados se evalúan principalmente por presencia; su contenido y eficacia requieren revisión humana. HSTS solo se evalúa para HTTPS.
- TLS se verifica sin desactivar la validación. El resultado depende del servidor, del instante y de los certificados de confianza disponibles.
- La inspección Linux es parcial: no revisa ACL, configuraciones SSH, versiones ni vulnerabilidades. Los índices de APT pueden estar desactualizados.
- La web no ejecuta análisis, no conserva la sesión al recargar y requiere Supabase. No hay Supabase Storage, sincronización automática, registro de usuarios, MFA ni organizaciones.
- No están implementados los adaptadores para Nmap, ZAP o Nuclei, ni la carga de módulos mediante YAML.

## Roadmap y comunidad

Los próximos pasos incluyen ampliar la verificación RLS con usuarios reales, mejorar comprobaciones y reportes, definir un esquema YAML seguro e incorporar adaptadores controlados. Consulta [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) y [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). CyberMirror se distribuye bajo la [licencia MIT](LICENSE).
