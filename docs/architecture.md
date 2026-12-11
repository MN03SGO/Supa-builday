# Arquitectura inicial

La CLI registra módulos Python incluidos explícitamente en el motor; cada uno recibe un objetivo y devuelve hallazgos. El motor valida cada hallazgo y registra errores sin detener otros módulos. El informe puede exportarse o enviarse a Supabase mediante un adaptador externo al Core. La integración autentica cada operación y la base de datos aplica RLS por usuario.

Una especificación YAML y la carga de módulos externos son ideas futuras, no capacidades actuales. No se ejecuta código arbitrario de definiciones externas.
