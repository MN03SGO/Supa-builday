# Arquitectura

La CLI registra los módulos incluidos en el motor. Cada módulo recibe un objetivo y devuelve hallazgos; el motor valida los resultados y registra errores sin detener otros módulos. Los informes se procesan localmente.

Los módulos externos y su carga desde YAML son propuestas futuras. No se ejecuta código externo automáticamente.
