## Qué cambia y por qué

<!-- Describe el problema y la solución. Enlaza el issue si existe. -->

## Pruebas

- [ ] `pytest -q` pasa.
- [ ] `ruff check .` pasa.
- [ ] Las comprobaciones nuevas o modificadas tienen tests de `pass`, `fail` y `unknown`.
- [ ] Si cambió el catálogo de comprobaciones, ejecuté `python scripts/gen_checks_doc.py`.

## Lista de revisión

- [ ] Las cadenas visibles para el usuario están en inglés; la documentación, en español (y en `README.en.md` si afecta al README).
- [ ] No se añaden acciones intrusivas, de explotación ni dependencias innecesarias.
- [ ] No se registran secretos, valores de cookies ni datos reales de auditorías en código, tests, informes o logs.
- [ ] Actualicé `CHANGELOG.md` en `[Unreleased]` si el cambio es visible para el usuario.
