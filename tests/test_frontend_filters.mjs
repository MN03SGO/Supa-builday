// Exercise the same filtering function used by the browser without external services.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync('cybermirror/web/static/app.js', 'utf8');
if (!/\nstart\(\);\s*$/.test(source)) throw new Error('Frontend entry point not found');
const context = vm.createContext({});
vm.runInContext(source.replace(/\nstart\(\);\s*$/, '') + '\nglobalThis.testFilter = filterFindings;', context);
const filter = context.testFilter;
const items = [
  { title: 'CSP ausente', severity: 'medium', evidence: 'Encabezado no encontrado', module: 'web_inspector' },
  { title: 'Permisos de archivo', severity: 'high', description: 'Revisar el acceso', module: 'system_inspector' },
  { title: 'Respuesta HTTP', severity: 'informational', evidence: 'Status: 200', module: 'web_inspector' },
];
const titles = (rows) => Array.from(rows, (item) => item.title);
assert.deepEqual(titles(filter(items, '', 'all')), items.map((item) => item.title));
assert.deepEqual(titles(filter(items, '', 'high')), ['Permisos de archivo']);
assert.deepEqual(titles(filter(items, '  ENCABEZADO  ', 'medium')), ['CSP ausente']);
assert.deepEqual(titles(filter(items, 'WEB_INSPECTOR', 'informational')), ['Respuesta HTTP']);
assert.deepEqual(titles(filter(items, 'CSP', 'high')), []);
assert.equal(items.length, 3);
console.log('Filtros de severidad y búsqueda verificados.');
