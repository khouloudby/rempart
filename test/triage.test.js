const test = require('node:test'), assert = require('node:assert'), { spawnSync } = require('child_process'), path = require('path'), fs = require('fs'), os = require('os'), yaml = require('js-yaml');
const { triage, names, target } = require('../triage.js'), { exposure } = require('../rules.js');
const root = path.join(__dirname, '..'), read = f => fs.readFileSync(path.join(root, 'demo-trivy', f), 'utf8');
const docs = yaml.loadAll(read('app.yaml')), site = JSON.parse(read('site.json')), rapports = JSON.parse(read('rapports.json'));
const run = (...a) => spawnSync(process.execPath, ['cli.js', 'triage', ...a], { cwd: root, encoding: 'utf8' });
const pod = (image, extra = []) => [{ kind: 'Deployment', metadata: { name: 'a' }, spec: { template: { metadata: { labels: { app: 'a' } }, spec: { containers: [{ name: 'a', image }] } } } }, { kind: 'Service', metadata: { name: 'a' }, spec: { selector: { app: 'a' } } }, ...extra];

test('la même faille est urgente si l’application est ouverte, sinon elle attend', () => {
  const t = triage(docs, [rapports, site]);
  assert.equal(t.total, 11);
  assert.ok(t.actions.filter(a => a.when === 'now').every(a => a.image === 'boutique/site:1.0'));
  assert.deepEqual(t.actions.map(a => a.when), ['now', 'now', 'next', 'next']);
  const closed = triage(docs.filter(d => d.kind !== 'Ingress'), [site]);
  assert.ok(closed.actions.every(a => a.when === 'next'));
});
test('aucune faille ne disparaît du compte', () => {
  const t = triage(docs, [site, rapports]);
  assert.equal(t.actions.reduce((s, a) => s + a.fixes, 0) + t.waiting.reduce((s, w) => s + w.count, 0), t.total);
});
test('une image s’écrit de plusieurs façons, mais une autre version reste une autre image', () => {
  assert.deepEqual(names('nginx'), names('docker.io/library/nginx:latest'));
  assert.deepEqual(names('localhost:5000/a'), ['localhost:5000/a:latest']);
  assert.notDeepEqual(names('nginx:1.27'), names('nginx:1.28'));
  assert.deepEqual(names('nginx:1@sha256:aa'), names('nginx@sha256:aa'));
  const t = triage(pod('nginx:1.28'), [{ ArtifactName: 'nginx:1.27', Results: [] }]);
  assert.deepEqual([t.unknown, t.missing], [['nginx:1.27'], ['nginx:1.28']]);
});
test('la version conseillée est la plus proche au-dessus de la version installée', () => {
  assert.equal(target({ InstalledVersion: '5.2.3', FixedVersion: '6.0.3.1, 5.2.4.3' }), '5.2.4.3');
  assert.equal(target({ InstalledVersion: '2.9.9', FixedVersion: '2.9.10' }), '2.9.10');
  assert.equal(target({ InstalledVersion: '1.9.0', FixedVersion: '>= 3.1.0, >= 2.1.3, < 3.0.0' }), '2.1.3');
});
test('une route Gateway API ou Traefik ouvre aussi une application', () => {
  const gate = (kind, spec, namespace) => exposure(pod('a:1', [{ kind, metadata: { name: 'r', namespace }, spec }]))[0].exposed;
  assert.equal(gate('HTTPRoute', { parentRefs: [{ name: 'gw' }], rules: [{ backendRefs: [{ name: 'a' }] }] }), true);
  assert.equal(gate('HTTPRoute', { parentRefs: [{ kind: 'Service', name: 'a' }], rules: [{ backendRefs: [{ name: 'a' }] }] }), false);
  assert.equal(gate('HTTPRoute', { rules: [{ backendRefs: [{ name: 'a' }] }] }, 'autre'), false);
  assert.equal(gate('IngressRoute', { routes: [{ services: [{ name: 'a' }] }] }), true);
});
test('la commande triage affiche l’ordre et bloque un pipeline', () => {
  const r = run('demo-trivy/app.yaml', 'demo-trivy/site.json', 'demo-trivy/rapports.json', '--fr', '--exit-code', '1');
  assert.equal(r.status, 1); assert.match(r.stdout, /MAINTENANT[\s\S]*spring-beans : 5\.3\.15 vers 5\.3\.18[\s\S]*ENSUITE/);
  assert.equal(run('demo-trivy/app.yaml', 'demo-trivy/rapports.json', '--exit-code', '1').status, 0);
  assert.equal(JSON.parse(run('demo-trivy/app.yaml', 'demo-trivy/site.json', '--format', 'json').stdout).total, 3);
  for (const a of [['demo-trivy/app.yaml'], ['demo-trivy/site.json'], ['demo-trivy/app.yaml', 'package.json']]) assert.equal(run(...a).status, 2);
});
test('un rapport enregistré par PowerShell (UTF-16) est lu', () => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'rempart-')), 'r.json');
  fs.writeFileSync(f, Buffer.from('\uFEFF' + read('site.json'), 'utf16le'));
  assert.equal(run('demo-trivy/app.yaml', f).status, 0);
});
