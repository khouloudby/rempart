const test = require('node:test'), assert = require('node:assert'), { spawnSync } = require('child_process'), path = require('path'), fs = require('fs');
const root = path.join(__dirname, '..');
const run = (args, input) => spawnSync(process.execPath, ['cli.js', ...args], { cwd: root, encoding: 'utf8', input });
test('scan affiche la note, les niveaux et le chemin', () => {
  const r = run(['scan', 'exemples/dangereux.yaml', '--lang', 'fr']);
  assert.equal(r.status, 0); assert.match(r.stdout, /0\/100/); assert.match(r.stdout, /1\. Le pirate arrive par Ingress site/); assert.ok(r.stdout.includes(`Total : ${require('../rules.js').RULES.length}`));
});
test('--exit-code et --severity bloquent un pipeline', () => {
  assert.equal(run(['scan', 'exemples/moyen.yaml', '--severity', 'CRITICAL', '--exit-code', '1']).status, 1);
  assert.equal(run(['scan', 'exemples/protege.yaml', '--exit-code', '1']).status, 0);
  assert.equal(run(['scan', 'exemples/moyen.yaml', '--min', '90']).status, 1);
});
test('--format json donne un résultat lisible par un programme', () => {
  const j = JSON.parse(run(['scan', 'exemples/', '--format', 'json', '--lang', 'en']).stdout);
  assert.equal(j.results.length, 3); assert.equal(j.attackPaths[0].impact, 'cluster');
});
test('lecture depuis une autre commande', () => {
  const r = run(['scan', '-', '--en'], '\uFEFF' + fs.readFileSync(path.join(root, 'exemples/protege.yaml'), 'utf8'));
  assert.equal(r.status, 0); assert.match(r.stdout, /stdin {2}100\/100/);
});
test('les erreurs d’utilisation renvoient 2', () => {
  for (const a of [['scan'], ['scan', 'absent.yaml'], ['scan', 'exemples', '--severity', 'GRAVE'], ['scan', 'exemples', '--inconnu'], ['fix', 'exemples'], ['scan', 'exemples', '--min']]) assert.equal(run(a).status, 2, a.join(' '));
});
test('fix affiche un fichier corrigé', () => assert.match(run(['fix', 'exemples/dangereux.yaml']).stdout, /allowPrivilegeEscalation: false/));
test('un dossier avec un modèle Helm est vérifié, un fichier cassé fait échouer', () => {
  const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'rempart-'));
  fs.copyFileSync(path.join(root, 'exemples/protege.yaml'), path.join(dir, 'ok.yaml'));
  fs.writeFileSync(path.join(dir, 'helm.yaml'), 'a: {{ .Values.a }}\nb: {{- if x }}');
  const r = run(['scan', dir, '--en']); assert.equal(r.status, 0); assert.match(r.stderr, /Helm template skipped/); assert.match(r.stdout, /100\/100/);
  fs.writeFileSync(path.join(dir, 'casse.yaml'), 'a: [1');
  assert.equal(run(['scan', dir]).status, 2);
  fs.rmSync(dir, { recursive: true });
});
