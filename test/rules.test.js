const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), yaml = require('js-yaml');
const { analyze, attackPaths, prioritize, autofix, octal, localFix, FIXABLE, RULES } = require('../rules.js');
const run = f => analyze(yaml.loadAll(fs.readFileSync(`${__dirname}/../exemples/${f}.yaml`, 'utf8')));
const ids = r => r.findings.map(f => f.rule.id);
const pod = (c = {}, spec = {}) => analyze([{ kind: 'Pod', metadata: { name: 'p' }, spec: { containers: [{ name: 'c', image: 'a:1', ...c }], ...spec } }]);
const has = (r, id) => ids(r).includes(id);

test('le fichier dangereux échoue aux 36 règles', () => { const r = run('dangereux'); assert.equal(RULES.length, 36); assert.deepEqual(RULES.map(x => x.id).filter(x => !ids(r).includes(x)), []); assert.equal(r.score, 0); });
test('le fichier protégé obtient 100', () => { const r = run('protege'); assert.deepEqual(ids(r), []); assert.equal(r.score, 100); });
test('le fichier moyen est entre les deux', () => { const r = run('moyen'); assert.ok(r.score > 0 && r.score < 50, String(r.score)); });
test('un problème critique garde la note sous 50', () => assert.ok(pod({ securityContext: { privileged: true } }).score <= 49));
test('sans application, pas de note', () => assert.equal(analyze([{ kind: 'Namespace' }, null, 'texte']).score, null));
test('image : registre avec port, digest, latest', () => {
  assert.ok(has(pod({ image: 'registre:5000/app' }), 'image-tag'));
  assert.ok(has(pod({ image: 'app:latest' }), 'image-tag'));
  assert.ok(!has(pod({ image: 'registre:5000/app:1.2' }), 'image-tag'));
  assert.ok(!has(pod({ image: 'app@sha256:abc' }), 'image-tag'));
});
test('root : le conteneur passe avant le pod', () => {
  assert.ok(has(pod(), 'run-as-root'));
  assert.ok(!has(pod({}, { securityContext: { runAsNonRoot: true } }), 'run-as-root'));
  assert.ok(has(pod({ securityContext: { runAsNonRoot: false } }, { securityContext: { runAsNonRoot: true } }), 'run-as-root'));
  assert.ok(has(pod({ securityContext: { runAsUser: 0 } }, { securityContext: { runAsNonRoot: true } }), 'run-as-root'));
});
test('mots de passe : pas de fausse alerte', () => {
  const env = (name, value) => has(pod({ env: [{ name, value }] }), 'plain-secret');
  assert.ok(env('API_KEY', 'abc')); assert.ok(env('DB_PASSWORD', 1234));
  assert.ok(!env('PASSWORD_FILE', '/run/x')); assert.ok(!env('DB_PASSWORD', '$(AUTRE)')); assert.ok(!env('PORT', '80'));
});
test('CronJob, List et initContainers sont lus', () => {
  const c = { name: 'x', image: 'x', securityContext: { privileged: true } };
  const cron = { kind: 'CronJob', metadata: { name: 'j' }, spec: { jobTemplate: { spec: { template: { spec: { containers: [c] } } } } } };
  const r = analyze([{ kind: 'List', items: [cron] }]);
  assert.ok(has(r, 'privileged')); assert.ok(!has(r, 'probes'));
  assert.ok(has(pod({}, { initContainers: [c] }), 'privileged'));
});
test('chaque règle est complète dans les trois langues', () => RULES.forEach(r => { for (const l of ['fr', 'en', 'ar']) assert.ok(r.name[l] && r.why[l]); yaml.load(r.fix); }));
test('les exemples du site sont ceux du dossier exemples', () => {
  const site = fs.readFileSync(`${__dirname}/../app.js`, 'utf8');
  for (const f of ['dangereux', 'moyen', 'protege']) assert.ok(site.includes(JSON.stringify(fs.readFileSync(`${__dirname}/../exemples/${f}.yaml`, 'utf8'))), f);
});

test('la correction règle les 10 points prévus sans toucher à l’original', () => {
  const docs = yaml.loadAll(fs.readFileSync(`${__dirname}/../exemples/dangereux.yaml`, 'utf8')), before = JSON.stringify(docs);
  const r = analyze(autofix(docs));
  for (const id of FIXABLE) assert.ok(!has(r, id), id);
  assert.equal(JSON.stringify(docs), before);
  assert.ok(has(r, 'plain-secret'), 'un mot de passe doit être corrigé à la main');
});
test('la correction garde un fichier déjà protégé à 100', () => assert.equal(analyze(autofix(yaml.loadAll(fs.readFileSync(`${__dirname}/../exemples/protege.yaml`, 'utf8')))).score, 100));
test('la correction garde les droits Linux non dangereux et le compte de service choisi', () => {
  const o = autofix([{ kind: 'Pod', spec: { serviceAccountName: 'ci', containers: [{ name: 'c', securityContext: { capabilities: { add: ['NET_BIND_SERVICE', 'CAP_SYS_ADMIN'] } } }] } }])[0].spec;
  assert.deepEqual(o.containers[0].securityContext.capabilities, { add: ['NET_BIND_SERVICE'], drop: ['ALL'] });
  assert.equal(o.automountServiceAccountToken, undefined);
});
test('les permissions de fichiers restent justes', () => { assert.equal(yaml.load(octal('defaultMode: 0644')).defaultMode, 420); assert.equal(yaml.load(octal('defaultMode: 420')).defaultMode, 420); });
test('mot de passe dans la commande', () => {
  assert.ok(has(pod({ args: ['--db-password=abc'] }), 'secret-args'));
  assert.ok(!has(pod({ args: ['--db-password=$(PW)', '--port=80', '--token-file=/x'] }), 'secret-args'));
});
test('Ingress, rôles et ConfigMap', () => {
  assert.ok(has(analyze([{ kind: 'Ingress', spec: {} }]), 'ingress-tls'));
  assert.equal(analyze([{ kind: 'Ingress', spec: { tls: [{ hosts: ['a'] }] } }]).score, 100);
  assert.ok(!has(analyze([{ kind: 'Role', rules: [{ verbs: ['*'], resources: ['pods'] }] }]), 'rbac-wildcard'));
  assert.ok(!has(analyze([{ kind: 'ConfigMap', data: { port: '80' } }]), 'configmap-secret'));
});

const one = (rule, bad, good) => { assert.ok(has(analyze([bad]), rule), rule + ' doit alerter'); assert.ok(!has(analyze([good]), rule), rule + ' ne doit pas alerter'); };
const role = (resources, verbs, more) => ({ kind: 'Role', rules: [{ apiGroups: [''], resources, verbs, ...more }] });
test('nouvelles règles sur les droits et les services', () => {
  one('rbac-secrets', role(['secrets'], ['get']), role(['secrets'], ['get'], { resourceNames: ['a'] }));
  one('rbac-exec', role(['pods/exec'], ['create']), role(['pods'], ['create']));
  one('rbac-escalate', role(['roles'], ['bind']), role(['roles'], ['get']));
  one('anonymous-binding', { kind: 'RoleBinding', subjects: [{ name: 'system:anonymous' }] }, { kind: 'RoleBinding', subjects: [{ name: 'ana' }] });
  one('external-ip', { kind: 'Service', spec: { externalIPs: ['1.2.3.4'] } }, { kind: 'Service', spec: {} });
  one('secret-in-file', { kind: 'Secret', stringData: { a: 'b' } }, { kind: 'Secret' });
});

const load = f => yaml.loadAll(fs.readFileSync(`${__dirname}/../exemples/${f}.yaml`, 'utf8'));
test('scénario : Internet, application, serveur, cluster', () => {
  const [a] = attackPaths(load('dangereux'));
  assert.equal(a.impact, 'cluster'); assert.equal(a.exposed, true);
  assert.match(a.steps[0].fr, /Ingress site/);
  assert.deepEqual(a.steps.map(s => s.cut).filter(Boolean), ['plain-secret', 'privileged', 'cluster-admin']);
});
test('scénario : aucun pour le fichier protégé', () => assert.deepEqual(attackPaths(load('protege')), []));
test('scénario : la correction coupe l’accès au cluster', () => assert.notEqual(attackPaths(autofix(load('dangereux')))[0].impact, 'cluster'));
test('scénario : pas de lien entre espaces ou étiquettes différents', () => {
  const d = (extra = {}) => ({ kind: 'Pod', metadata: { name: 'p', namespace: 'a', labels: { app: 'p' } }, spec: { containers: [{ name: 'c', securityContext: { privileged: true } }], ...extra } });
  const svc = (namespace, app) => ({ kind: 'Service', metadata: { name: 's', namespace }, spec: { type: 'LoadBalancer', selector: { app } } });
  assert.equal(attackPaths([d(), svc('a', 'p')])[0].exposed, true);
  assert.equal(attackPaths([d(), svc('b', 'p')])[0].exposed, false);
  assert.equal(attackPaths([d(), svc('a', 'x')])[0].exposed, false);
  const bind = namespace => ({ kind: 'ClusterRoleBinding', roleRef: { name: 'cluster-admin' }, subjects: [{ kind: 'ServiceAccount', name: 'default', namespace }] });
  assert.equal(attackPaths([d(), bind('a')])[0].impact, 'cluster');
  assert.equal(attackPaths([d(), bind('b')])[0].impact, 'node');
  assert.equal(attackPaths([d({ automountServiceAccountToken: false }), bind('a')])[0].impact, 'node');
});
test('les textes arabes sont en arabe, y compris dans le scénario', () => {
  for (const r of RULES) assert.match(r.why.ar, /[\u0600-\u06ff]/, r.id);
  for (const x of attackPaths(load('dangereux'))[0].steps) assert.match(x.ar, /[\u0600-\u06ff]/);
});
test('les priorités commencent par ce qui coupe le chemin', () => {
  const d = load('dangereux'), p = prioritize(analyze(d).findings, attackPaths(d));
  assert.equal(p.length, 36);
  assert.deepEqual(p.slice(0, 3).map(f => f.rule.id).sort(), ['cluster-admin', 'plain-secret', 'privileged']);
});
test('la page interdit toute connexion extérieure', () => {
  const page = fs.readFileSync(`${__dirname}/../index.html`, 'utf8');
  assert.match(page, /default-src 'none'; script-src 'self'/); assert.match(page, /connect-src 'none'/);
  assert.doesNotMatch(page, /(src|href)="https?:/);
});
test('le site utilise la même version de js-yaml que la commande', () => {
  const read = f => fs.readFileSync(`${__dirname}/../${f}`, 'utf8').replace(/\r\n/g, '\n');
  assert.equal(read('vendor/js-yaml.min.js'), read('node_modules/js-yaml/dist/js-yaml.min.js'));
});
test('les corrections sont traduites, sans français dans la version anglaise', () => {
  for (const x of RULES) {
    const comments = l => localFix(x, l).split('\n').filter(y => y.startsWith('# ') && !/^# (kubectl|\/)/.test(y));
    assert.doesNotMatch(localFix(x, 'en'), /[àâéèêç]|Supprimez|Retirez|utilisez|mon-|mes-/, x.id);
    comments('en').forEach((c, i) => { assert.notEqual(comments('fr')[i], c, x.id); assert.match(comments('ar')[i], /[\u0600-\u06ff]/, x.id); });
  }
});
test('pas de fausse alerte pour un rôle limité aux métriques (cas réel : prometheus-adapter)', () => {
  const r = analyze([{ kind: 'ClusterRole', metadata: { name: 'a' }, rules: [{ apiGroups: ['custom.metrics.k8s.io'], resources: ['*'], verbs: ['*'] }] }]);
  assert.deepEqual(ids(r), []);
  assert.ok(has(analyze([{ kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }] }]), 'rbac-wildcard'));
});
test('une exception demande une raison et reste visible', () => {
  const p = annotations => analyze([{ kind: 'Pod', metadata: { name: 'p', annotations }, spec: { containers: [{ name: 'c', securityContext: { privileged: true } }] } }]);
  assert.ok(has(p({ 'rempart/ignore': 'privileged' }), 'privileged'));
  const ok = p({ 'rempart/ignore': 'privileged, probes', 'rempart/reason': 'Agent réseau' });
  assert.ok(!has(ok, 'privileged')); assert.ok(has(ok, 'run-as-root')); assert.deepEqual(ok.ignored.map(x => x.id).sort(), ['privileged', 'probes']);
});
test('problèmes que Trivy voyait et que Rempart manquait', () => {
  const g = (apiGroup, resources, verbs) => ({ kind: 'ClusterRole', rules: [{ apiGroups: [apiGroup], resources, verbs }] });
  one('rbac-bindings', g('rbac.authorization.k8s.io', ['rolebindings'], ['create']), g('rbac.authorization.k8s.io', ['rolebindings'], ['get']));
  one('rbac-webhooks', g('admissionregistration.k8s.io', ['mutatingwebhookconfigurations'], ['patch']), g('admissionregistration.k8s.io', ['mutatingwebhookconfigurations'], ['list']));
  one('rbac-nodes', g('', ['nodes/proxy'], ['get']), g('', ['nodes'], ['get']));
  one('rbac-workloads', g('apps', ['deployments'], ['create']), g('metrics.k8s.io', ['pods'], ['create']));
  one('broad-binding', { kind: 'ClusterRoleBinding', subjects: [{ kind: 'Group', name: 'system:authenticated' }] }, { kind: 'ClusterRoleBinding', subjects: [{ kind: 'Group', name: 'equipe' }] });
  assert.ok(has(pod({}, { securityContext: { sysctls: [{ name: 'kernel.msgmax' }] } }), 'sysctls'));
  assert.ok(!has(pod({}, { securityContext: { sysctls: [{ name: 'net.ipv4.tcp_syncookies' }] } }), 'sysctls'));
});
test('un rôle qui autorise tout donne une seule alerte', () => assert.deepEqual(ids(analyze([{ kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }] }])), ['rbac-wildcard']));
test('un rôle presque total donne une seule alerte (cas réel : argocd-server)', () => {
  assert.deepEqual(ids(analyze([{ kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['delete', 'get', 'patch'] }] }])), ['rbac-wildcard']);
  assert.ok(!has(analyze([{ kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['get', 'list'] }] }]), 'rbac-wildcard'));
});
