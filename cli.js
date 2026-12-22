#!/usr/bin/env node
// Rempart dans le terminal. Exemple : rempart scan k8s/ --severity CRITICAL,HIGH --exit-code 1
const fs = require('fs'), path = require('path'), yaml = require('js-yaml');
const { analyze, attackPaths, prioritize, autofix, octal, localFix } = require('./rules.js');
const { triage, isReport } = require('./triage.js');
const { version } = require('./package.json');

const HELP = {
  fr: `Rempart ${version} : trouve les erreurs de sécurité Kubernetes et montre le chemin d'un attaquant.

Utilisation :
  rempart scan <fichiers ou dossiers>      vérifier
  rempart fix <fichier>                    afficher le fichier corrigé
  rempart triage <fichiers> trivy.json     trier les failles trouvées par Trivy
  kubectl get deploy -o yaml | rempart scan -
  kubectl kustomize overlays/dev | rempart scan -

Options :
  --severity CRITICAL,HIGH    montrer seulement ces niveaux (CRITICAL, HIGH, MEDIUM, LOW)
  --exit-code 1               renvoyer ce code s'il reste des erreurs (triage : des failles urgentes)
  --min 70                    renvoyer 1 si une note est sous 70
  --format json               résultat pour un autre programme
  --lang fr|en|ar             langue
  --version, --help`,
  en: `Rempart ${version}: finds Kubernetes security mistakes and shows an attacker's path.

Usage:
  rempart scan <files or folders>          check
  rempart fix <file>                       print the fixed file
  rempart triage <files> trivy.json        sort the flaws found by Trivy
  kubectl get deploy -o yaml | rempart scan -
  kubectl kustomize overlays/dev | rempart scan -

Options:
  --severity CRITICAL,HIGH    show only these levels (CRITICAL, HIGH, MEDIUM, LOW)
  --exit-code 1               return this code if mistakes remain (triage: urgent flaws)
  --min 70                    return 1 if a score is under 70
  --format json               output for another program
  --lang fr|en|ar             language
  --version, --help`,
};
const LEVELS = ['critical', 'high', 'medium', 'low'];
const o = { lang: /^fr/i.test(process.env.LC_ALL || process.env.LANG || Intl.DateTimeFormat().resolvedOptions().locale) ? 'fr' : 'en', levels: LEVELS, exit: 0, min: 0, format: 'text', fix: false };
const args = process.argv.slice(2), targets = [];
const say = (f, e) => (o.lang === 'fr' ? f : e), stop = m => { console.error(m); process.exit(2); };
let help = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i], value = () => { const v = args[++i]; if (v === undefined) stop(say(`Il manque une valeur après ${a}`, `Missing value after ${a}`)); return v; };
  if (i === 0 && a === 'scan') continue;
  if (i === 0 && a === 'fix') { o.fix = true; continue; }
  if (i === 0 && a === 'triage') { o.triage = true; continue; }
  if (a === '--help' || a === '-h') help = true;
  else if (a === '--version' || a === '-v') { console.log(version); process.exit(0); }
  else if (a === '--en' || a === '--ar' || a === '--fr') o.lang = a.slice(2);
  else if (a === '--lang') o.lang = value();
  else if (a === '--fix') o.fix = true;
  else if (a === '--severity' || a === '-s') o.levels = value().toLowerCase().split(',').map(x => x.trim());
  else if (a === '--exit-code') o.exit = Number(value());
  else if (a === '--min') o.min = Number(value());
  else if (a === '--format' || a === '-f') o.format = value();
  else if (a !== '-' && a.startsWith('-')) stop(say(`Option inconnue : ${a}. Essayez --help`, `Unknown option: ${a}. Try --help`));
  else targets.push(a);
}
if (help || !args.length) { console.log(HELP[o.lang === 'fr' ? 'fr' : 'en']); process.exit(0); }
if (!['fr', 'en', 'ar'].includes(o.lang)) stop('--lang fr|en|ar');
if (!o.levels.length || o.levels.some(l => !LEVELS.includes(l))) stop('--severity CRITICAL,HIGH,MEDIUM,LOW');
if (!['text', 'json'].includes(o.format)) stop('--format text|json');
if (!Number.isInteger(o.exit) || o.exit < 0 || o.exit > 255) stop('--exit-code 0-255');
if (Number.isNaN(o.min)) stop('--min 0-100');
if (!targets.length) stop(say('Indiquez un fichier ou un dossier. Exemple : rempart scan k8s/', 'Give a file or a folder. Example: rempart scan k8s/'));

// PowerShell enregistre souvent en UTF-16 avec « > ».
const read = f => { const b = fs.readFileSync(f === '-' ? 0 : f); return (b[0] === 0xff && b[1] === 0xfe ? b.toString('utf16le') : b.toString('utf8')).replace(/^\uFEFF/, ''); };
const walk = p => (p === '-' ? ['-'] : fs.statSync(p).isDirectory()
  ? fs.readdirSync(p).filter(n => n !== 'node_modules' && !n.startsWith('.')).flatMap(n => walk(path.join(p, n))).filter(f => /\.ya?ml$/.test(f)) : [p]);
const reports = [];
if (o.triage) for (const f of targets.filter(t => /\.json$/i.test(t))) {
  let d; try { d = JSON.parse(read(f)); } catch (e) { stop(`${f} : ${say('ce fichier JSON est illisible', 'cannot read this JSON file')} : ${e.message}`); }
  if (!isReport(d)) stop(`${f} : ${say('ce n’est pas un rapport d’image Trivy. Créez-le avec : trivy image --format json -o rapport.json <image>', 'not a Trivy image report. Create it with: trivy image --format json -o report.json <image>')}`);
  reports.push(d); targets.splice(targets.indexOf(f), 1);
}
if (o.triage && (!reports.length || !targets.length)) stop(say('Il faut les fichiers Kubernetes et un rapport Trivy. Exemple : rempart triage k8s/ rapport.json', 'Give the Kubernetes files and a Trivy report. Example: rempart triage k8s/ report.json'));
let files; try { files = targets.flatMap(walk); } catch (e) { stop(e.message); }
if (o.fix && files.length !== 1) stop(say('La correction accepte un seul fichier.', 'Fix takes a single file.'));

const color = process.stdout.isTTY && !process.env.NO_COLOR, paint = (c, t) => (color ? `\x1b[${c}m${t}\x1b[0m` : t);
const TONE = { critical: '1;31', high: '31', medium: '33', low: '36' };
const all = [], results = [], count = {}; let left = 0, bad = false, unread = 0;
for (const f of files) {
  const label = f === '-' ? say('entrée', 'stdin') : f;
  let docs; try { docs = yaml.loadAll(octal(read(f))); } catch (e) {
    // Un modèle Helm n'est pas du YAML : on le signale. Un autre fichier illisible fait échouer la commande à la fin.
    const helm = f !== '-' && read(f).includes('{{');
    if (!helm) unread++;
    console.error(`${label} : ${helm ? say('modèle Helm ignoré. Utilisez : helm template . | rempart scan -', 'Helm template skipped. Use: helm template . | rempart scan -') : `${say('fichier illisible', 'cannot read file')} : ${e.message.split('\n')[0]}`}`);
    if (o.fix) process.exit(2);
    continue;
  }
  if (o.fix) { process.stdout.write(autofix(docs).filter(Boolean).map(d => yaml.dump(d, { noRefs: true, lineWidth: -1 })).join('---\n')); process.exit(0); }
  all.push(...docs);
  if (o.triage) continue;
  const r = analyze(docs); if (r.score === null) continue;
  bad = bad || r.score < o.min;
  const findings = prioritize(r.findings, attackPaths(docs)).filter(x => o.levels.includes(x.rule.level));
  left += findings.length;
  for (const x of findings) count[x.rule.level] = (count[x.rule.level] || 0) + 1;
  results.push({ file: label, score: r.score, ignored: r.ignored, findings: findings.map(x => ({ id: x.rule.id, severity: x.rule.level.toUpperCase(), title: x.rule.name[o.lang], risk: x.rule.why[o.lang], fix: localFix(x.rule, o.lang), where: x.where })) });
}
if (o.triage) { showTriage(triage(all, reports)); return; }
if (!results.length) stop(say('Aucun objet à vérifier trouvé.', 'Nothing to check found.'));
// Tous les fichiers ensemble : un chemin d'attaque passe souvent par plusieurs fichiers.
const paths = attackPaths(all).map(a => ({ app: a.app, exposed: a.exposed, impact: a.impact, steps: a.steps.map(s => ({ text: s[o.lang], fix: s.cut || null })) }));

if (o.format === 'json') console.log(JSON.stringify({ version, results, attackPaths: paths }, null, 2));
else {
  for (const r of results) {
    console.log(`\n${paint('1', r.file)}  ${paint(r.score < 50 ? '1;31' : r.score < 80 ? '33' : '32', `${r.score}/100`)}`);
    for (const x of r.findings) {
      console.log(`\n  ${paint(TONE[x.severity.toLowerCase()], x.severity.padEnd(8))}  ${paint('1', x.title)}  (${x.id})`);
      console.log(`            ${x.where.join(' ; ')}\n            ${x.risk}`);
      console.log(x.fix.replace(/^/gm, '              '));
    }
  }
  for (const r of results) for (const x of r.ignored) console.log(`\n  ${say('Exception acceptée', 'Accepted exception')} : ${x.id} (${x.app}) : ${x.reason}`);
  for (const a of paths) console.log(`\n${paint('1;31', say('Chemin possible pour un attaquant', 'Possible attack path'))} : ${a.app}\n${a.steps.map((s, i) => `  ${i + 1}. ${s.text}${s.fix ? `  [${say('à corriger', 'fix')} : ${s.fix}]` : ''}`).join('\n')}`);
  console.log(`\n${paint('1', `Total : ${left}`)} (${o.levels.map(l => `${l.toUpperCase()}: ${count[l] || 0}`).join(', ')})`);
}
process.exitCode = unread ? 2 : left && o.exit ? o.exit : bad ? 1 : 0;

function showTriage(t) {
  const now = t.actions.filter(a => a.when === 'now'), next = t.actions.filter(a => a.when === 'next'), later = t.actions.filter(a => a.when === 'later');
  process.exitCode = unread ? 2 : now.length && o.exit ? o.exit : 0;
  if (o.format === 'json') { console.log(JSON.stringify({ version, ...t }, null, 2)); return; }
  const plural = (n, f, e) => `${n} ${say(f, e)}${n > 1 ? 's' : ''}`, sum = xs => xs.reduce((s, a) => s + a.fixes, 0);
  const IMPACT = { cluster: say('ensuite le pirate peut contrôler tout le cluster', 'then the attacker can control the whole cluster'), node: say('ensuite le pirate peut contrôler le serveur', 'then the attacker can control the server'), data: say('ensuite le pirate peut lire un mot de passe', 'then the attacker can read a password') };
  const show = (a, i) => {
    const what = a.type === 'image' ? say(`Reconstruire l'image ${a.image} avec un système à jour`, `Rebuild the image ${a.image} on an up-to-date system`)
      : say(`Mettre à jour ${a.package} : ${a.from.join(', ')} vers ${a.to}`, `Update ${a.package}: ${a.from.join(', ')} to ${a.to}`);
    console.log(`\n  ${i + 1}. ${paint('1', what)}`);
    console.log(`     ${paint(TONE[a.severity.toLowerCase()] || '0', a.severity)}  ${say('corrige', 'fixes')} ${plural(a.fixes, 'faille', 'flaw')} : ${a.ids.slice(0, 3).join(', ')}${a.ids.length > 3 ? '...' : ''}`);
    if (a.type === 'image') console.log(`     ${say('paquets', 'packages')} : ${a.packages.slice(0, 5).join(', ')}${a.packages.length > 5 ? '...' : ''}`);
    else console.log(`     image : ${a.image}`);
    console.log(`     ${a.apps.join(', ')} : ${a.exposed ? say('ouverte vers l’extérieur', 'open to the outside') + (a.door ? ` (${a.door})` : '') : say('aucune porte d’entrée vue dans ces fichiers', 'no way in seen in these files')}${a.impact ? `, ${IMPACT[a.impact]}` : ''}`);
  };
  console.log(paint('1', say(`Trivy a trouvé ${plural(t.total, 'faille', '')}. À corriger d'abord : ${now.length ? plural(now.length, 'action', '') : 'rien d’urgent'}.`, `Trivy found ${plural(t.total, '', 'flaw')}. Fix first: ${now.length ? plural(now.length, '', 'action') : 'nothing urgent'}.`)));
  if (now.length) { console.log(`\n${paint('1;31', say('MAINTENANT', 'NOW'))} : ${say('grave, corrigeable et ouverte vers l’extérieur', 'severe, fixable and open to the outside')}`); now.forEach(show); }
  if (next.length) { console.log(`\n${paint('33', say('ENSUITE', 'NEXT'))} : ${say('grave et corrigeable, mais sans porte d’entrée vue', 'severe and fixable, but no way in seen')}`); next.forEach(show); }
  if (later.length) console.log(`\n${paint('36', say('PLUS TARD', 'LATER'))} : ${plural(sum(later), 'faille', 'flaw')} ${say('de niveau moyen, faible ou inconnu', 'of medium, low or unknown severity')}`);
  for (const w of t.waiting) console.log(`\n${paint('1', say('PAS ENCORE DE CORRECTION', 'NO FIX YET'))} : ${w.image}, ${plural(w.count, 'faille', 'flaw')}${w.grave ? ` (${w.grave} CRITICAL/HIGH${w.exposed ? say(', application ouverte vers l’extérieur', ', app open to the outside') : ''} : ${w.ids.slice(0, 3).join(', ')}${w.ids.length > 3 ? '...' : ''})` : ''}`);
  if (t.missing.length) console.log(`\n${say('Images sans rapport Trivy, donc non vérifiées', 'Images without a Trivy report, so not checked')} : ${t.missing.join(', ')}`);
  if (t.unknown.length) console.log(`\n${say('Rapports d’images absentes de ces fichiers, donc non triés (nom ou version différents ?)', 'Reports for images not used in these files, so not sorted (different name or version?)')} : ${t.unknown.join(', ')}`);
  console.log(`\n${say('Ce tri donne un ordre, pas une preuve. Rempart ne sait pas si votre code utilise la partie fragile, et ne voit pas une porte d’entrée décrite ailleurs.', 'This is an order, not proof. Rempart does not know if your code uses the weak part, and cannot see a way in described elsewhere.')}`);
}
