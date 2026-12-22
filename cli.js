#!/usr/bin/env node
// Rempart dans le terminal. Exemple : rempart scan k8s/ --severity CRITICAL,HIGH --exit-code 1
const fs = require('fs'), path = require('path'), yaml = require('js-yaml');
const { analyze, attackPaths, prioritize, autofix, octal, localFix } = require('./rules.js');
const { version } = require('./package.json');

const HELP = {
  fr: `Rempart ${version} : trouve les erreurs de sécurité Kubernetes et montre le chemin d'un attaquant.

Utilisation :
  rempart scan <fichiers ou dossiers>      vérifier
  rempart fix <fichier>                    afficher le fichier corrigé
  kubectl get deploy -o yaml | rempart scan -
  kubectl kustomize overlays/dev | rempart scan -

Options :
  --severity CRITICAL,HIGH    montrer seulement ces niveaux (CRITICAL, HIGH, MEDIUM, LOW)
  --exit-code 1               renvoyer ce code s'il reste des erreurs (pour un pipeline)
  --min 70                    renvoyer 1 si une note est sous 70
  --format json               résultat pour un autre programme
  --lang fr|en|ar             langue
  --version, --help`,
  en: `Rempart ${version}: finds Kubernetes security mistakes and shows an attacker's path.

Usage:
  rempart scan <files or folders>          check
  rempart fix <file>                       print the fixed file
  kubectl get deploy -o yaml | rempart scan -
  kubectl kustomize overlays/dev | rempart scan -

Options:
  --severity CRITICAL,HIGH    show only these levels (CRITICAL, HIGH, MEDIUM, LOW)
  --exit-code 1               return this code if mistakes remain (for a pipeline)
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

const walk = p => (p === '-' ? ['-'] : fs.statSync(p).isDirectory()
  ? fs.readdirSync(p).filter(n => n !== 'node_modules' && !n.startsWith('.')).flatMap(n => walk(path.join(p, n))).filter(f => /\.ya?ml$/.test(f)) : [p]);
let files; try { files = targets.flatMap(walk); } catch (e) { stop(e.message); }
if (o.fix && files.length !== 1) stop(say('La correction accepte un seul fichier.', 'Fix takes a single file.'));

const color = process.stdout.isTTY && !process.env.NO_COLOR, paint = (c, t) => (color ? `\x1b[${c}m${t}\x1b[0m` : t);
const TONE = { critical: '1;31', high: '31', medium: '33', low: '36' };
const all = [], results = [], count = {}; let left = 0, bad = false, unread = 0;
for (const f of files) {
  const label = f === '-' ? say('entrée', 'stdin') : f;
  let docs; try { docs = yaml.loadAll(octal(fs.readFileSync(f === '-' ? 0 : f, 'utf8').replace(/^\uFEFF/, ''))); } catch (e) {
    // Un modèle Helm n'est pas du YAML : on le signale. Un autre fichier illisible fait échouer la commande à la fin.
    const helm = f !== '-' && fs.readFileSync(f, 'utf8').includes('{{');
    if (!helm) unread++;
    console.error(`${label} : ${helm ? say('modèle Helm ignoré. Utilisez : helm template . | rempart scan -', 'Helm template skipped. Use: helm template . | rempart scan -') : `${say('fichier illisible', 'cannot read file')} : ${e.message.split('\n')[0]}`}`);
    if (o.fix) process.exit(2);
    continue;
  }
  if (o.fix) { process.stdout.write(autofix(docs).filter(Boolean).map(d => yaml.dump(d, { noRefs: true, lineWidth: -1 })).join('---\n')); process.exit(0); }
  all.push(...docs);
  const r = analyze(docs); if (r.score === null) continue;
  bad = bad || r.score < o.min;
  const findings = prioritize(r.findings, attackPaths(docs)).filter(x => o.levels.includes(x.rule.level));
  left += findings.length;
  for (const x of findings) count[x.rule.level] = (count[x.rule.level] || 0) + 1;
  results.push({ file: label, score: r.score, ignored: r.ignored, findings: findings.map(x => ({ id: x.rule.id, severity: x.rule.level.toUpperCase(), title: x.rule.name[o.lang], risk: x.rule.why[o.lang], fix: localFix(x.rule, o.lang), where: x.where })) });
}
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
