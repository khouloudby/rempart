#!/usr/bin/env node
// Utilisation : node cli.js <fichiers ou dossiers> [--en | --ar] [--min 70] [--fix]
const fs = require('fs'), path = require('path'), yaml = require('js-yaml'), { analyze, attackPaths, prioritize, autofix, octal } = require('./rules.js');
const args = process.argv.slice(2), targets = [];
let lang = 'fr', fix = false, min = 0;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--en' || args[i] === '--ar') lang = args[i].slice(2); else if (args[i] === '--fix') fix = true;
  else if (args[i] === '--min') min = Number(args[++i]); else targets.push(args[i]);
}
const say = (f, e) => (lang === 'fr' ? f : e), stop = m => { console.error(m); process.exit(2); };
if (!targets.length || Number.isNaN(min)) stop('Utilisation : node cli.js <fichiers ou dossiers> [--en | --ar] [--min 70] [--fix]');
const walk = p => (fs.statSync(p).isDirectory() ? fs.readdirSync(p).filter(n => n !== 'node_modules' && !n.startsWith('.')).flatMap(n => walk(path.join(p, n))).filter(f => /\.ya?ml$/.test(f)) : [p]);
let files; try { files = targets.flatMap(walk); } catch (e) { stop(e.message); }
let checked = 0, bad = false;
const all = [];
for (const file of files) {
  let docs; try { docs = yaml.loadAll(octal(fs.readFileSync(file, 'utf8'))); } catch (e) { stop(`${file} : ${say('fichier illisible', 'cannot read file')} : ${e.message}`); }
  // --fix affiche le fichier corrigé, sans modifier l'original.
  if (fix) { if (files.length > 1) stop(say('--fix accepte un seul fichier.', '--fix takes a single file.')); process.stdout.write(autofix(docs).filter(Boolean).map(d => yaml.dump(d, { noRefs: true, lineWidth: -1 })).join('---\n')); process.exit(0); }
  all.push(...docs);
  const r = analyze(docs); if (r.score === null) continue;
  checked++; bad = bad || r.score < min;
  console.log(`${file} : ${r.score}/100`);
  for (const f of prioritize(r.findings, attackPaths(docs))) console.log(`  [${f.rule.level}] ${f.rule.name[lang]} (${f.where.join(' ; ')})\n    ${f.rule.why[lang]}`);
}
if (!checked) stop(say('Aucun objet à vérifier trouvé.', 'Nothing to check found.'));
// Tous les fichiers ensemble : un chemin d'attaque passe souvent par plusieurs fichiers.
for (const a of attackPaths(all)) console.log(`\n${say('Scénario possible pour', 'Possible attack on')} ${a.app}\n  ${a.steps.map(x => x[lang]).join('\n  > ')}`);
process.exit(bad ? 1 : 0);
