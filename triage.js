// Trivy dit quelles failles existent. Ce fichier dit par lesquelles commencer.
// Il relie chaque image scannée à l'application qui l'utilise, puis regarde :
// 1. l'application est-elle joignable de l'extérieur ?  2. que peut atteindre le pirate ensuite ?
const { exposure } = require('./rules.js');
const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 }, IMPACT = { cluster: 0, node: 1, data: 2 };
const grave = s => s === 'CRITICAL' || s === 'HIGH';
const worst = xs => xs.reduce((a, b) => (RANK[b] < RANK[a] ? b : a), 'UNKNOWN');
const compare = (a, b) => {
  const x = String(a).split(/[^0-9A-Za-z]+/), y = String(b).split(/[^0-9A-Za-z]+/);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || '').localeCompare(y[i] || '', 'en', { numeric: true }); if (d) return d; }
  return 0;
};

// « nginx », « docker.io/library/nginx:latest » : la même image écrite de deux façons.
function names(image) {
  const [ref, digest] = String(image).split('@'), parts = ref.split('/');
  if (parts.length === 1 || !(/[.:]/.test(parts[0]) || parts[0] === 'localhost')) parts.unshift('docker.io');
  if (parts[0] === 'index.docker.io') parts[0] = 'docker.io';
  if (parts[0] === 'docker.io' && parts.length === 2) parts.splice(1, 0, 'library');
  const full = parts.join('/'), tag = /:[^/:]+$/.test(full), repo = full.replace(/:[^/:]+$/, '');
  // Avec une empreinte (sha256), seule l'empreinte identifie l'image.
  return digest ? [`${repo}@${digest}`] : [tag ? full : `${full}:latest`];
}

const isReport = d => !!d && typeof d === 'object' && Array.isArray(d.Results || []) && typeof d.ArtifactName === 'string' && d.ArtifactType === 'container_image';

// Une faille peut être corrigée dans plusieurs branches (« 6.0.3.1, 5.2.4.3 ») : on prend la plus proche de la version installée.
function target(v) {
  const all = String(v.FixedVersion || '').split(',').map(x => x.trim()).filter(x => x && !x.startsWith('<')).map(x => x.replace(/^[>=~^\s]+/, ''));
  return all.filter(x => compare(x, v.InstalledVersion || '') > 0).sort(compare)[0] || all.sort(compare).pop() || '';
}

function triage(docs, reports) {
  const apps = exposure(docs), used = new Set(), actions = [], waiting = [], unknown = [];
  let total = 0;
  for (const r of reports) {
    const m = r.Metadata || {}, known = new Set([r.ArtifactName, ...(m.RepoTags || []), ...(m.RepoDigests || [])].flatMap(names));
    const where = apps.filter(a => a.images.some(i => names(i).some(n => known.has(n))));
    where.forEach(a => a.images.forEach(i => { if (names(i).some(n => known.has(n))) used.add(i); }));
    if (!where.length) { unknown.push(r.ArtifactName); continue; }
    const context = { exposed: where.some(a => a.exposed), impact: where.filter(a => a.exposed || !where.some(b => b.exposed)).map(a => a.impact).filter(Boolean).sort((a, b) => IMPACT[a] - IMPACT[b])[0] || null };
    const base = { image: r.ArtifactName, apps: where.map(a => a.app), door: (where.find(a => a.door) || {}).door || null, ...context };
    const groups = new Map(), seen = new Set(), none = [];
    for (const res of r.Results || []) for (const v of res.Vulnerabilities || []) {
      const key = [v.VulnerabilityID, v.PkgName, v.InstalledVersion, v.PkgPath || res.Target].join('|');
      if (seen.has(key)) continue;
      seen.add(key); total++;
      if (!v.FixedVersion) { none.push(v); continue; }
      // Les paquets du système se corrigent tous ensemble, en reconstruisant l'image. Les bibliothèques, une par une.
      const os = res.Class === 'os-pkgs', g = os ? 'os' : v.PkgName;
      if (!groups.has(g)) groups.set(g, { type: os ? 'image' : 'library', name: g, list: [] });
      groups.get(g).list.push(v);
    }
    for (const g of groups.values()) {
      const severity = worst(g.list.map(v => v.Severity)), ids = [...new Set([...g.list].sort((a, b) => (RANK[a.Severity] ?? 4) - (RANK[b.Severity] ?? 4)).map(v => v.VulnerabilityID))];
      actions.push({
        when: !grave(severity) ? 'later' : context.exposed ? 'now' : 'next', type: g.type,
        ...(g.type === 'library' ? { package: g.name, from: [...new Set(g.list.map(v => v.InstalledVersion))], to: g.list.map(target).sort(compare).pop() } : { packages: [...new Set(g.list.map(v => v.PkgName))] }),
        severity, fixes: g.list.length, ids, ...base });
    }
    if (none.length) waiting.push({ ...base, count: none.length, grave: none.filter(v => grave(v.Severity)).length, ids: [...new Set(none.filter(v => grave(v.Severity)).map(v => v.VulnerabilityID))] });
  }
  const order = { now: 0, next: 1, later: 2 };
  actions.sort((a, b) => order[a.when] - order[b.when] || (IMPACT[a.impact] ?? 3) - (IMPACT[b.impact] ?? 3) || RANK[a.severity] - RANK[b.severity] || b.fixes - a.fixes);
  return { total, actions, waiting, unknown, missing: [...new Set(apps.flatMap(a => a.images))].filter(i => !used.has(i)) };
}
module.exports = { triage, isReport, names, target };
