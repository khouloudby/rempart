// Moteur de Rempart : les règles de sécurité pour les fichiers Kubernetes.
// Le même fichier sert au site (navigateur), à la commande (cli.js) et aux tests.
//
// Une règle contient : id, level, name, why (risque), fix (extrait à copier)
// et check(container, pod, object) qui renvoie true quand il y a un problème.
// Une règle "scope: 'pod'" est vérifiée une seule fois par application.
// Une règle avec "kinds" s'applique à d'autres objets (ConfigMap, Ingress...) : check(object).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Rempart = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const WEIGHT = { critical: 20, high: 12, medium: 7, low: 3 };
  const SECRET = /(pass(word|wd)?|secret|token|api_?key|private_?key|credential)/i;
  const NOT_SECRET = /(_FILE|_PATH|_NAME|_URL|_TTL|_EXPIRY|_EXPIRATION)$/i;
  const sec = c => c.securityContext || {};
  const list = x => (Array.isArray(x) ? x.filter(Boolean) : []);
  // Réglages acceptés par le niveau « baseline » des Pod Security Standards de Kubernetes.
  const SAFE_SYSCTLS = ['kernel.shm_rmid_forced', 'net.ipv4.ip_local_port_range', 'net.ipv4.ip_unprivileged_port_start', 'net.ipv4.tcp_syncookies', 'net.ipv4.ping_group_range', 'net.ipv4.ip_local_reserved_ports', 'net.ipv4.tcp_keepalive_time', 'net.ipv4.tcp_fin_timeout', 'net.ipv4.tcp_keepalive_intvl', 'net.ipv4.tcp_keepalive_probes'];
  const DANGEROUS = ['ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_READ_SEARCH', 'BPF', 'SYS_RAWIO'];
  const cap = x => String(x).toUpperCase().replace(/^CAP_/, '');
  const looksSecret = (name, value) => SECRET.test(name || '') && !NOT_SECRET.test(name || '') &&
    value !== undefined && value !== null && String(value) !== '' && !/^\$\(.+\)$/.test(String(value));
  const any = (xs, wanted) => list(xs).some(x => x === '*' || wanted.includes(x));
  // Un rôle limité à un autre groupe (ex. custom.metrics.k8s.io) ne touche ni aux pods ni aux secrets.
  const core = x => (Array.isArray(x.apiGroups) ? x.apiGroups : []).some(g => g === '' || g === '*');
  const group = (x, ...names) => (Array.isArray(x.apiGroups) ? x.apiGroups : []).some(g => g === '*' || names.includes(g));
  const CHANGE = ['create', 'update', 'patch'];
  // Un rôle qui peut modifier toutes les ressources est signalé une seule fois, par rbac-wildcard.
  const everything = x => core(x) && list(x.resources).includes('*') && any(x.verbs, CHANGE);
  const allows = (o, resources, verbs) => list(o.rules).some(x => core(x) && !everything(x) && any(x.resources, resources) && any(x.verbs, verbs));
  // Le réglage du conteneur passe avant celui du pod.
  const setting = (c, pod, key) => (sec(c)[key] !== undefined ? sec(c)[key] : sec(pod)[key]);

  const RULES = [
    // === MA RÈGLE : à écrire sous cette ligne ===

    { id: 'privileged', level: 'critical',
      name: { fr: 'Conteneur privilégié', en: 'Privileged container' },
      why: { fr: 'Le conteneur a presque tous les droits sur la machine. Un pirate qui entre dans l’application peut contrôler le serveur.', en: 'The container has almost full rights on the machine. An attacker who gets into the app can control the server.' },
      fix: 'securityContext:\n  privileged: false',
      check: c => sec(c).privileged === true },
    { id: 'host-namespaces', level: 'critical', scope: 'pod',
      name: { fr: 'Accès direct à la machine', en: 'Direct access to the machine' },
      why: { fr: 'L’application partage le réseau ou les processus du serveur. Elle peut voir ce que font les autres programmes.', en: 'The app shares the server’s network or processes. It can see what other programs are doing.' },
      fix: 'spec:\n  hostNetwork: false\n  hostPID: false\n  hostIPC: false',
      check: (_, pod) => pod.hostNetwork === true || pod.hostPID === true || pod.hostIPC === true },
    { id: 'plain-secret', level: 'critical',
      name: { fr: 'Mot de passe écrit dans le fichier', en: 'Password written in the file' },
      why: { fr: 'Toute personne qui lit ce fichier connaît le mot de passe. S’il arrive sur GitHub, il faut le changer.', en: 'Anyone who reads this file knows the password. If it reaches GitHub, it must be changed.' },
      fix: 'env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: my-secret\n        key: password',
      check: c => list(c.env).some(e => looksSecret(e.name, e.value)) },
    { id: 'secret-args', level: 'critical',
      name: { fr: 'Mot de passe dans la commande', en: 'Password in the command' },
      why: { fr: 'Le mot de passe est visible dans ce fichier et dans la liste des programmes en cours.', en: 'The password is visible in this file and in the list of running programs.' },
      fix: 'args: ["--password=$(DB_PASSWORD)"]\nenv:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: my-secret\n        key: password',
      check: c => [...list(c.command), ...list(c.args)].some(a => { const m = /^--?([\w-]+)=(.+)$/.exec(String(a)); return !!m && looksSecret(m[1].replace(/-/g, '_'), m[2]); }) },
    { id: 'runtime-socket', level: 'critical', scope: 'pod',
      name: { fr: 'Contrôle du moteur de conteneurs', en: 'Control of the container engine' },
      why: { fr: 'Avec ce fichier du serveur, l’application peut lancer d’autres conteneurs et prendre la machine.', en: 'With this server file, the app can start other containers and take over the machine.' },
      fix: '# Remove the volume that uses this path\n# /var/run/docker.sock',
      check: (_, pod) => list(pod.volumes).some(v => /(docker|containerd|crio)\.sock$/.test((v.hostPath || {}).path || '')) },
    { id: 'rbac-wildcard', level: 'critical', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui peut tout modifier', en: 'Role that can change everything' },
      why: { fr: 'Celui qui reçoit ce rôle peut agir sur toutes les ressources, y compris les secrets et les droits.', en: 'Whoever gets this role can act on every resource, including secrets and rights.' },
      fix: 'rules:\n  - apiGroups: [""]\n    resources: ["configmaps"]\n    verbs: ["get", "list"]',
      check: o => list(o.rules).some(everything) },
    { id: 'cluster-admin', level: 'critical', kinds: ['RoleBinding', 'ClusterRoleBinding'],
      name: { fr: 'Droits d’administrateur du cluster', en: 'Cluster administrator rights' },
      why: { fr: 'Le compte reçoit le rôle le plus puissant de Kubernetes. S’il est volé, tout est perdu.', en: 'The account gets the most powerful Kubernetes role. If it is stolen, everything is lost.' },
      fix: 'roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: read-only',
      check: o => (o.roleRef || {}).name === 'cluster-admin' },
    { id: 'rbac-escalate', level: 'critical', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui peut augmenter ses droits', en: 'Role that can raise its own rights' },
      why: { fr: 'Ce rôle peut se donner plus de droits ou agir à la place d’un autre compte.', en: 'This role can give itself more rights or act as another account.' },
      fix: '# Remove the "escalate", "bind" and "impersonate" verbs\nverbs: ["get", "list"]',
      check: o => list(o.rules).some(x => list(x.verbs).some(v => ['escalate', 'bind', 'impersonate'].includes(v))) },
    { id: 'anonymous-binding', level: 'critical', kinds: ['RoleBinding', 'ClusterRoleBinding'],
      name: { fr: 'Droits donnés sans mot de passe', en: 'Rights given without a password' },
      why: { fr: 'Une personne qui n’est pas connectée reçoit des droits dans le cluster.', en: 'Someone who is not logged in receives rights in the cluster.' },
      fix: 'subjects:\n  - kind: ServiceAccount\n    name: my-app\n    namespace: my-namespace',
      check: o => list(o.subjects).some(x => ['system:anonymous', 'system:unauthenticated'].includes(x.name)) },
    { id: 'broad-binding', level: 'critical', kinds: ['RoleBinding', 'ClusterRoleBinding'],
      name: { fr: 'Droits donnés à un groupe trop large', en: 'Rights given to a group that is too wide' },
      why: { fr: 'Tous les comptes connectés, ou le groupe des administrateurs, reçoivent ces droits.', en: 'Every logged-in account, or the administrators group, receives these rights.' },
      fix: 'subjects:\n  - kind: ServiceAccount\n    name: my-app\n    namespace: my-namespace',
      check: o => list(o.subjects).some(x => ['system:authenticated', 'system:serviceaccounts', 'system:masters'].includes(x.name)) },
    { id: 'rbac-webhooks', level: 'critical', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui modifie les contrôles du cluster', en: 'Role that changes cluster checks' },
      why: { fr: 'Ce rôle peut lire ou modifier tout ce qui est envoyé au cluster, y compris les secrets.', en: 'This role can read or change everything sent to the cluster, secrets included.' },
      fix: 'rules:\n  - apiGroups: ["admissionregistration.k8s.io"]\n    resources: ["validatingwebhookconfigurations"]\n    verbs: ["get", "list"]',
      check: o => list(o.rules).some(x => !everything(x) && group(x, 'admissionregistration.k8s.io') && any(x.resources, ['mutatingwebhookconfigurations', 'validatingwebhookconfigurations']) && any(x.verbs, CHANGE)) },
    { id: 'rbac-bindings', level: 'high', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui distribue des droits', en: 'Role that hands out rights' },
      why: { fr: 'Ce rôle peut donner ses propres droits à un autre compte, et cacher un accès.', en: 'This role can give its own rights to another account, and hide an access.' },
      fix: 'rules:\n  - apiGroups: ["rbac.authorization.k8s.io"]\n    resources: ["rolebindings"]\n    verbs: ["get", "list"]',
      check: o => list(o.rules).some(x => !everything(x) && group(x, 'rbac.authorization.k8s.io') && any(x.resources, ['rolebindings', 'clusterrolebindings']) && any(x.verbs, CHANGE)) },
    { id: 'rbac-nodes', level: 'high', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui parle directement aux serveurs', en: 'Role that talks directly to servers' },
      why: { fr: 'Ce rôle peut lancer des commandes dans les applications sans passer par les contrôles habituels.', en: 'This role can run commands in apps without going through the usual checks.' },
      fix: '# Remove "nodes/proxy" from the list\nresources: ["nodes"]\nverbs: ["get", "list"]',
      check: o => allows(o, ['nodes/proxy'], ['get', 'create']) },
    { id: 'rbac-secrets', level: 'high', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui lit les secrets', en: 'Role that reads secrets' },
      why: { fr: 'Celui qui vole ce compte lit tous les mots de passe à sa portée.', en: 'Whoever steals this account can read every password within reach.' },
      fix: 'rules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    resourceNames: ["my-secret"]\n    verbs: ["get"]',
      check: o => list(o.rules).some(x => core(x) && !everything(x) && !list(x.resourceNames).length && any(x.resources, ['secrets']) && any(x.verbs, ['get', 'list', 'watch'])) },
    { id: 'rbac-exec', level: 'high', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui entre dans les conteneurs', en: 'Role that enters containers' },
      why: { fr: 'Ce rôle peut ouvrir un terminal dans les applications et y lancer des commandes.', en: 'This role can open a terminal inside apps and run commands there.' },
      fix: '# Remove "pods/exec" from the list\nresources: ["pods"]\nverbs: ["get", "list"]',
      check: o => allows(o, ['pods/exec'], ['create', 'get']) },
    { id: 'secret-in-file', level: 'high', kinds: ['Secret'],
      name: { fr: 'Secret enregistré dans le fichier', en: 'Secret saved in the file' },
      why: { fr: 'Un Secret Kubernetes est seulement encodé, pas chiffré. Dans Git, tout le monde peut le lire.', en: 'A Kubernetes Secret is only encoded, not encrypted. In Git, anyone can read it.' },
      fix: '# Create it outside Git:\n# kubectl create secret generic my-secret --from-file=password\n# or use Sealed Secrets',
      check: o => [...Object.values(o.data || {}), ...Object.values(o.stringData || {})].some(v => v !== null && String(v) !== '') },
    { id: 'external-ip', level: 'high', kinds: ['Service'],
      name: { fr: 'Adresse externe imposée', en: 'Forced external address' },
      why: { fr: 'Ce réglage peut détourner le trafic destiné à une autre machine.', en: 'This setting can hijack traffic meant for another machine.' },
      fix: '# Remove externalIPs and use an Ingress\nspec:\n  type: ClusterIP',
      check: o => list((o.spec || {}).externalIPs).length > 0 },
    { id: 'configmap-secret', level: 'high', kinds: ['ConfigMap'],
      name: { fr: 'Mot de passe dans une ConfigMap', en: 'Password in a ConfigMap' },
      why: { fr: 'Une ConfigMap n’est pas faite pour les secrets. Beaucoup de comptes peuvent la lire.', en: 'A ConfigMap is not made for secrets. Many accounts can read it.' },
      fix: '# Create a Secret outside Git:\n# kubectl create secret generic my-secret --from-file=password',
      check: o => Object.entries(o.data || {}).some(([k, v]) => looksSecret(k, v)) },
    { id: 'dangerous-capabilities', level: 'high',
      name: { fr: 'Droits Linux dangereux ajoutés', en: 'Dangerous Linux rights added' },
      why: { fr: 'Ces droits permettent de modifier le système ou le réseau, et parfois de sortir du conteneur.', en: 'These rights allow changing the system or network, and sometimes escaping the container.' },
      fix: 'securityContext:\n  capabilities:\n    drop: ["ALL"]',
      check: c => list((sec(c).capabilities || {}).add).some(x => DANGEROUS.includes(cap(x))) },
    { id: 'host-path', level: 'high', scope: 'pod',
      name: { fr: 'Dossier du serveur ouvert à l’application', en: 'Server folder open to the app' },
      why: { fr: 'L’application peut lire ou modifier des fichiers du serveur lui-même.', en: 'The app can read or change files on the server itself.' },
      fix: 'volumes:\n  - name: data\n    persistentVolumeClaim:\n      claimName: my-data',
      check: (_, pod) => list(pod.volumes).some(v => v.hostPath) },
    { id: 'run-as-root', level: 'high',
      name: { fr: 'L’application peut tourner en administrateur', en: 'The app may run as administrator' },
      why: { fr: 'En administrateur (root), une petite faille devient beaucoup plus grave.', en: 'As administrator (root), a small flaw becomes much more serious.' },
      fix: 'securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001',
      check: (c, pod) => { const u = setting(c, pod, 'runAsUser'); return u === 0 || !(setting(c, pod, 'runAsNonRoot') === true || u > 0); } },
    { id: 'privilege-escalation', level: 'medium',
      name: { fr: 'L’application peut gagner des droits', en: 'The app can gain extra rights' },
      why: { fr: 'Un programme du conteneur peut obtenir plus de droits que prévu.', en: 'A program in the container can obtain more rights than intended.' },
      fix: 'securityContext:\n  allowPrivilegeEscalation: false',
      check: c => sec(c).allowPrivilegeEscalation !== false },
    { id: 'capabilities', level: 'medium',
      name: { fr: 'Droits Linux inutiles conservés', en: 'Unneeded Linux rights kept' },
      why: { fr: 'Le conteneur garde des droits système dont il n’a sûrement pas besoin.', en: 'The container keeps system rights it probably does not need.' },
      fix: 'securityContext:\n  capabilities:\n    drop: ["ALL"]',
      check: c => !list((sec(c).capabilities || {}).drop).some(x => cap(x) === 'ALL') },
    { id: 'image-tag', level: 'medium',
      name: { fr: 'Version de l’image imprécise', en: 'Vague image version' },
      why: { fr: 'Avec « latest » ou sans version, vous ne savez pas quel code tourne vraiment, et le retour arrière est difficile.', en: 'With “latest” or no version, you do not know which code is really running, and rolling back is hard.' },
      fix: 'image: my-app:1.4.2',
      check: c => { if (!c.image) return false; const i = String(c.image); if (i.includes('@sha256:')) return false; const last = i.split('/').pop(); return !last.includes(':') || last.endsWith(':latest'); } },
    { id: 'limits', level: 'medium',
      name: { fr: 'Pas de limite de mémoire', en: 'No memory limit' },
      why: { fr: 'Une application en panne ou attaquée peut prendre toute la mémoire et bloquer les autres.', en: 'A broken or attacked app can take all the memory and block the others.' },
      fix: 'resources:\n  requests:\n    cpu: 100m\n    memory: 128Mi\n  limits:\n    memory: 256Mi',
      check: c => !(((c.resources || {}).limits || {}).memory) },
    { id: 'host-port', level: 'medium',
      name: { fr: 'Port ouvert sur la machine', en: 'Port open on the machine' },
      why: { fr: 'L’application est joignable directement sur le serveur, sans passer par un Service.', en: 'The app can be reached directly on the server, without going through a Service.' },
      fix: 'ports:\n  - containerPort: 8080',
      check: c => list(c.ports).some(x => x.hostPort) },
    { id: 'shared-processes', level: 'medium', scope: 'pod',
      name: { fr: 'Processus partagés entre conteneurs', en: 'Processes shared between containers' },
      why: { fr: 'Un conteneur piraté peut voir et arrêter les programmes des autres.', en: 'A hacked container can see and stop the programs of the others.' },
      fix: 'spec:\n  shareProcessNamespace: false',
      check: (_, pod) => pod.shareProcessNamespace === true },
    { id: 'rbac-workloads', level: 'medium', kinds: ['Role', 'ClusterRole'],
      name: { fr: 'Rôle qui lance des applications', en: 'Role that starts apps' },
      why: { fr: 'Celui qui lance une application peut lui donner les secrets et les comptes du même espace.', en: 'Whoever starts an app can give it the secrets and accounts of the same namespace.' },
      fix: 'rules:\n  - apiGroups: ["apps"]\n    resources: ["deployments"]\n    verbs: ["get", "list"]',
      check: o => list(o.rules).some(x => !everything(x) && any(x.verbs, CHANGE) && ((core(x) && any(x.resources, ['pods'])) || (group(x, 'apps', 'batch') && any(x.resources, ['deployments', 'daemonsets', 'statefulsets', 'replicasets', 'jobs', 'cronjobs'])))) },
    { id: 'sysctls', level: 'medium', scope: 'pod',
      name: { fr: 'Réglages du système risqués', en: 'Risky system settings' },
      why: { fr: 'Ces réglages du noyau peuvent gêner les autres applications du même serveur.', en: 'These kernel settings can disturb other apps on the same server.' },
      fix: '# Remove the unsafe entries\nsecurityContext:\n  sysctls: []',
      check: (_, pod) => list(sec(pod).sysctls).some(x => !SAFE_SYSCTLS.includes(x.name)) },
    { id: 'proc-mount', level: 'medium',
      name: { fr: 'Informations du système visibles', en: 'System information visible' },
      why: { fr: 'Le conteneur voit des parties du système que Kubernetes cache normalement.', en: 'The container sees parts of the system that Kubernetes normally hides.' },
      fix: 'securityContext:\n  procMount: Default',
      check: c => sec(c).procMount === 'Unmasked' },
    { id: 'default-account', level: 'medium', kinds: ['RoleBinding', 'ClusterRoleBinding'],
      name: { fr: 'Droits donnés au compte par défaut', en: 'Rights given to the default account' },
      why: { fr: 'Toutes les applications sans compte précis dans cet espace reçoivent ces droits.', en: 'Every app without its own account in this namespace receives these rights.' },
      fix: 'subjects:\n  - kind: ServiceAccount\n    name: my-app\n    namespace: my-namespace',
      check: o => list(o.subjects).some(x => x.kind === 'ServiceAccount' && x.name === 'default') },
    { id: 'ingress-tls', level: 'medium', kinds: ['Ingress'],
      name: { fr: 'Site sans HTTPS', en: 'Site without HTTPS' },
      why: { fr: 'Les mots de passe des visiteurs peuvent être lus pendant leur trajet sur le réseau.', en: 'Visitors’ passwords can be read while they travel over the network.' },
      fix: 'spec:\n  tls:\n    - hosts: ["my-site.example"]\n      secretName: my-site-tls',
      check: o => !list((o.spec || {}).tls).length },
    { id: 'read-only', level: 'low',
      name: { fr: 'Fichiers du conteneur modifiables', en: 'Container files can be changed' },
      why: { fr: 'Un pirate peut y déposer ses propres programmes. Si l’application doit écrire, donnez-lui un dossier temporaire.', en: 'An attacker can drop their own programs there. If the app must write, give it a temporary folder.' },
      fix: 'securityContext:\n  readOnlyRootFilesystem: true',
      check: c => sec(c).readOnlyRootFilesystem !== true },
    { id: 'requests', level: 'low',
      name: { fr: 'Besoins non indiqués', en: 'Needs not stated' },
      why: { fr: 'Kubernetes ne sait pas combien de mémoire et de processeur réserver. Il peut trop remplir une machine.', en: 'Kubernetes does not know how much memory and CPU to reserve. It may overfill a machine.' },
      fix: 'resources:\n  requests:\n    cpu: 100m\n    memory: 128Mi',
      check: c => { const q = (c.resources || {}).requests || {}, l = (c.resources || {}).limits || {}; return !((q.cpu || l.cpu) && (q.memory || l.memory)); } },
    { id: 'service-token', level: 'low', scope: 'pod',
      name: { fr: 'Clé du cluster donnée sans raison', en: 'Cluster key given for no reason' },
      why: { fr: 'L’application reçoit une clé pour parler à Kubernetes. La plupart n’en ont pas besoin.', en: 'The app receives a key to talk to Kubernetes. Most apps do not need it.' },
      fix: 'spec:\n  automountServiceAccountToken: false',
      check: (_, pod) => pod.automountServiceAccountToken !== false },
    { id: 'probes', level: 'low',
      name: { fr: 'Pas de test de bonne santé', en: 'No health check' },
      why: { fr: 'Kubernetes ne sait pas si l’application est prête. Il peut lui envoyer des visiteurs trop tôt.', en: 'Kubernetes cannot tell whether the app is ready. It may send visitors too early.' },
      fix: 'readinessProbe:\n  httpGet:\n    path: /health\n    port: 8080',
      check: (c, _, o) => !c._init && !['Job', 'CronJob'].includes(o.kind) && !c.readinessProbe },
  ];

  // Textes en arabe : [nom, risque]. Une règle sans texte arabe s'affiche en français.
  const AR = {
    'broad-binding': ['صلاحيات لمجموعة واسعة جدًا', 'تحصل كل الحسابات المسجلة أو مجموعة المديرين على هذه الصلاحيات.'],
    'rbac-webhooks': ['دور يغيّر فحوص الكلاستر', 'يستطيع هذا الدور قراءة أو تعديل كل ما يُرسل إلى الكلاستر، ومنه الأسرار.'],
    'rbac-bindings': ['دور يوزع الصلاحيات', 'يستطيع هذا الدور منح صلاحياته لحساب آخر وإخفاء طريق للدخول.'],
    'rbac-nodes': ['دور يتصل بالخوادم مباشرة', 'يستطيع هذا الدور تنفيذ أوامر داخل التطبيقات دون المرور بالفحوص المعتادة.'],
    'rbac-workloads': ['دور يشغّل التطبيقات', 'من يشغّل تطبيقًا يستطيع أن يمنحه أسرار المساحة نفسها وحساباتها.'],
    'sysctls': ['إعدادات نظام خطرة', 'قد تزعج إعدادات النواة هذه التطبيقات الأخرى على الخادم نفسه.'],
    'privileged': ['حاوية بصلاحيات كاملة', 'تملك الحاوية كل الصلاحيات تقريبًا على الخادم. إذا اخترق أحد التطبيق فقد يتحكم في الخادم.'],
    'host-namespaces': ['وصول مباشر إلى الخادم', 'يشارك التطبيق شبكة الخادم أو برامجه، فيستطيع رؤية ما تفعله البرامج الأخرى.'],
    'plain-secret': ['كلمة مرور مكتوبة في الملف', 'كل من يقرأ هذا الملف يعرف كلمة المرور. إذا وصل الملف إلى GitHub فيجب تغييرها.'],
    'secret-args': ['كلمة مرور داخل الأمر', 'تظهر كلمة المرور في هذا الملف وفي قائمة البرامج التي تعمل.'],
    'runtime-socket': ['التحكم في محرك الحاويات', 'بهذا الملف من الخادم يستطيع التطبيق تشغيل حاويات أخرى والسيطرة على الخادم.'],
    'rbac-wildcard': ['دور يستطيع تعديل كل شيء', 'من يحصل على هذا الدور يستطيع التصرف في كل الموارد، ومنها الأسرار والصلاحيات.'],
    'cluster-admin': ['صلاحيات مدير الكلاستر', 'يحصل الحساب على أقوى دور في Kubernetes. إذا سُرق الحساب ضاع كل شيء.'],
    'rbac-escalate': ['دور يستطيع زيادة صلاحياته', 'يستطيع هذا الدور أن يمنح نفسه صلاحيات أكثر أو أن يتصرف باسم حساب آخر.'],
    'anonymous-binding': ['صلاحيات بدون كلمة مرور', 'شخص لم يسجل الدخول يحصل على صلاحيات داخل الكلاستر.'],
    'rbac-secrets': ['دور يقرأ الأسرار', 'من يسرق هذا الحساب يقرأ كل كلمات المرور التي يصل إليها.'],
    'rbac-exec': ['دور يدخل إلى الحاويات', 'يستطيع هذا الدور فتح نافذة أوامر داخل التطبيقات وتنفيذ الأوامر فيها.'],
    'secret-in-file': ['سر محفوظ في الملف', 'السر في Kubernetes مرمّز فقط وليس مشفّرًا. في Git يستطيع كل من يصل إليه قراءته.'],
    'external-ip': ['عنوان خارجي مفروض', 'قد يحوّل هذا الإعداد البيانات الموجهة إلى جهاز آخر.'],
    'configmap-secret': ['كلمة مرور في ConfigMap', 'لم تُصمم ConfigMap لحفظ الأسرار، وتستطيع حسابات كثيرة قراءتها.'],
    'dangerous-capabilities': ['صلاحيات Linux خطيرة مضافة', 'تسمح هذه الصلاحيات بتعديل النظام أو الشبكة، وأحيانًا بالخروج من الحاوية.'],
    'host-path': ['مجلد من الخادم مفتوح للتطبيق', 'يستطيع التطبيق قراءة ملفات الخادم نفسه أو تعديلها.'],
    'run-as-root': ['قد يعمل التطبيق بصلاحيات المدير', 'مع صلاحيات المدير (root) تصبح الثغرة الصغيرة أخطر بكثير.'],
    'privilege-escalation': ['يستطيع التطبيق كسب صلاحيات', 'قد يحصل برنامج داخل الحاوية على صلاحيات أكثر من المطلوب.'],
    'capabilities': ['صلاحيات Linux غير ضرورية', 'تحتفظ الحاوية بصلاحيات لا تحتاج إليها غالبًا.'],
    'image-tag': ['إصدار الصورة غير محدد', 'مع «latest» أو بدون إصدار لا تعرف أي نسخة تعمل فعلًا، ويصعب الرجوع إلى النسخة السابقة.'],
    'limits': ['لا يوجد حد للذاكرة', 'قد يستهلك تطبيق معطل أو مخترق كل الذاكرة ويوقف التطبيقات الأخرى.'],
    'host-port': ['منفذ مفتوح على الخادم', 'يمكن الوصول إلى التطبيق مباشرة على الخادم دون المرور عبر Service.'],
    'shared-processes': ['برامج مشتركة بين الحاويات', 'تستطيع حاوية مخترقة رؤية برامج الحاويات الأخرى وإيقافها.'],
    'proc-mount': ['معلومات النظام ظاهرة', 'ترى الحاوية أجزاء من النظام يخفيها Kubernetes عادة.'],
    'default-account': ['صلاحيات للحساب الافتراضي', 'كل تطبيق ليس له حساب خاص في هذه المساحة يحصل على هذه الصلاحيات.'],
    'ingress-tls': ['موقع بدون HTTPS', 'يمكن قراءة كلمات مرور الزوار أثناء انتقالها عبر الشبكة.'],
    'read-only': ['ملفات الحاوية قابلة للتعديل', 'يستطيع المخترق وضع برامجه فيها. إذا احتاج التطبيق إلى الكتابة فامنحه مجلدًا مؤقتًا.'],
    'requests': ['الاحتياجات غير محددة', 'لا يعرف Kubernetes كم يحجز من الذاكرة والمعالج، وقد يحمّل الخادم أكثر من طاقته.'],
    'service-token': ['مفتاح الكلاستر معطى بلا سبب', 'يحصل التطبيق على مفتاح للتواصل مع Kubernetes، ومعظم التطبيقات لا تحتاج إليه.'],
    'probes': ['لا يوجد فحص لسلامة التطبيق', 'لا يعرف Kubernetes هل التطبيق جاهز، وقد يرسل إليه الزوار مبكرًا.'],
  };
  for (const x of RULES) { const t = AR[x.id]; x.name.ar = x.name.ar || (t ? t[0] : x.name.fr); x.why.ar = x.why.ar || (t ? t[1] : x.why.fr); }

  // Les corrections sont écrites en anglais. Seuls leurs commentaires sont traduits.
  const COMMENTS = {
    '# Remove "nodes/proxy" from the list': { fr: '# Retirez "nodes/proxy" de la liste', ar: '# احذف "nodes/proxy" من القائمة' },
    '# Remove the unsafe entries': { fr: '# Retirez les réglages risqués', ar: '# احذف الإعدادات الخطرة' },
    '# Remove the volume that uses this path': { fr: '# Supprimez le volume qui utilise ce chemin', ar: '# احذف وحدة التخزين التي تستعمل هذا المسار' },
    '# Remove the "escalate", "bind" and "impersonate" verbs': { fr: '# Retirez les actions "escalate", "bind" et "impersonate"', ar: '# احذف الأفعال "escalate" و"bind" و"impersonate"' },
    '# Remove "pods/exec" from the list': { fr: '# Retirez "pods/exec" de la liste', ar: '# احذف "pods/exec" من القائمة' },
    '# Create it outside Git:': { fr: '# Créez-le hors de Git :', ar: '# أنشئه خارج Git:' },
    '# or use Sealed Secrets': { fr: '# ou utilisez Sealed Secrets', ar: '# أو استعمل Sealed Secrets' },
    '# Remove externalIPs and use an Ingress': { fr: '# Supprimez externalIPs et utilisez un Ingress', ar: '# احذف externalIPs واستعمل Ingress' },
    '# Create a Secret outside Git:': { fr: '# Créez un Secret hors de Git :', ar: '# أنشئ Secret خارج Git:' },
  };
  const localFix = (rule, lang) => rule.fix.split('\n').map(l => (COMMENTS[l] || {})[lang] || l).join('\n');

  function podSpec(o) {
    const s = o.spec || {};
    if (o.kind === 'Pod') return s;
    if (o.kind === 'CronJob') return (((s.jobTemplate || {}).spec || {}).template || {}).spec;
    if (['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'ReplicationController', 'Job'].includes(o.kind)) return (s.template || {}).spec;
    return null;
  }

  const flatten = docs => docs.filter(d => d && typeof d === 'object').flatMap(d => (/List$/.test(d.kind || '') && Array.isArray(d.items) ? d.items.filter(Boolean) : [d]));

  // docs : objets déjà lus depuis le YAML. Renvoie la note, les problèmes et les objets vérifiés.
  function analyze(docs) {
    const failed = new Map(), applies = new Set(), apps = [], ignored = [];
    // Exception acceptée : annotations rempart/ignore (liste de règles) et rempart/reason (obligatoire).
    const excused = (r, o) => { const a = (o.metadata || {}).annotations || {}; return !!String(a['rempart/reason'] || '').trim() && String(a['rempart/ignore'] || '').split(',').map(x => x.trim()).includes(r.id); };
    const add = (r, where, o, app) => { applies.add(r.id); if (where.length && excused(r, o)) ignored.push({ id: r.id, app, reason: String(o.metadata.annotations['rempart/reason']).trim() }); else if (where.length) failed.set(r.id, [...(failed.get(r.id) || []), ...where]); };
    for (const o of flatten(docs)) {
      const app = `${o.kind} ${(o.metadata || {}).name || '?'}`, pod = podSpec(o);
      const other = RULES.filter(r => r.kinds && r.kinds.includes(o.kind));
      if (other.length) apps.push(app);
      for (const r of other) add(r, r.check(o) ? [app] : [], o, app);
      if (!pod || typeof pod !== 'object') continue;
      apps.push(app);
      const containers = [...list(pod.containers), ...list(pod.initContainers).map(c => ({ ...c, _init: true }))];
      for (const r of RULES.filter(x => !x.kinds)) add(r, r.scope === 'pod' ? (r.check({}, pod, o) ? [app] : [])
        : containers.filter(c => r.check(c, pod, o)).map(c => `${app}, ${c.name || '?'}`), o, app);
    }
    // Seules les règles qui concernent ce fichier comptent dans la note.
    const total = RULES.filter(r => applies.has(r.id)).reduce((s, r) => s + WEIGHT[r.level], 0);
    const findings = RULES.filter(r => failed.has(r.id)).map(r => ({ rule: r, where: failed.get(r.id) }));
    let score = apps.length ? Math.round(100 * (1 - findings.reduce((s, f) => s + WEIGHT[f.rule.level], 0) / total)) : null;
    // Un seul problème critique suffit pour rester sous la moyenne.
    if (score !== null && findings.some(f => f.rule.level === 'critical')) score = Math.min(score, 49);
    return { score, findings, apps, applies: [...applies], ignored };
  }

  // Relie les objets du fichier pour raconter ce qu'un pirate pourrait faire, étape par étape.
  // "cut" est la règle à corriger pour couper le chemin à cette étape.
  // C'est un scénario possible : il suppose d'abord une faille dans l'application.
  const attackPaths = docs => exposure(docs).filter(p => p.impact);

  // Pour chaque application : ses images, sa porte d'entrée et ce qu'un pirate atteindrait. impact vaut null si rien n'aggrave la faille.
  function exposure(docs) {
    const objects = flatten(docs), ns = o => (o.metadata || {}).namespace || 'default', name = o => (o.metadata || {}).name || '?';
    const of = (...k) => objects.filter(o => k.includes(o.kind)), paths = [];
    for (const o of objects) {
      const pod = podSpec(o);
      if (!pod || typeof pod !== 'object') continue;
      const tpl = o.kind === 'Pod' ? o : o.kind === 'CronJob' ? (((o.spec || {}).jobTemplate || {}).spec || {}).template : (o.spec || {}).template;
      const labels = ((tpl || {}).metadata || {}).labels || {}, containers = list(pod.containers), steps = [];
      const services = of('Service').filter(v => { const q = Object.entries((v.spec || {}).selector || {}); return ns(v) === ns(o) && q.length && q.every(([k, x]) => labels[k] === x); });
      const names = services.map(name);
      const backends = i => [(i.spec || {}).defaultBackend, ...list((i.spec || {}).rules).flatMap(x => list((x.http || {}).paths).map(y => y.backend))].map(b => ((b || {}).service || {}).name);
      const ingress = of('Ingress').find(i => ns(i) === ns(o) && backends(i).some(b => names.includes(b)));
      // Gateway API et Traefik : deux autres façons d'ouvrir une application. Une route attachée à un Service reste interne.
      const route = of('HTTPRoute', 'GRPCRoute', 'TLSRoute', 'TCPRoute', 'IngressRoute', 'IngressRouteTCP').find(i => {
        const s = i.spec || {}, parents = list(s.parentRefs), rules = [...list(s.rules), ...list(s.routes)];
        if (parents.length && parents.every(x => x.kind === 'Service')) return false;
        return rules.some(x => [...list(x.backendRefs), ...list(x.services)].some(b => names.includes(b.name) && (b.namespace || ns(i)) === ns(o)));
      });
      const open = services.find(v => ['LoadBalancer', 'NodePort'].includes((v.spec || {}).type) || list((v.spec || {}).externalIPs).length);
      const door = ingress ? `Ingress ${name(ingress)}` : route ? `${route.kind} ${name(route)}` : open ? `Service ${name(open)}` : '';
      const direct = pod.hostNetwork === true || containers.some(c => list(c.ports).some(x => x.hostPort));
      if (door) steps.push({ fr: `Le pirate arrive par ${door}`, en: `The attacker comes in through ${door}`, ar: `يدخل المخترق عبر ${door}` });
      else if (direct) steps.push({ fr: 'Le pirate joint le port ouvert sur la machine', en: 'The attacker reaches the port open on the machine', ar: 'يصل المخترق إلى المنفذ المفتوح على الخادم', cut: pod.hostNetwork === true ? 'host-namespaces' : 'host-port' });
      steps.push({ fr: `Il utilise une faille dans ${name(o)}`, en: `They use a flaw in ${name(o)}`, ar: `يستغل ثغرة في ${name(o)}` });
      const start = steps.length, risky = id => containers.some(c => RULES.find(r => r.id === id).check(c, pod, o));
      if (risky('plain-secret') || risky('secret-args')) steps.push({ fr: 'Il lit un mot de passe écrit dans le fichier', en: 'They read a password written in the file', ar: 'يقرأ كلمة مرور مكتوبة في الملف', cut: risky('plain-secret') ? 'plain-secret' : 'secret-args' });
      let impact = steps.length > start ? 'data' : null;
      const socket = RULES.find(r => r.id === 'runtime-socket').check({}, pod, o);
      const wide = list(pod.volumes).some(v => ['/', '/etc', '/root', '/var', '/var/lib/kubelet'].includes(((v.hostPath || {}).path || '').replace(/(.)\/+$/, '$1')));
      const node = risky('privileged') ? 'privileged' : socket ? 'runtime-socket' : risky('dangerous-capabilities') ? 'dangerous-capabilities' : wide ? 'host-path' : null;
      if (node) { impact = 'node'; steps.push({ fr: 'Il sort du conteneur et contrôle le serveur', en: 'They escape the container and control the server', ar: 'يخرج من الحاوية ويتحكم في الخادم', cut: node }); }
      const account = pod.serviceAccountName || 'default', sa = of('ServiceAccount').find(a => name(a) === account && ns(a) === ns(o));
      const token = pod.automountServiceAccountToken !== undefined ? pod.automountServiceAccountToken !== false : !(sa && sa.automountServiceAccountToken === false);
      const full = b => { const f = b.roleRef || {}; return f.name === 'cluster-admin' || of('ClusterRole').some(x => name(x) === f.name && RULES.find(r => r.id === 'rbac-wildcard').check(x)); };
      const bind = token && of('ClusterRoleBinding').find(b => full(b) && list(b.subjects).some(x => x.kind === 'ServiceAccount' && x.name === account && (x.namespace || 'default') === ns(o)));
      if (bind) { impact = 'cluster'; steps.push({ fr: `Avec la clé du compte ${account}, il contrôle tout le cluster`, en: `With the key of the ${account} account, they control the whole cluster`, ar: `بمفتاح الحساب ${account} يتحكم في الكلاستر كله`, cut: bind.roleRef.name === 'cluster-admin' ? 'cluster-admin' : 'rbac-wildcard' }); }
      const images = [...new Set([...containers, ...list(pod.initContainers)].map(c => c.image).filter(Boolean))];
      paths.push({ app: `${o.kind} ${name(o)}`, exposed: !!door || direct, door, images, impact, steps });
    }
    const rank = { cluster: 0, node: 1, data: 2, null: 3 };
    return paths.sort((a, b) => rank[a.impact] - rank[b.impact] || b.exposed - a.exposed);
  }

  // Par quoi commencer : d'abord ce qui coupe un chemin d'attaque, puis le plus grave.
  function prioritize(findings, paths) {
    const cuts = new Set(paths.flatMap(p => p.steps.map(x => x.cut)).filter(Boolean));
    return findings.map(f => ({ ...f, cutsPath: cuts.has(f.rule.id) }))
      .sort((a, b) => b.cutsPath - a.cutsPath || WEIGHT[b.rule.level] - WEIGHT[a.rule.level]);
  }

  // Corrige seulement ce qui ne demande pas de deviner une valeur (mot de passe, version, mémoire...).
  // Travaille sur une copie. Chaque correction doit être testée avant la production.
  const FIXABLE = ['privileged', 'host-namespaces', 'dangerous-capabilities', 'run-as-root', 'privilege-escalation', 'capabilities', 'host-port', 'shared-processes', 'proc-mount', 'service-token'];
  function autofix(docs) {
    const copy = JSON.parse(JSON.stringify(docs));
    for (const o of flatten(copy)) {
      const pod = podSpec(o);
      if (!pod || typeof pod !== 'object') continue;
      for (const k of ['hostNetwork', 'hostPID', 'hostIPC']) if (pod[k] === true) delete pod[k];
      if (pod.shareProcessNamespace === true) delete pod.shareProcessNamespace;
      if (!pod.serviceAccountName && pod.automountServiceAccountToken === undefined) pod.automountServiceAccountToken = false;
      if ((pod.securityContext || {}).runAsUser === 0) delete pod.securityContext.runAsUser;
      for (const c of [...list(pod.containers), ...list(pod.initContainers)]) {
        const s = (c.securityContext = c.securityContext || {});
        if (s.privileged === true) s.privileged = false;
        if (s.procMount === 'Unmasked') delete s.procMount;
        if (s.runAsUser === 0) delete s.runAsUser;
        s.runAsNonRoot = true;
        s.allowPrivilegeEscalation = false;
        const caps = (s.capabilities = s.capabilities || {});
        if (caps.add) { caps.add = list(caps.add).filter(x => !DANGEROUS.includes(cap(x))); if (!caps.add.length) delete caps.add; }
        caps.drop = ['ALL'];
        for (const x of list(c.ports)) delete x.hostPort;
      }
    }
    return copy;
  }

  // Kubernetes lit « defaultMode: 0644 » en octal, js-yaml en décimal : on convertit avant la lecture.
  const octal = text => text.replace(/^(\s*(?:- )?(?:defaultMode|mode):\s*)0o?([0-7]{3,4})(?=\s|$)/gm, (_, a, n) => a + parseInt(n, 8));
  return { RULES, WEIGHT, FIXABLE, analyze, attackPaths, exposure, prioritize, autofix, octal, localFix };
});
