# Rempart

[English](README.md)

Rempart trouve les erreurs de sécurité dans les fichiers Kubernetes et les explique avec des mots simples, en français, en anglais et en arabe.

*Rempart finds security mistakes in Kubernetes files and explains them in plain French, English and Arabic.*

<p dir="rtl">يجد Rempart أخطاء الأمان في ملفات Kubernetes ويشرحها بكلمات بسيطة بالعربية والفرنسية والإنجليزية.</p>

## Essayer

Ouvrez le site, collez un fichier YAML et lisez la note. L'analyse se fait dans votre navigateur : le fichier n'est envoyé nulle part.

La page bloque toute connexion vers un autre site. Pour le vérifier, téléchargez ce dépôt, coupez Internet et ouvrez `index.html` : l'outil marche encore. Pour des fichiers d'entreprise, utilisez cette copie hors ligne ou la ligne de commande.

## Le scénario d'attaque

Une liste d'erreurs ne dit pas laquelle compte le plus. Rempart relie les objets du fichier (Ingress, Service, application, compte, rôle) et montre le chemin possible d'un pirate, puis où le couper.

```text
Le pirate arrive par Ingress site
> Il utilise une faille dans boutique
> Il lit un mot de passe écrit dans le fichier
> Il sort du conteneur et contrôle le serveur
> Avec la clé du compte default, il contrôle tout le cluster
```

C'est un scénario possible, pas une preuve : il suppose une faille dans l'application.

## En ligne de commande

Il faut Node.js 18 ou plus récent. Rien ne quitte votre ordinateur.

```bash
npm install -g github:khouloudby/rempart

rempart scan k8s/                                        # un fichier ou un dossier
rempart scan k8s/ --severity CRITICAL,HIGH --exit-code 1 # bloquer un pipeline
rempart scan k8s/ --format json                          # pour un autre programme
rempart fix app.yaml > corrige.yaml                      # l'original ne change pas
kubectl kustomize overlays/dev | rempart scan -          # lire le résultat d'une autre commande
```

## Trier les failles trouvées par Trivy

Trivy donne la liste des failles d'une image. `rempart triage` dit par lesquelles commencer : il regarde si l'application est ouverte vers l'extérieur et ce qu'un pirate atteindrait ensuite.

```bash
trivy image --format json -o site.json boutique/site:1.0
rempart triage k8s/ site.json
```

| Ordre | Quand |
|---|---|
| Maintenant | faille critique ou élevée, correction disponible, application ouverte vers l'extérieur |
| Ensuite | faille critique ou élevée, correction disponible, aucune porte d'entrée vue |
| Plus tard | niveau moyen, faible ou inconnu |

Les failles sans correction sont listées à part. Les failles du système sont regroupées : reconstruire l'image les corrige ensemble. Exemple à essayer dans ce dépôt : `rempart triage demo-trivy/app.yaml demo-trivy/site.json demo-trivy/rapports.json`.

Ce tri donne un ordre, pas une preuve. Rempart ne sait pas si votre code utilise la partie fragile. Il reconnaît Ingress, Gateway API, Traefik IngressRoute, LoadBalancer, NodePort et les ports ouverts sur la machine, pas les autres entrées (Istio, tunnel, proxy externe).

## Dans GitHub Actions

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: khouloudby/rempart@main
    with:
      path: k8s/
      min: "70"
```

## Les règles

| Niveau | Règles |
|---|---|
| Critique | conteneur privilégié, accès direct à la machine, mot de passe dans le fichier ou la commande, contrôle du moteur de conteneurs, rôle qui peut tout modifier, rôle qui augmente ses droits, administrateur du cluster, accès anonyme, groupe trop large, rôle qui modifie les contrôles du cluster |
| Élevé | rôle qui lit les secrets, rôle qui distribue des droits, rôle qui parle aux serveurs, rôle qui entre dans les conteneurs, Secret enregistré dans le fichier, adresse externe imposée, mot de passe dans une ConfigMap, droits Linux dangereux, dossier du serveur monté, application en administrateur |
| Moyen | rôle qui lance des applications, réglages du système risqués, gain de droits, droits Linux conservés, version de l'image, limite de mémoire, port ouvert sur la machine, processus partagés, informations du système visibles, compte par défaut, site sans HTTPS |
| Faible | fichiers modifiables, besoins non indiqués, clé du cluster, test de bonne santé |

Seules les règles qui concernent votre fichier comptent dans la note. Une erreur critique la garde sous 50.

## Accepter un risque, avec une raison

```yaml
metadata:
  annotations:
    rempart/ignore: "privileged, host-path"
    rempart/reason: "Agent réseau, vérifié par l'équipe"
```

Sans raison, la règle échoue toujours. L'exception reste visible dans le rapport, et le chemin d'attaque aussi.

## Testé sur de vrais projets

La version 0.9 a été lancée sur 290 fichiers publics (kubernetes/examples, Argo CD, Online Boutique, ingress-nginx), sans plantage. Ce test a révélé une fausse alerte sur `prometheus-adapter`, corrigée depuis. Il ne mesure pas les problèmes que Rempart ne voit pas.

## Limites

Rempart vérifie un nombre limité de règles et ne garantit pas la sécurité d'une application. Il ne cherche pas lui-même les failles dans les images : il trie celles que [Trivy](https://github.com/aquasecurity/trivy) trouve.

## Ajouter une règle

1. Ajoutez un objet à `RULES` dans `rules.js`, sur le modèle des autres.
2. Ajoutez un test dans `test/rules.test.js`.
3. Lancez `npm test`.

Le site affiche la nouvelle règle automatiquement. Sans texte arabe, elle s'affiche en français. Pensez à mettre à jour le nombre de règles dans les textes et dans les tests.

## Licence

MIT. Les failles de `demo-trivy` viennent des rapports de test de Trivy (Apache 2.0). Le dossier `vendor` contient js-yaml (MIT) et les polices Red Hat et Cairo (SIL Open Font License).
