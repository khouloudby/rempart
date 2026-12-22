# Rempart

Rempart trouve les erreurs de sécurité dans les fichiers Kubernetes et les explique avec des mots simples, en français, en anglais et en arabe.

*Rempart finds security mistakes in Kubernetes files and explains them in plain French, English and Arabic.*

<p dir="rtl">يجد Rempart أخطاء الأمان في ملفات Kubernetes ويشرحها بكلمات بسيطة بالعربية والفرنسية والإنجليزية.</p>

## Essayer

Ouvrez le site, collez un fichier YAML et lisez la note. L'analyse se fait dans votre navigateur : le fichier n'est envoyé nulle part.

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

Il faut Node.js 18 ou plus récent.

```bash
npm ci
node cli.js exemples/                        # un fichier ou un dossier entier
node cli.js exemples/moyen.yaml --en         # in English, ou --ar pour l'arabe
node cli.js mon-fichier.yaml --min 70        # échoue si la note est sous 70
node cli.js mon-fichier.yaml --fix > corrige.yaml
```

`--fix` ne modifie pas l'original. Testez le fichier corrigé avant la production.

## Dans GitHub Actions

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: khouloudby/rempart@main
    with:
      path: k8s/
      min: "70"
```

## Les 30 règles

| Niveau | Règles |
|---|---|
| Critique | conteneur privilégié, accès direct à la machine, mot de passe dans le fichier ou la commande, contrôle du moteur de conteneurs, rôle qui autorise tout, rôle qui augmente ses droits, administrateur du cluster, accès anonyme |
| Élevé | rôle qui lit les secrets, rôle qui entre dans les conteneurs, Secret enregistré dans le fichier, adresse externe imposée, mot de passe dans une ConfigMap, droits Linux dangereux, dossier du serveur monté, application en administrateur |
| Moyen | gain de droits, droits Linux conservés, version de l'image, limite de mémoire, port ouvert sur la machine, processus partagés, informations du système visibles, compte par défaut, site sans HTTPS |
| Faible | fichiers modifiables, besoins non indiqués, clé du cluster, test de bonne santé |

Seules les règles qui concernent votre fichier comptent dans la note. Une erreur critique la garde sous 50.

## Limites

Rempart vérifie 30 règles et ne garantit pas la sécurité d'une application. Il ne cherche pas les failles dans les images. Pour cela, utilisez un outil comme [Trivy](https://github.com/aquasecurity/trivy).

## Ajouter une règle

1. Ajoutez un objet à `RULES` dans `rules.js`, sur le modèle des autres.
2. Ajoutez un test dans `test/rules.test.js`.
3. Lancez `npm test`.

Le site affiche la nouvelle règle automatiquement. Sans texte arabe, elle s'affiche en français. Pensez à mettre à jour le nombre de règles dans les textes et dans les tests.

## Licence

MIT. Le dossier `vendor` contient js-yaml, sous sa propre licence MIT.
