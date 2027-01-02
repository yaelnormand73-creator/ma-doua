# Ma Doua

Application web personnelle (PWA) qui regroupe les services universitaires de Lyon 1 : emploi du temps, notes, mails, Moodle, Mascol et liens personnels.

## Fichiers

| Fichier | Rôle |
|---|---|
| `src/worker.js` | Relais Cloudflare : connexion à Lyon 1, lecture des services, notifications, envoi des pages |
| `src/index.html` | Structure de la page |
| `src/app.css.txt` | Apparence et thèmes |
| `src/app.js.txt` | Fonctionnement de l'application |
| `src/sw.js.txt` | Mode hors ligne et réception des notifications |
| `src/manifest.txt` | Installation sur l'écran d'accueil |
| `src/i180.bin`, `src/i192.bin`, `src/i512.bin` | Icônes (images PNG) |
| `schema.sql` | Structure de la base : mémoire, notifications et suivi des IA |
| `wrangler.toml` | Configuration Cloudflare (pas encore testée pour publier) |

Les fichiers en `.txt` et `.bin` gardent le nom qu'ils ont dans le Worker en ligne.

## Fonctions

- **Ma journée** : cours, temps libres, devoirs proches et mails importants.
- **Recherche unique** : cours, salles, notes, mails, devoirs et liens, depuis l'Accueil, l'onglet Plus ou Ctrl + K sur PC. Elle ne voit que les mails déjà chargés et les documents des cours Moodle déjà ouverts.
- **Simulateur de moyenne** : note nécessaire pour atteindre un objectif, et moyenne finale selon les notes à venir. C'est une estimation : les coefficients sont à vérifier, Tomuss ne les donne pas toujours, et les règles de compensation, les seuils et les absences ne sont pas pris en compte.
- **Thèmes** : 5 ambiances, en clair et en sombre, et une couleur par matière.

## Emploi du temps

- Lecture du lien iCal personnel.
- Les cours répétés sont développés date par date, dans l'application et dans le Worker. La fonction `ruleDays` est la même dans `src/app.js.txt` et `src/worker.js` : les deux sont à modifier ensemble.
- Quelques règles de répétition très rares ne sont pas gérées (`BYWEEKNO`, `BYYEARDAY`, `BYHOUR`, `BYMINUTE`, `BYSECOND`) : seule la première date est alors affichée.

## Notifications

- Désactivées par défaut. Elles s'activent dans les Réglages de l'application.
- Rappel avant un cours, changement d'emploi du temps (cours répétés compris), résumé du matin et nouvelle note.
- Le lien iCal et les prochains cours sont gardés chiffrés dans la base D1. Ils sont effacés à la déconnexion ou à la désactivation.
- Une tâche planifiée du Worker, lancée chaque minute, envoie les notifications.

### Alerte « nouvelle note »

- Elle indique la matière seulement, jamais la note.
- Elle lit le flux personnel de Tomuss. Le mot de passe et la session de la fac ne sont pas gardés sur le serveur pour cela : seule la clé du flux y est stockée, chiffrée.
- Le flux contient les dernières cases remplies, pas toutes les notes. Le nombre affiché dans les Réglages est donc plus petit que le total.
- Vérification toutes les 30 minutes environ, de 6 h à 22 h. Tomuss attend environ 1 heure après la saisie.
- Confirmée avec une vraie nouvelle note (janvier 2027).

## Moodle

L'ouverture de l'application sur l'Accueil ne connecte pas Moodle. La connexion se fait à l'usage (onglet Moodle, cours, document ou question à l'IA sur les devoirs), en réutilisant la session si elle est valide.

## Mails

- Lecture par EWS, le service web d'Exchange (`mail.univ-lyon1.fr`). IMAP sert de secours.
- Chargement par 100, du plus récent au plus ancien.
- Un mail ouvert compte comme lu dans l'application seulement. Rien n'est modifié dans la boîte de la fac.

## Mémoire

- Désactivée par défaut. Elle s'active dans les Réglages de l'application.
- Cloudflare Workers AI trie les mails, et la base D1 `ma-doua-memoire` garde le résultat.

## Utilisation des IA

- La carte « Utilisation des IA », dans les Réglages, suit Cloudflare et Gemini. Groq n'est pas connecté.
- Les compteurs sont gardés par jour et par modèle dans la table `aiuse` de la base D1.

## Sécurité

- Aucun identifiant ni mot de passe ne doit être ajouté à ce dépôt.
- La clé de chiffrement `SEAL` est un secret du Worker Cloudflare. Elle n'est pas enregistrée ici.
- L'application lit les services de la fac, elle n'y modifie rien.
- Les données gardées sur l'appareil ne sont pas chiffrées. « Tout effacer » les supprime.

## Aperçus

Fausses données, rien n'est enregistré : `/#demo-accueil`, `/#demo-agenda-week`, `/#demo-simu`.
