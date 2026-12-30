# Ma Doua

Application web personnelle (PWA) qui regroupe les services universitaires de Lyon 1 : emploi du temps, notes, mails, Moodle, Mascol et liens personnels.

## Fichiers

| Fichier | Rôle |
|---|---|
| `src/worker.js` | Relais Cloudflare : connexion à Lyon 1, lecture des services, envoi des pages |
| `src/index.html` | Structure de la page |
| `src/app.css.txt` | Apparence |
| `src/app.js.txt` | Fonctionnement de l'application |
| `src/sw.js.txt` | Mode hors ligne |
| `src/manifest.txt` | Installation sur l'écran d'accueil |
| `wrangler.toml` | Configuration Cloudflare (pas encore testée pour publier) |

Les fichiers en `.txt` gardent le nom qu'ils ont dans le Worker en ligne.

## Mails

- Lecture par EWS, le service web d'Exchange (`mail.univ-lyon1.fr`). IMAP sert de secours.
- Chargement par 100, du plus récent au plus ancien.
- Un mail ouvert compte comme lu dans l'application seulement. Rien n'est modifié dans la boîte de la fac.

## Icônes à ajouter

Les trois icônes ne sont pas encore dans ce dépôt. Elles sont nécessaires pour republier l'application à partir d'ici :

| Télécharger | Enregistrer sous |
|---|---|
| https://ma-doua.yayou.workers.dev/icon-180.png | `src/i180.bin` |
| https://ma-doua.yayou.workers.dev/icon-192.png | `src/i192.bin` |
| https://ma-doua.yayou.workers.dev/icon-512.png | `src/i512.bin` |

## Sécurité

- Aucun identifiant ni mot de passe ne doit être ajouté à ce dépôt.
- La clé de chiffrement `SEAL` est un secret du Worker Cloudflare. Elle n'est pas enregistrée ici.
- L'application lit les services de la fac, elle n'y modifie rien.

## Aperçus

- `/#demo-home`, `/#demo-agenda-week` : fausses données
- `/#diagnostic` : vérifications automatiques
