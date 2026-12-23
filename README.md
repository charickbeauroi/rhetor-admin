# Rhetor — Espace admin

Site statique (sans étape de construction) pour gérer le compte Rhetor commun aux trois apps :

- **Accès** : liste des inscrits, activation ou coupure de l’accès (un seul accès pour Rhetor I, II et III).
- **Séries de cartes** : envoi d’un dossier de ta collection (d’une des apps) comme série de cartes,
  publiée tout de suite ou à une date choisie. Les cartes non enregistrées disparaissent à la fin
  du 30 de chaque mois.

Hébergement : Cloudflare Pages (projet `rhetor-admin`), dossier de sortie `public`, commande de
construction vide. `functions/auth/google.js` reçoit le retour de la connexion Google.

Sécurité : seuls les comptes listés dans les règles Firestore (`firestore.rules` du dépôt
`rhetor-3`) comme administrateurs peuvent lire les inscrits, modifier les accès et écrire des séries.
