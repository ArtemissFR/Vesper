# WorkBoard

Application Windows locale pour suivre son activité d'administrateur système et réseau : journal des tâches Run/Build, check up des serveurs, tâches à faire, notes, statistiques et compte rendu.

WorkBoard tient dans un seul exécutable, sans installation ni droits administrateur. Les données restent sur le poste, dans un coffre chiffré protégé par un mot de passe maître.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Prérequis](#prérequis)
- [Démarrage](#démarrage)
- [Fichiers créés](#fichiers-créés)
- [Sécurité](#sécurité)
- [Compte rendu avec Gemini](#compte-rendu-avec-gemini)
- [Compiler depuis les sources](#compiler-depuis-les-sources)
- [Architecture](#architecture)
- [Limites connues](#limites-connues)

## Fonctionnalités

### Journal

- Saisie de la date, du flux (Run ou Build), de la catégorie (Incident, Demande, Maintenance, Projet, Autre), du nom ou de la référence, du statut (Résolu, Terminé, En cours), de la durée en minutes ou en heures et d'un commentaire.
- Avancement en pourcentage pour les tâches Build.
- Vue par semaine avec le temps Run et Build de chaque jour.
- Filtres, recherche, modification, duplication et changement rapide du statut.
- Export CSV compatible avec Excel.

### Check up

- Suivi des alertes par jour : date, outil, serveur, service, statut et détail.
- Reprise du dernier contrôle en un clic, puis correction directe du détail dans le tableau.
- Import par copier-coller depuis Excel. Une date vide reprend celle de la ligne du dessus, et les doublons sont ignorés.
- Colonne « Depuis » calculée sur les contrôles consécutifs, avec suivi séparé des volumes d'un même serveur.
- Signalement des alertes présentes au contrôle précédent et absentes du contrôle affiché.
- Export CSV.

### À faire et notes

- Tâches avec échéance, retards mis en évidence et envoi d'une tâche terminée vers le Journal.
- Notes enregistrées pendant la frappe, avec recherche.

### Statistiques et compte rendu

- Temps total, nombre de tâches, durée moyenne et tâches en cours sur la période choisie.
- Graphique Run/Build par jour, semaine ou mois.
- Temps et moyenne par catégorie, et sujets récurrents.
- Compte rendu texte à copier, avec option de génération par Gemini.

### Interface

- Recherche globale avec `Ctrl+K` dans le journal, le check up, les tâches et les notes.
- Thèmes sombre, clair et système, avec cinq couleurs d'accent.
- Verrouillage avec le cadenas ou `Ctrl+L`.

## Prérequis

- Windows 64 bits
- Microsoft Edge ou Google Chrome, utilisés pour afficher la fenêtre de l'application

## Démarrage

1. Placez `WorkBoard.exe` dans un dossier personnel, par exemple `Documents\WorkBoard`.
2. Lancez-le. Le fichier n'étant pas signé, Windows SmartScreen peut afficher un avertissement.
3. Créez votre mot de passe maître, d'au moins 8 caractères.

> **Important :** le mot de passe maître n'est enregistré nulle part. S'il est perdu, les données sont irrécupérables.

Le port local `47613` doit être libre. Si WorkBoard est déjà lancé, un nouveau lancement ouvre une fenêtre sur l'application existante. Déverrouiller cette fenêtre reverrouille la précédente.

### Reprise d'une ancienne version

- **SatelBoard chiffré :** `satelboard.vault` est copié vers `workboard.vault` au premier lancement, et le mot de passe reste le même.
- **Données non chiffrées :** `satelboard.json` ou `journal-de-bord.json` sont repris à la création du mot de passe. Une fois le coffre vérifié, ces fichiers et leurs anciennes copies du dossier `backups` sont supprimés.

## Fichiers créés

Les fichiers sont créés à côté de l'exécutable. Si ce dossier n'est pas accessible en écriture, WorkBoard utilise `%APPDATA%\WorkBoard`.

| Emplacement | Contenu |
| --- | --- |
| `workboard.vault` | Coffre chiffré contenant toutes les données |
| `backups\workboard-AAAA-MM-JJ.vault` | Copie chiffrée quotidienne, conservée 30 jours |
| `%LOCALAPPDATA%\WorkBoard\fenetre` | Profil dédié à la fenêtre Edge ou Chrome |

Pour restaurer une sauvegarde, fermez WorkBoard puis remplacez `workboard.vault` par la copie voulue. Une copie s'ouvre avec le mot de passe en vigueur à sa création.

## Sécurité

| Élément | Choix |
| --- | --- |
| Dérivation de la clé | Argon2id, 3 passes, 128 Mio de mémoire, 4 fils, sel aléatoire de 16 octets |
| Chiffrement | AES-256-GCM, nonce aléatoire à chaque enregistrement, en-tête authentifié |
| Écriture | Fichier temporaire puis remplacement, pour éviter un coffre partiellement écrit |
| Accès local | Serveur limité à `127.0.0.1`, contrôle du nom d'hôte, jeton de lancement et session créée au déverrouillage |
| Page | Politique de sécurité du contenu (CSP) limitant les connexions à l'application et à l'API Gemini |

Le coffre se verrouille avec le cadenas, `Ctrl+L`, à la fermeture de la fenêtre ou après 15 minutes d'inactivité. Le délai se règle de 5 minutes à 1 heure, ou peut être désactivé.

**Protège contre** la lecture du fichier du coffre, sa modification et l'accès à l'application verrouillée.

**Ne protège pas contre** un logiciel malveillant actif pendant que le coffre est ouvert, ni contre un poste laissé déverrouillé avec l'application ouverte. Le verrouillage de la session Windows ne verrouille pas WorkBoard.

Les exports CSV et « Télécharger une copie non chiffrée » produisent des fichiers en clair. Les fichiers supprimés lors d'une migration peuvent rester récupérables sur le disque.

## Compte rendu avec Gemini

Cette fonction est facultative et nécessite une clé API Gemini. Elle se configure dans **Paramètres**, **Configurer Gemini**. La clé est conservée dans le coffre chiffré et n'est pas incluse dans la copie non chiffrée.

Rien n'est envoyé automatiquement. La fenêtre **Générer avec Gemini** affiche les données à transmettre avant l'envoi.

- **Envoyé :** le format choisi et les lignes du Journal des 7 derniers jours, avec l'historique des tickets concernés et les tickets encore en cours.
- **Jamais envoyé :** Check up, À faire, notes et mot de passe maître.
- **Commentaires :** exclus par défaut, envoyés seulement si l'option est cochée.
- **Masquage :** actif par défaut. Les adresses IP et les termes de votre liste sont remplacés par `SERVEUR-1` ou `IP-1`, puis rétablis dans la réponse.
- **Limite du masquage :** seuls les termes listés sont couverts, et le format lui-même est envoyé tel quel.

Avant de l'utiliser, vérifiez que la politique de sécurité de votre entreprise autorise cet envoi. L'accès réseau à `generativelanguage.googleapis.com` est nécessaire.

## Compiler depuis les sources

Go 1.23 ou plus récent est nécessaire. Les dépendances sont incluses dans `third/`, aucun téléchargement n'est donc requis.

Sous Windows PowerShell :

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-H windowsgui -s -w" -o WorkBoard.exe .
```

Depuis Linux ou macOS :

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o WorkBoard.exe .
```

Lancer les tests du coffre :

```bash
go test .
```

## Architecture

WorkBoard est un petit serveur Go qui écoute sur `127.0.0.1:47613`. Il ouvre l'interface dans une fenêtre Edge ou Chrome sans barre d'adresse, puis s'arrête quelques secondes après la fermeture de celle-ci. La clé n'existe qu'en mémoire pendant que le coffre est ouvert.

| Fichier | Rôle |
| --- | --- |
| `main.go` | Serveur local, routes de l'API et ouverture de la fenêtre |
| `vault.go` | Coffre chiffré, migrations et sauvegardes |
| `vault_test.go` | Tests du cycle de vie, de la falsification et de la migration |
| `app.html` | Interface complète, intégrée à l'exécutable à la compilation |
| `msg_windows.go`, `msg_other.go` | Affichage des erreurs fatales |
| `rsrc_windows_amd64.syso`, `icon.ico` | Icône de l'exécutable |
| `third/` | Sources de `golang.org/x/crypto` et `golang.org/x/sys` |

## Limites connues

- L'exécutable n'est pas signé. AppLocker ou un antivirus peuvent le bloquer.
- Une seule fenêtre reste active à la fois.
- Une alerte oubliée lors d'un contrôle apparaît comme absente du contrôle suivant.
- Les sujets récurrents dépendent de noms proches : deux formulations différentes comptent comme deux sujets.
- Le compte rendu Gemini peut contenir des erreurs : vérifiez les chiffres avant diffusion.
