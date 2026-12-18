# Vesper

Application Windows locale pour suivre son activité d'administrateur système et réseau : journal des tâches Run/Build, check up des serveurs, suivi du temps de travail, tâches à faire, notes, statistiques et compte rendu.

Vesper existe en version installable et en version portable, sans droits administrateur. Il s'ouvre dans sa propre fenêtre Windows, et les données restent sur le poste, dans un coffre chiffré protégé par un mot de passe maître.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Prérequis](#prérequis)
- [Démarrage](#démarrage)
- [Fichiers créés](#fichiers-créés)
- [Sécurité](#sécurité)
- [Compte rendu avec Gemini](#compte-rendu-avec-gemini)
- [Journal des erreurs](#journal-des-erreurs)
- [Modules en bêta](#modules-en-bêta)
- [Calendrier et Google Agenda](#calendrier-et-google-agenda)
- [Centreon et iTop](#centreon-et-itop)
- [Analyse CVE et DefectDojo](#analyse-cve-et-defectdojo)
- [Compiler depuis les sources](#compiler-depuis-les-sources)
- [Architecture](#architecture)
- [Limites connues](#limites-connues)

## Fonctionnalités

### Journal

- Saisie de la date, du flux (Run ou Build), de la catégorie (Incident, Demande, Maintenance, Projet, Autre), du nom ou de la référence, du statut (Résolu, Terminé, En cours), de la durée en minutes ou en heures et d'un commentaire.
- Avancement en pourcentage pour les tâches Build.
- Vue par semaine avec le temps Run et Build de chaque jour.
- Filtres, recherche, duplication et changement rapide du statut.
- Modification directement dans la ligne, par double-clic ou avec **Modifier**.
- Export CSV compatible avec Excel.

### Check up

- Suivi des alertes par jour : date, outil, serveur, service, statut et détail.
- Reprise du dernier contrôle en un clic, puis correction directe du détail dans le tableau.
- Modification complète d'une alerte directement dans sa ligne.
- Import par copier-coller depuis Excel. Une date vide reprend celle de la ligne du dessus, et les doublons sont ignorés.
- Colonne « Depuis » calculée sur les contrôles consécutifs, avec suivi séparé des volumes d'un même serveur.
- Signalement des alertes présentes au contrôle précédent et absentes du contrôle affiché.
- Export CSV.

### Suivi de travail

- Boutons de pointage de l'arrivée et du départ, et saisie manuelle des horaires.
- Horaires de base par jour de la semaine, avec tolérance réglable.
- Calcul automatique des heures supplémentaires et du solde, à la semaine ou au mois.
- Raison demandée pour chaque journée avec des heures supplémentaires.
- Jours fériés français calculés localement, sans horaire de base ces jours-là.
- Vacances scolaires de votre zone affichées à titre indicatif.
- Export CSV.
- Vue Calendrier du mois, avec Google Agenda en option.

### À faire et notes

- Tâches avec échéance, retards mis en évidence et envoi d'une tâche terminée vers le Journal.
- Bouton **Détails** sur chaque tâche : description, sous-tâches à cocher (barre de progression, proposition de terminer la tâche quand tout est fait) et images (bouton, collage avec Ctrl+V ou glisser-déposer). Une tâche repliée affiche des pastilles : sous-tâches faites, description, nombre d'images.
- Notes enregistrées pendant la frappe, avec recherche. Images dans les notes (bouton, collage ou glisser-déposer), ouvertes dans la visionneuse.
- Les images sont chiffrées avec la clé du coffre, comme celles du journal.

### Captures

- Galerie des captures d'écran classées par jour, avec filtre par nom.
- Lecteur avec navigation au clavier, taille réelle et copie de l'image.
- Dossier Images\Captures d'écran de Windows par défaut, ou dossier au choix.
- Lecture seule : les images restent dans leur dossier et ne sont pas chiffrées.

### Flux RSS

- Lecture des flux RSS et Atom, avec non-lus, filtre et import OPML.
- Actualisation à l'ouverture de l'onglet si la dernière date de plus de 30 minutes, ou à la demande.
- Affichage en texte seul : scripts et images sont retirés.
- Proxy manuel de Windows pris en charge, sans les scripts PAC.
- Le flux de Korben est proposé par défaut.

### Favoris

- Sites, applications et fichiers à ouvrir en un clic, classés par groupe.
- Icône au choix : emoji, initiale ou image personnelle.

### Veille

- Vulnérabilités récentes de vos produits, via la base publique du NIST.
- Mises à jour : versions GitHub suivies et fin de vie des produits via endoflife.date.
- État des services publiés au format Statuspage.
- Utilisez des noms de produits génériques : ces services voient l'adresse IP et les termes demandés.
- Alertes CERT-FR et bulletins de sécurité Microsoft.
- Quatre vues :
  - **Vue d'ensemble** : compteurs (à traiter en priorité, non lus, vulnérabilités graves, services en incident, fins de support proches), liste des éléments prioritaires, état des services et fins de support à venir. Chaque compteur ouvre le fil déjà filtré.
  - **Fil d'actualité** : toutes les sources dans une seule liste chronologique, regroupée par jour puis par semaine. Recherche plein texte (touche `/`, mots surlignés), filtres par type, gravité, produit et période, et « non lus seulement ». Un clic déplie le détail : description complète, ouverture de la source, analyse Gemini, autres éléments du produit.
  - **Par produit** : une carte par outil suivi, qui réunit ses vulnérabilités, sa dernière version et sa fin de support, triées par gravité.
  - **Services** : état détaillé des pages de statut.

### Statistiques et compte rendu

- Temps total, nombre de tâches, durée moyenne et tâches en cours sur la période choisie.
- Graphique Run/Build par jour, semaine ou mois.
- Temps et moyenne par catégorie, et sujets récurrents.
- Compte rendu texte à copier, avec option de génération par Gemini.

### Interface

- Recherche globale avec `Ctrl+K` dans le journal, le check up, les tâches et les notes.
- Page Paramètres organisée par sections.
- Dix thèmes, chacun dans son univers : **Espace** (nuit étoilée, nébuleuses), **Banquise** (glace, neige, aurore), **Volcan** (basalte, braises, lave), **Gothique** (château sous la lune, palette Dracula), **Christmas** (canne à sucre rouge et blanche), **Easter** (Pâques, pastels), **St Patrick** (vert trèfle et or), **Frutiger Aero** (ciel, bulles, verre brillant), **Glassy** (verre dépoli façon iPhone) et **Synthwave** (années 80). Un thème choisi auparavant garde sa place sous son nouveau nom.
- Dix couleurs d'accent pour Espace et Banquise.
- Listes personnalisables : catégories, statuts, outils, services et raisons d'heures supplémentaires.
- Onglets activables, sauf le Journal, et choix de l'onglet à l'ouverture.
- **Notifications Windows :** Vesper vérifie Centreon, iTop et la Veille à intervalle réglable (2 à 30 minutes) et affiche une notification Windows pour une nouvelle alerte Centreon critique, une réponse du demandeur sur un ticket iTop, ou une nouvelle CVE critique sur un outil de l'Inventaire suivi dans la Veille (au plus une fois par heure). Un clic sur la notification ramène Vesper et ouvre l'élément. Chaque type a son son : Alerte, Carillon, Signal, Ding, Discret (synthétisés par Vesper, volume réglable, bouton Écouter), le son de Windows (qui respecte Ne pas déranger) ou aucun. Réglages dans **Paramètres**, **Notifications** ; les vérifications ont lieu tant que Vesper est ouvert et déverrouillé.
- **Ticket de correction iTop depuis une CVE :** une analyse envoyée dans DefectDojo propose **Créer un ticket de correction dans iTop** : demande, changement normal ou de routine, organisation, équipe, demandeur, urgence et impact (déduits de la gravité), description préremplie (correctif, versions, machines de l'Inventaire, lien vers le finding et la fiche NVD). La référence du ticket peut être ajoutée en note sur le finding. Le compte iTop doit pouvoir créer des tickets.
- **DefectDojo, date de publication et version en production :** le formulaire d'envoi propose la date de publication de la CVE (reprise de la NVD) et la version de l'outil en production (celle saisie pour l'analyse, sinon celle de l'Inventaire). Les deux restent modifiables, sont écrites dans la description et transmises dans les champs `publish_date` et `component_version` du finding, aussi pour les envois en lot.
- **Générateur de commandes (bêta, à activer dans les onglets) :** une quarantaine de modèles prêts à remplir (Active Directory, réseau, services et processus, système, fichiers et partages, Linux par SSH) en PowerShell, invite de commandes ou Bash. Les champs du modèle forment un petit formulaire, l'aperçu se met à jour en direct (valeurs surlignées), les valeurs déjà utilisées sont proposées, les apostrophes sont doublées en PowerShell et les caractères spéciaux signalés. Chaque modèle indique son effet (lecture seule, modification, action à risque) et s'il faut les droits administrateur. **Copier** ou **Copier et noter au journal** ; historique des dernières commandes copiées ; favoris ; modèles personnels (syntaxe `{{champ:Libellé=défaut}}`, choix `{{type:Type=A|MX}}`, partie facultative `[[ … ]]`). Vesper n'exécute jamais la commande.
- **Onglet Debug (bêta, à activer dans les onglets) :** deux outils de diagnostic du poste.
  - **Gestionnaire de tâches :** **Enregistrer** puis **Arrêter** mesure à intervalle régulier (1, 2 ou 5 s, arrêt automatique de 15 min à 8 h) le processeur, la mémoire et le disque de chaque processus avec le compte qui l'exécute. Pendant l'enregistrement : courbe en direct et processus les plus actifs. Le rapport donne les pics, une courbe processeur/mémoire survolable (processus les plus gourmands à chaque instant), les **moments de lenteur** (processeur ≥ 85 % ou mémoire ≥ 90 %) avec les processus et comptes responsables, un tableau par compte et un tableau des processus triable et filtrable, exportable en CSV. Les 5 derniers rapports sont gardés dans le coffre ; **Voir les événements de cette période** ouvre l'observateur sur la même plage. Lancé sans droits administrateur, Vesper ne lit pas le détail de certains processus système.
  - **Observateur d'événements :** lecture des journaux Windows (Système, Application, Sécurité, Installation, PowerShell, Planificateur de tâches, Bureau à distance, Windows Update, Defender, ou tout autre journal du poste) avec filtres par période, niveau, source et ID, recherche plein texte surlignée, regroupement des événements identiques (nombre d'occurrences), histogramme dans le temps et sources les plus fréquentes. Le journal Sécurité demande de lancer Vesper en administrateur.
- **Module Tickets iTop (bêta, à activer dans les onglets) :** gestion complète des tickets sans ouvrir iTop. Files « Mes tickets », « Mon équipe », « Non affectés », « Tous ouverts » et « Résolus (7 j) », filtre Demandes/Incidents, recherche, tri par mise à jour, priorité ou ancienneté, point bleu sur les tickets modifiés depuis votre dernière lecture. Le détail s'ouvre à droite : échanges avec le demandeur, notes internes, prise en charge, affectation (équipe et agent), modification du titre, de l'urgence et de l'impact, mise en attente, résolution, réouverture, clôture, pièces jointes (consulter, joindre un fichier de 10 Mo au plus). **Nouveau ticket** crée une demande ou un incident (organisation, demandeur, équipe, agent, urgence, impact). Indiquez une fois « qui vous êtes » (votre fiche personne et votre équipe iTop). La liste se rafraîchit toutes les 2 minutes quand l'onglet est ouvert. Interface : liste en cartes (bande de couleur de priorité, demandeur, statut, affectation), compteurs cliquables (P1 et P2, Mis à jour, Nouveaux, En attente, Non affectés) ; fiche avec bandeau d'alerte (le demandeur a répondu, personne n'est affecté, sans activité depuis plusieurs jours…), demandeur, affectation, ancienneté et dernière activité en un coup d'œil, action principale mise en avant, conversation unique avec filtres Tout, Demandeur, Échanges publics et Notes internes, détails et pièces jointes sur le côté.
  - **Photos et images :** les photos de profil iTop (champ Photo des personnes) remplacent les initiales du demandeur, de l'agent et des auteurs des messages. Les images intégrées aux messages et à la description d'un ticket s'affichent en vignettes et s'ouvrent dans la visionneuse ; les pièces jointes images ont un aperçu. Pour envoyer une image, utilisez le bouton **Image**, collez une capture (Ctrl+V) ou glissez-la dans la zone de réponse : elle est intégrée au message dans iTop, comme depuis l'interface d'iTop. Si le compte iTop n'a pas le droit de créer des images intégrées, l'image est jointe au ticket à la place. Associer un auteur de message à sa photo demande de lire les comptes utilisateurs ; sans ce droit, seules les photos du demandeur et de l'agent s'affichent.
- **Tickets iTop gérés dans Vesper :** le bouton **Gérer** du panneau iTop, ou l'étiquette **iTop** d'une ligne du journal, ouvre le ticket : description, demandeur, affectation, échanges avec le demandeur (présentés comme une conversation) et notes internes. Depuis cette fenêtre : envoyer un message au demandeur (journal public) ou une note interne (journal privé), mettre en attente, résoudre (solution et type de résolution), rouvrir ou clôturer. À la résolution, Vesper peut noter la tâche au journal avec le temps passé. Le compte iTop doit avoir le droit de modifier les tickets (profil Support Agent ou équivalent) en plus de REST Services User.
- **Images dans le journal :** collez une capture (Ctrl+V), glissez un fichier ou cliquez sur **Image** dans le formulaire ; une ligne existante reçoit une image par son action **Image**. Les miniatures s'affichent dans la ligne et s'ouvrent dans une visionneuse (copier, enregistrer, retirer). Les images sont réduites à 2 200 px au plus, chiffrées avec la clé du coffre et rangées dans le dossier `images` à côté du coffre ; elles sont aussi copiées dans le dossier de sauvegarde supplémentaire. Une image retirée de toutes les lignes est effacée après un jour.
- **Panneaux Centreon et iTop repliables :** la flèche à gauche du titre réduit le panneau à une ligne qui garde le résumé (nombre de critiques et warnings, ou de demandes et incidents). L'état est mémorisé.
- **Centreon, tri par service impacté :** les alertes se trient par gravité, par service impacté (disque, swap, mémoire, processeur, réseau, web, base de données, sauvegarde, services, NTP…) ou par hôte, et se filtrent par type de service. « Reporter ces N » reporte uniquement les alertes affichées.
- **Lisibilité + :** couleurs d'état saturées, étiquettes pleines (Critical, Warning, Run, Build, gravités CVE), lignes et alertes teintées avec une barre de couleur plus épaisse.
- **Plein écran :** touche F11 ou bouton en haut à droite (à côté du cadenas). L'option **Ouvrir en plein écran** (Paramètres, Affichage) l'active à chaque ouverture du coffre. La fenêtre perd son cadre et couvre tout l'écran où elle se trouve ; F11 la remet à sa taille d'avant.
- **Favoris, icônes des sites :** le bouton **Icône du site** du formulaire télécharge le favicon du site (icône déclarée par la page, la plus grande d'abord, sinon `/favicon.ico`). **Récupérer les icônes des sites** le fait pour tous les favoris web sans icône, et un nouveau favori web sans icône la reçoit automatiquement. L'image est convertie en PNG et gardée dans le coffre ; Vesper contacte uniquement le site du favori.
- Ordre des onglets libre : faites glisser un onglet dans la barre du haut, ou utilisez les flèches dans **Paramètres**, **Onglets et démarrage**. Le Journal peut aussi être déplacé.
- Barre d'onglets en noms, en icônes et noms, ou en icônes seules.
- Semaine de travail sans samedi ni dimanche, et lancement avec Windows.
- Disposition adaptée à la taille de la fenêtre.
- Section À propos avec la version et la recherche de mises à jour.
- Option **Lisibilité +** pour colorer les lignes du Journal et du Check up selon leur statut.
- Verrouillage avec le cadenas ou `Ctrl+L`.
- Assistant de premier lancement : choix du nom, des onglets et réglages de base, relançable depuis les Paramètres.
- Message d'accueil personnalisé à l'ouverture.

## Prérequis

- Windows 64 bits
- Composant Microsoft Edge WebView2, présent sur Windows 11 et la plupart des Windows 10
- À défaut de WebView2, Microsoft Edge ou Google Chrome, utilisés pour ouvrir l'application dans une fenêtre

## Démarrage

### Version installable

1. Lancez `Vesper-Setup.exe`. Aucun droit administrateur n'est demandé.
2. Ouvrez Vesper depuis le menu Démarrer ou le Bureau.
3. Créez votre mot de passe maître, d'au moins 8 caractères.

La désinstallation se fait depuis les Paramètres de Windows. Le coffre est conservé, sauf si vous demandez sa suppression.

### Version portable

1. Placez `Vesper-Portable.exe` dans un dossier personnel.
2. Lancez-le.
3. Créez votre mot de passe maître, d'au moins 8 caractères.

Les fichiers ne sont pas signés : Windows SmartScreen peut afficher un avertissement.

> **Important :** le mot de passe maître n'est enregistré nulle part. S'il est perdu, les données sont irrécupérables.

Le port local `47613` doit être libre. Si Vesper est déjà lancé, un nouveau lancement ramène sa fenêtre au premier plan.

### Reprise d'une ancienne version

- **WorkBoard ou SatelBoard chiffré :** l'ancien coffre est repris au premier lancement, à côté de l'exécutable ou dans le profil Windows, et le mot de passe reste le même. L'ancien fichier reste en place.
- **Coffre existant :** sur l'écran de création du mot de passe, **J'ai déjà un coffre Vesper** permet de choisir un fichier `.vault`, par exemple pour passer de la version portable à la version installée.
- **Données non chiffrées :** `satelboard.json` ou `journal-de-bord.json` sont repris à la création du mot de passe. Une fois le coffre vérifié, ces fichiers et leurs anciennes copies du dossier `backups` sont supprimés.

## Fichiers créés

La version installée garde ses données dans `%APPDATA%\Vesper`. La version portable les garde à côté de l'exécutable, ou dans `%APPDATA%\Vesper` si ce dossier n'est pas accessible en écriture.

| Emplacement | Contenu |
| --- | --- |
| `vesper.vault` | Coffre chiffré contenant toutes les données |
| `backups\vesper-AAAA-MM-JJ.vault` | Copie chiffrée quotidienne, conservée 30 jours |
| `%LOCALAPPDATA%\Vesper\webview` | Cache de la fenêtre, sans données métier |
| `%LOCALAPPDATA%\Vesper\fenetre` | Profil de secours pour Edge ou Chrome |

Un dossier de sauvegarde supplémentaire peut être défini dans les Paramètres. Une copie chiffrée y est déposée au plus toutes les 5 minutes en cas de changement, puis au verrouillage et à la fermeture, avec une copie quotidienne conservée 30 jours.

Pour restaurer une sauvegarde, fermez Vesper puis remplacez `vesper.vault` par la copie voulue. Une copie s'ouvre avec le mot de passe en vigueur à sa création.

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

**Ne protège pas contre** un logiciel malveillant actif pendant que le coffre est ouvert, ni contre un poste laissé déverrouillé avec l'application ouverte. Le verrouillage de la session Windows ne verrouille pas Vesper.

Les exports CSV et « Télécharger une copie non chiffrée » produisent des fichiers en clair. Les fichiers supprimés lors d'une migration peuvent rester récupérables sur le disque.

## Compte rendu avec Gemini

Cette fonction est facultative et nécessite une clé API Gemini. Elle se configure dans **Paramètres**, **Configurer Gemini**. La clé est conservée dans le coffre chiffré et n'est pas incluse dans la copie non chiffrée.

Le modèle se choisit dans une liste déroulante : Vesper interroge Google avec votre clé et affiche les modèles disponibles pour votre compte (modèles stables d'abord, puis préversions). **Actualiser la liste** la recharge, et **Autre modèle** permet de saisir un nom à la main.

Rien n'est envoyé automatiquement. La fenêtre **Générer avec Gemini** affiche les données à transmettre avant l'envoi.

- **Envoyé :** le format choisi et les lignes du Journal des 7 derniers jours, avec l'historique des tickets concernés et les tickets encore en cours.
- **Jamais envoyé :** Check up, À faire, notes et mot de passe maître.
- **Commentaires :** exclus par défaut, envoyés seulement si l'option est cochée.
- **Masquage :** actif par défaut. Les adresses IP et les termes de votre liste sont remplacés par `SERVEUR-1` ou `IP-1`, puis rétablis dans la réponse.
- **Limite du masquage :** seuls les termes listés sont couverts, et le format lui-même est envoyé tel quel.

Après chaque génération, **Détails de la génération** affiche le modèle, la durée, les jetons, les données envoyées, la réponse brute et la correspondance du masquage. Ces détails ne sont pas enregistrés.

Avant de l'utiliser, vérifiez que la politique de sécurité de votre entreprise autorise cet envoi. L'accès réseau à `generativelanguage.googleapis.com` est nécessaire.

## Veille et flux RSS : couleurs et nouveautés

- **Couleurs des titres :** rouge pour une menace grave ou exploitée (critique, zero-day, exploitation active, exécution de code à distance, alerte CERT-FR, CVE critique), orange pour la sécurité (faille, correctif, incident, CVE élevée), couleur d'accent pour vos produits suivis et vos mots-clés. Les mots-clés se règlent dans **Paramètres**, **Veille**.
- **Nouveautés de la Veille :** la première section rassemble tout ce qui n'a pas encore été ouvert (bulletins, vulnérabilités, versions, incidents), classé en « À traiter en priorité », « Vos produits et mots-clés », « Sécurité » et « Autres nouveautés ». Un élément reste nouveau 14 jours tant qu'il n'a pas été ouvert. **Tout marquer comme lu** vide la section affichée.
- **Cartes repliables :** chaque source de la Veille (bulletin, produit, dépôt, service) se replie d'un clic sur son titre, avec le nombre de nouveautés affiché quand elle est repliée ; **Tout replier** et **Tout déplier** agissent sur la section affichée. Vesper retient l'état de chaque carte.
- **Import iTop de l'inventaire :** un aperçu s'ouvre d'abord, rien n'est importé sans clic sur Importer. Filtres (à importer, nouveaux, autre version, déjà présents), type et recherche ; cochez ou décochez élément par élément, ou tous les éléments affichés. La colonne « Ce qui changera » indique l'effet de chaque ligne.
- **Catalogue d'outils :** dans **Paramètres**, **Veille** (et dans l'assistant), une barre de recherche parcourt environ 300 outils courants (systèmes, virtualisation, pare-feu, sécurité, bases de données, supervision, DevOps, sauvegarde, ITSM…), avec un filtre par catégorie. **Ajouter** remplit d'un coup les vulnérabilités suivies, le nom endoflife.date pour la fin de support et le dépôt GitHub pour les nouvelles versions, selon les cases cochées. Un outil absent du catalogue s'ajoute tel quel, et les listes restent modifiables à la main.
- **Flux RSS :** affichage par défaut des articles non lus, regroupés par jour, avec un filtre **Importants** et la possibilité de remettre un article en non lu.

## Inventaire

L'onglet **Inventaire** (désactivé par défaut, à activer dans **Paramètres**, **Onglets et démarrage**) liste vos logiciels, systèmes et équipements : produit, version, éditeur, type et emplacement. Il est réutilisé ailleurs :

- **Veille :** les produits cochés « Suivre dans la Veille » s'ajoutent aux vulnérabilités suivies et aux mots-clés mis en avant.
- **Analyse CVE :** le champ Outil propose les produits de l'inventaire et reprend leur version ; le bouton **Analyser une CVE** d'une ligne ouvre l'analyse pré-remplie, et le bouton Analyser de la Veille reprend la version de l'inventaire.
- **Import depuis iTop (facultatif) :** le bouton **Importer depuis iTop** lit, sans rien modifier, les logiciels installés (catalogue Software et leurs instances), les systèmes des serveurs, machines virtuelles et postes (OSVersion), et les versions des équipements réseau (IOSVersion), regroupés par produit et version avec les machines concernées. Un aperçu indique pour chaque élément s'il est nouveau, déjà présent ou dans une autre version, et vous choisissez ce qui est importé. Une option met à jour automatiquement les versions et emplacements des éléments importés à chaque ouverture de l'inventaire. Le compte iTop doit pouvoir lire ces classes ; une classe absente ou interdite est simplement ignorée.
- Chaque ligne indique le nombre d'analyses CVE faites pour ce produit, dont celles qui concernent la version installée. L'inventaire s'exporte en CSV.

## Tâches quotidiennes

Dans le Journal, cochez **Quotidienne** avant d'ajouter une tâche, ou cliquez sur **Rendre quotidienne** dans une ligne existante. La tâche est alors ajoutée automatiquement chaque jour, avec la même catégorie, le même statut et la même durée, à l'ouverture de Vesper ou au changement de jour. Par défaut, elle n'est ajoutée que les jours travaillés de vos horaires de base, hors jours fériés ; le panneau « tâches quotidiennes » au-dessus du tableau permet de choisir « Tous les jours » ou d'arrêter la répétition. Une tâche supprimée du Journal n'est pas recréée le même jour.

## Journal des erreurs

**Paramètres**, **Journal des erreurs** liste les échecs de connexion et de service : Centreon, iTop, DefectDojo, Google Agenda, Gemini, Veille, flux RSS et recherche de mises à jour. Chaque ligne donne la date, le module, l'opération, le nom du serveur et le message.

Le fichier `vesper-errors.log` est enregistré à côté du coffre, en clair, et limité à environ 500 Ko. Il ne contient ni identifiant, ni mot de passe, ni clé, ni contenu du coffre : les formes de clés connues sont masquées par sécurité. **Copier le journal** permet de le joindre à un signalement.

Si l'interface ne démarre pas correctement, la cause s'affiche sur l'écran de verrouillage et s'enregistre aussi dans ce fichier, avec la version du moteur d'affichage, sans qu'il soit nécessaire de déverrouiller Vesper.

## Paramètres

Les changements sont enregistrés automatiquement, et la mention « Enregistré » le confirme à côté du titre de la rubrique.

- **Vue d'ensemble :** l'état de chaque rubrique en un coup d'œil (thème, onglets, horaires, sauvegarde, Gemini, connexions…), avec un rappel quand un réglage est conseillé, comme un dossier de secours.
- **Recherche :** le champ « Rechercher un réglage » trouve un réglage par son nom, ouvre la bonne rubrique et met le champ en évidence.
- **Pastilles :** un point vert dans le menu signale les services configurés.
- **Valeurs par défaut :** chaque rubrique d'usage courant a un bouton pour rétablir ses réglages par défaut, avec la possibilité d'annuler.

## Modules en bêta

Ces modules portent la mention **Bêta** dans l'application : ils n'ont été testés qu'avec des serveurs simulés, pas encore sur de vrais serveurs.

- Analyse CVE (fiche NVD et Gemini), analyse en lot et suivi DefectDojo
- Google Agenda
- Centreon
- iTop
- DefectDojo

La liste figure aussi dans **Paramètres**, **À propos**.

## Calendrier et Google Agenda

L'onglet **Suivi de travail** propose une vue **Calendrier** : un mois complet avec les pointages, les jours fériés et les vacances scolaires. Un clic sur un jour affiche son détail.

La connexion à Google Agenda est facultative et se fait en lecture seule, avec la portée `calendar.readonly`. Elle se configure dans **Paramètres**, **Google Agenda**, avec un projet Google Cloud personnel : API Google Calendar activée, application publiée et client de type *Application de bureau*. En mode Test, Google coupe l'accès au bout de 7 jours.

L'ID client, le code secret et le jeton restent dans le coffre chiffré et ne figurent pas dans les exports. Les évènements restent en mémoire, sont effacés au verrouillage et ne sont jamais transmis à Gemini.

## Centreon et iTop

Ces connexions sont facultatives. Elles se configurent dans l'assistant de première ouverture, ou dans **Paramètres**, **Centreon et iTop**.

- **Centreon** (API REST v2) : les alertes critiques non traitées s'affichent au-dessus du Check up et se reportent en un clic. **Historique 30 jours** montre, par service ou par serveur, le nombre de jours en alerte et une frise des 30 derniers jours, à partir des alertes relevées par Vesper à chaque lecture et des lignes du Check up.
- **iTop** (API REST/JSON) : les demandes et les incidents ouverts s'affichent dans le Journal, chacun avec sa propre requête OQL modifiable, et un filtre Tout, Demandes ou Incidents. **Préparer** remplit le formulaire, à compléter puis valider. Le compte doit avoir le profil *REST Services User*.

Vesper ne fait que lire : il ne modifie jamais les alertes ni les tickets. Les accès restent dans le coffre chiffré et ne figurent pas dans les exports. Les requêtes partent directement du poste vers l'adresse saisie, sans proxy ni redirection, et les résultats ne sont gardés qu'en mémoire. Seul ce que vous reportez est enregistré dans le coffre. Une tâche ajoutée au Journal peut figurer dans un compte rendu Gemini si vous en générez un : l'envoi reste soumis à votre relecture et aux termes masqués.

Un certificat que le poste ne reconnaît pas est refusé tant que vous n'avez pas validé son empreinte SHA-256.

## Analyse CVE et DefectDojo

L'onglet **Analyse CVE** est désactivé par défaut. Il s'active dans l'assistant ou dans **Paramètres**, **Onglets et démarrage**.

1. Saisissez l'identifiant CVE, l'outil et la version installée.
2. Vesper lit la fiche publique de la NVD (description, CVSS, CWE, versions vulnérables, catalogue CISA KEV, références).
3. Gemini rédige une fiche en français à partir de ces données : résumé, versions affectées, version installée concernée ou non, conditions d'exploitation, impact, correctif, contournement et recommandations. Le score CVSS et la CWE affichés sont ceux de la NVD.
Depuis l'onglet **Veille**, section Vulnérabilités, le bouton **Analyser** ouvre l'analyse avec la CVE et le produit déjà remplis, et reprend la version de votre dernière analyse de ce produit.

4. Après relecture, **Préparer l'envoi vers DefectDojo** ouvre un panneau en deux étapes :
   - **Destinations et serveurs** : pour chaque destination, produit › engagement › test, puis les endpoints du produit à cocher (filtre, Tout cocher, Aucun ; **Ajouter** crée un nouvel endpoint et le coche). **+ Ajouter une destination** permet d'appliquer la même CVE à plusieurs destinations : un finding est créé dans chacune, avec ses propres serveurs. La première destination peut être retenue par défaut. Après un envoi, **Autre destination…** envoie la même analyse ailleurs.
   - **Finding** : titre, gravité en un clic, version en production → **version de remédiation** (préremplie avec la version corrigée trouvée par l'analyse), date de publication, Actif et Vérifié. Le texte complet (description, correctif, impact, références) reste modifiable dans **Texte du finding**.
   
   Une barre en bas résume ce qui sera envoyé. Vesper cherche d'abord un finding existant pour cette CVE dans chaque test choisi, puis crée le finding par l'API v2. La version de remédiation est transmise dans les champs `planned_remediation_version` et `fix_version` (avec `fix_available`), et les endpoints cochés sont rattachés au finding. Ces champs existent dans les versions récentes de DefectDojo ; une version plus ancienne les ignore.

**Analyse en lot :** collez un bulletin, un e-mail ou une liste ; Vesper repère jusqu'à 25 identifiants CVE et les analyse un par un (environ 10 secondes chacun, à cause de la limite de la NVD). Sans outil indiqué, il cherche dans l'inventaire le produit cité par chaque fiche NVD et reprend sa version. Le résultat est un tableau trié par pertinence (version concernée, puis score CVSS), avec un envoi groupé vers DefectDojo de la sélection, qui ignore les CVE déjà présentes dans le test.

**Suivi DefectDojo :** la vue **Suivi DefectDojo** relit l'état des findings envoyés depuis Vesper (actif, vérifié, corrigé, risque accepté, faux positif, hors périmètre, doublon, introuvable), avec un résumé et un lien vers chaque finding.

Seuls l'identifiant, l'outil, la version et la fiche NVD publique sont transmis à Gemini. La connexion DefectDojo (adresse, clé API v2 et test de destination) se configure dans **Paramètres**, **Connexions**. Elle suit les mêmes règles que Centreon et iTop : accès dans le coffre, connexion directe sans proxy ni redirection, validation de l'empreinte d'un certificat non reconnu. Les analyses sont conservées dans le coffre, 60 au maximum.

## Mises à jour

**Paramètres**, **À propos**, **Rechercher des mises à jour** compare la version de l'application (`appVersion` dans `main.go`) à la dernière *Release* GitHub. L'étiquette doit suivre la forme `v1.3.0`. Vesper ne contacte GitHub que lors du clic et n'installe rien automatiquement. Pour un dépôt privé, un jeton GitHub en lecture seule est nécessaire. Il est conservé dans le coffre.

## Compiler depuis les sources

Go 1.23 ou plus récent est nécessaire. Les dépendances sont incluses dans `third/`, aucun téléchargement n'est donc requis.

Sous Windows PowerShell :

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-H windowsgui -s -w" -o Vesper.exe .
```

Depuis Linux ou macOS :

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o Vesper.exe .
```

Créer les deux livrables, avec NSIS installé :

```bash
cp Vesper.exe Vesper-Portable.exe
makensis -DSRC=$PWD -DBIN=$PWD/Vesper.exe -DOUTFILE=$PWD/Vesper-Setup.exe installer/vesper.nsi
```

Lancer les tests du coffre :

```bash
go test .
```

## Architecture

Vesper est un petit serveur Go qui écoute sur `127.0.0.1:47613`. Il affiche l'interface dans une fenêtre native WebView2 et s'arrête à sa fermeture. Si WebView2 n'est pas disponible, il ouvre une fenêtre Edge ou Chrome et s'arrête quelques secondes après sa fermeture. La clé n'existe qu'en mémoire pendant que le coffre est ouvert.

| Fichier | Rôle |
| --- | --- |
| `main.go` | Serveur local, routes de l'API et lancement |
| `window_windows.go` | Fenêtre native WebView2 et instance unique |
| `shots.go` | Liste et affichage des captures d'écran |
| `favs.go` | Ouverture des favoris |
| `veille.go`, `veille_test.go` | Requêtes vers les services publics de veille |
| `rss.go`, `rss_test.go` | Récupération et lecture des flux, et leurs tests |
| `autostart_windows.go` | Lancement avec Windows et sélecteur de dossier |
| `installer/vesper.nsi` | Script de l'installateur |
| `vault.go` | Coffre chiffré, migrations et sauvegardes |
| `vault_test.go` | Tests du cycle de vie, de la falsification et de la migration |
| `app.html` | Interface complète, intégrée à l'exécutable à la compilation |
| `conn.go` | Connexions Centreon, iTop et DefectDojo : coffre, certificats, appel direct sans proxy |
| `itopticket.go` | Tickets iTop : lecture, actions (réponse, affectation, résolution…), création, pièces jointes |
| `itopmedia.go` | Images des tickets iTop (images intégrées, envoi d'images) et photos de profil |
| `itopinv.go` | Import de l'inventaire depuis iTop |
| `dojo.go` | DefectDojo : destinations, endpoints, envoi des findings (version de remédiation), suivi |
| `images.go` | Images du journal, des tâches et des notes, chiffrées avec la clé du coffre |
| `gcal.go` | Lecture de Google Agenda |
| `errlog.go` | Journal des erreurs, avec masquage des secrets |
| `notify_windows.go`, `sound.go` | Notifications Windows et sons |
| `debugproc*.go` | Onglet Debug : enregistreur de l'utilisation des processus |
| `eventlog*.go` | Onglet Debug : lecture de l'Observateur d'événements |
| `msg_windows.go`, `msg_other.go` | Affichage des erreurs fatales |
| `resource_windows_amd64.syso`, `icon.ico`, `versioninfo.json`, `vesper.manifest` | Icône, version et manifeste de l'exécutable |
| `assets/` | Icône de Vesper en SVG et en PNG |
| `third/` | Sources de `golang.org/x/crypto`, `golang.org/x/sys`, `jchv/go-webview2` et `jchv/go-winloader` |

## Limites connues

- La fenêtre native, l'installateur, le lancement avec Windows, le sélecteur de dossier, les notifications, les sons et l'onglet Debug n'ont pas encore été validés sous Windows.
- Les modules iTop (tickets, photos, images) et DefectDojo (destinations multiples, endpoints, version de remédiation) n'ont été testés qu'avec des serveurs simulés. La version de remédiation (`planned_remediation_version`, `fix_version`) et les photos de profil demandent des versions récentes de DefectDojo et d'iTop.
- Le suivi de travail ne gère pas les congés ni les jours fériés, et une plage ne peut pas passer minuit.
- Changer les horaires de base recalcule aussi les jours passés.
- Les exécutables ne sont pas signés. AppLocker ou un antivirus peuvent les bloquer.
- Les versions portable et installée utilisent le même port : une seule peut être ouverte à la fois.
- Une alerte oubliée lors d'un contrôle apparaît comme absente du contrôle suivant.
- Les sujets récurrents dépendent de noms proches : deux formulations différentes comptent comme deux sujets.
- Le compte rendu Gemini peut contenir des erreurs : vérifiez les chiffres avant diffusion.
