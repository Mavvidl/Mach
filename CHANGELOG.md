# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/),
et ce projet suit [Semantic Versioning](https://semver.org/lang/fr/).

## [Unreleased]

### Ajouté

- Détection des processus liés (`process_info.rs`) :
  - Linux : comparaison par `dev` + inode (liens durs, symlinks et fichiers
    supprimés mais encore ouverts), mode d'ouverture des descripteurs
    (lecture, écriture, lecture/écriture) via `/proc/[pid]/fdinfo`, fichiers
    mappés en mémoire via `/proc/[pid]/maps`.
  - Windows : utilisation de l'API Restart Manager (preuve directe d'un handle
    détenu par une application ou un service) à la place de la seule
    heuristique de nom.
  - Toutes plateformes : détection du fichier comme exécutable du processus,
    comme dossier courant (`cwd`) et dans les arguments de ligne de commande
    (chemins relatifs résolus, formes `--option=chemin` gérées).
  - Chaque processus expose `name`, `exe`, `cmdline` et `relations` (type de
    lien, détail, caractère direct ou indice).
  - Nouvelle fonction `find_related_processes_report` : renvoie aussi le nombre
    de processus inaccessibles et des notes sur les limites de collecte.
- Détection de type de fichier (`file_info.rs`) :
  - En-têtes analysés directement : ELF (classe, endianness, architecture,
    ABI, interpréteur, exécutable PIE ou bibliothèque), PE Windows (EXE/DLL,
    architecture, sous-système, assembly .NET) et Mach-O.
  - Nouveaux formats : PDF (version), SQLite, raccourci `.lnk`, journal
    `.evtx`, documents OLE2 (doc, xls, ppt, msi), et archives ZIP précisées
    (JAR, WAR, APK, wheel, VSIX, NuGet).
  - Analyse du texte : encodage (UTF-8, BOM, UTF-16, 8 bits), fins de ligne,
    PEM (clé privée ou publique, certificat, protection par mot de passe,
    chaînes), clés publiques SSH, shebang avec interpréteur, JSON validé,
    HTML, SVG, XML, plist, unités systemd, `.reg`, batch, YAML, INI/TOML,
    `.env`, CSV/TSV et fichiers de configuration connus (`sshd_config`,
    `fstab`, etc.).
  - Nouveaux champs `category`, `details` et `extension_mismatch` (extension
    qui ne correspond pas au contenu réel).
  - Entropie indiquée pour les binaires non reconnus.
  - Gestion des fichiers spéciaux (dossiers, FIFO, sockets, périphériques,
    liens symboliques cassés, fichiers vides) sans les ouvrir.
- Dépendance `windows-sys` (Windows uniquement, fonctionnalités `Win32_Foundation`
  et `Win32_System_RestartManager`).
- Sortie texte et JSON : catégorie du fichier, détails du type (`type_details`)
  et avertissement `extension_mismatch`, pour la commande historique comme
  pour `inspect`.
- `inspect` : notes sur les limites de collecte des processus
  (`process_collection_notes`) et détail des relations de chaque processus.
- `graph` : une relation par lien observé (descripteur ouvert, fichier mappé,
  exécutable, dossier courant, verrou Windows, argument de commande), chacune
  avec sa confiance, sa nature (directe ou déduite) et sa limite.
- `impact` : un constat par lien processus, avec la même échelle de confiance.
- Module `roots.rs` : résolution unique des racines de scan (existantes,
  ignorées, répertoire courant par défaut, répertoires système de `impact`).
- `ARCHITECTURE.md` : découpage en couches et conventions pour ajouter des
  commandes ou des collecteurs.

### Modifié

- `ProcessEntry.confirmed` vaut `true` dès qu'au moins une relation est une
  preuve directe.
- Les processus sont triés : preuves directes d'abord, puis par PID.
- Sous Windows, la détection de processus n'est plus limitée à une heuristique
  sur le nom et la ligne de commande pour les fichiers (hors dossiers).
- Une extension numérique (par exemple `.so.6`) n'est plus signalée comme
  incohérente avec le contenu.
- JSON de `inspect` : `file_type` expose maintenant tous les champs de
  `TypeInfo` (`extension_description`, `category`, `details`,
  `extension_mismatch`) en plus de ceux existants. Les champs ajoutés sont
  omis quand ils sont vides.
- JSON des processus : champs `name`, `exe`, `cmdline` et `relations` ajoutés
  (`inspect`, `who`, `-p`). Les champs existants sont conservés.
- Sortie texte : la colonne « dernier accès » des processus devient « démarré »,
  car elle affiche la date de démarrage du processus.
- Les libellés de confiance, de nature et de limite d'une relation processus
  sont centralisés (`Relation::confidence`, `nature`, `limitation`) au lieu
  d'être dupliqués dans `graph` et `impact`.
- La sérialisation du type de fichier utilise directement `TypeInfo` (suppression
  du résumé dupliqué dans `inspect`).

### Corrigé

- La détection de texte ne échoue plus quand un caractère UTF-8 est coupé à la
  fin de l'échantillon lu.
- L'ouverture d'un fichier spécial (FIFO notamment) ne peut plus bloquer
  l'analyse de type.

## [1.1.0] - 2026-10-19

### Ajouté

- Historique local SQLite par instantanés, empreintes SHA-256 et détection des
  changements de contenu, permissions, propriétaire et métadonnées disponibles.
- Analyse d'impact, indicateurs d'anomalie explicables et graphe de relations
  distinguant observations directes et inférences.
- Commandes `inspect`, `who`, `refs`, `graph` et `anomaly` avec rapports JSON.
- Migration automatique des bases d'historique existantes.

### Modifié

- Le workflow de release teste et démarre les binaires Linux et Windows avant
  de les joindre à la release.

## [0.1.0] - 2026-08-10

### Ajouté

- Détection d'extension et de type de fichier (`-t/--type`) via `infer` +
  heuristiques texte (clés PEM/OpenSSH, JSON, YAML, scripts).
- Détection des processus liés à un fichier (`-p/--process`) :
  - preuve directe via `/proc/[pid]/fd` sur Linux,
  - heuristique nom/ligne de commande sur Windows.
- Détection de la dernière utilisation et de l'usage actif (`-u/--usage`).
- Scan de répertoires pour trouver les références au fichier
  (`-s/--scan`, `-c/--call`).
- Sortie JSON (`-j/--json`).
- CI GitHub Actions (build + tests Linux/Windows, fmt, clippy).
- Workflow de release automatique avec binaires attachés.