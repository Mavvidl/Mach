# Architecture de mach

Ce document décrit le découpage du code et les conventions à suivre pour
ajouter une commande ou une source de données sans dupliquer de logique.

## Trois couches

```
main.rs / cli.rs           Entrée : parsing CLI, routage des commandes
        │
        ▼
Commandes (rapports)       inspect · graph · impact · anomaly · history · who · refs
        │                  Assemblent des collectes, ajoutent confiance et limites,
        │                  puis affichent (texte) ou sérialisent (JSON).
        ▼
Collecteurs (faits bruts)  file_info · process_info · scan · usage · history
                           Observent le système. Aucune interprétation.
```

Règles :

1. **Un collecteur ne décide pas d'une conclusion.** Il renvoie ce qu'il a
   observé, avec son niveau de preuve (`direct`, indice) et ses limites.
2. **Une commande ne relit pas le système si un collecteur l'a déjà fait.**
   `inspect` collecte une fois puis passe les résultats à `graph`
   (`build_with_evidence`) au lieu de recollecter.
3. **Le vocabulaire de confiance est défini à un seul endroit** :
   - relations processus : `process_info::Relation` (`confidence`, `nature`,
     `graph_label`, `limitation`, `describe`) ;
   - références textuelles : `impact::reference_finding` et
     `graph::add_reference` (à factoriser dans un module `evidence` si une
     troisième commande en a besoin).

## Modules transverses

| Module | Rôle |
|--------|------|
| `roots.rs` | Résolution des racines de scan (existantes, ignorées, défauts). |
| `process_info.rs` | Processus liés : `/proc` + `exe`/`cwd`/arguments (Linux), Restart Manager (Windows). |
| `file_info.rs` | Type réel d'un fichier : en-têtes, texte, extension. `TypeInfo` est sérialisable tel quel. |
| `output.rs` | Sortie de la forme historique `mach <fichier> [flags]`. |

## Ajouter une commande

1. Ajouter la variante dans `cli.rs` et le routage dans `main.rs`.
2. Créer `src/<commande>.rs` avec une fonction
   `analyze(...) -> Result<(), Box<dyn Error>>`.
3. Réutiliser les collecteurs et `ScanRoots`, ne pas réécrire de parcours.
4. Produire un rapport `Serialize` ; l'affichage texte est une fonction
   séparée (`print_text`) qui ne fait que lire ce rapport.
5. Toute conclusion porte une **confiance**, une **nature** (directe ou
   déduite) et une **limite**.

## Ajouter une source de preuve processus

1. Dans `process_info.rs`, ajouter une fonction qui remplit
   `hits: BTreeMap<u32, Vec<Relation>>` (voir `linux_scan` ou `win::scan`).
2. Choisir un `kind` stable (chaîne) et `direct = true` seulement si l'OS
   fournit la preuve.
3. Déclarer le `kind` dans `Relation::{graph_label, source_label, limitation}`.
   Aucune autre commande n'a besoin d'être modifiée.

## Ajouter un type de fichier reconnu

1. Détection binaire : nouvelle fonction `detect_*` dans `file_info.rs`,
   chaînée dans `analyze` avant `detect_infer`. Renseigner `expect(&[...])`
   pour que l'incohérence extension/contenu soit évaluée.
2. Détection texte : ajouter une branche dans `sniff_text`.
3. Ajouter un test unitaire dans `file_info.rs`.

## Tests

- Unitaires dans le module concerné (`#[cfg(test)]`), sans accès réseau.
- Les comportements dépendant de l'OS (`/proc`, Restart Manager) se testent à
  la main, avec un fichier réellement ouvert, avant une release.
- Avant chaque PR : `cargo fmt`, `cargo clippy`, `cargo test`.

## Pistes d'évolution

- Module `evidence` partagé pour les références textuelles (confiance,
  limite), aujourd'hui répété entre `impact` et `graph`.
- Trait `Collector` si le nombre de sources de preuve grandit.
- Rapport JSON versionné (`schema_version`) pour stabiliser les intégrations.