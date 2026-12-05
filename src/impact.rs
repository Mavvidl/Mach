use crate::process_info;
use crate::roots::{self, ScanRoots};
use crate::scan::{self, ReferenceEvidence};
use serde::Serialize;
use std::error::Error;
use std::path::{Path, PathBuf};

const CAVEAT: &str =
    "Une référence textuelle ou un nom de service candidat ne prouve pas une dépendance effective.";

#[derive(Debug, Serialize)]
struct Finding {
    kind: String,
    subject: String,
    evidence: String,
    confidence: &'static str,
    interpretation: String,
}

#[derive(Serialize)]
struct Consequence {
    scenario: String,
    assessment: String,
    confidence: &'static str,
}

#[derive(Serialize)]
struct ImpactReport {
    target: String,
    scan_roots: Vec<String>,
    skipped_scan_roots: Vec<String>,
    caveat: &'static str,
    findings: Vec<Finding>,
    possible_consequences: Vec<Consequence>,
}

pub fn analyze(path: &Path, scan_roots: &[PathBuf], json: bool) -> Result<(), Box<dyn Error>> {
    if !path.is_file() {
        return Err(format!(
            "la cible '{}' n'est pas un fichier accessible",
            path.display()
        )
        .into());
    }
    let target = path.canonicalize()?;
    let requested = if scan_roots.is_empty() {
        roots::system_defaults()
    } else {
        scan_roots.to_vec()
    };
    let resolved = ScanRoots::resolve(&requested);
    let mut findings = Vec::new();

    for process in process_info::find_related_processes(&target) {
        for relation in &process.relations {
            findings.push(Finding {
                kind: if relation.direct {
                    "processus actif".to_string()
                } else {
                    "indice de processus".to_string()
                },
                subject: format!("{} (pid {}, {})", process.name, process.pid, process.user),
                evidence: relation.describe_source(),
                confidence: relation.confidence(),
                interpretation: relation.limitation().to_string(),
            });
        }
    }

    let references = scan::find_reference_evidence(&resolved.existing, &target);
    for reference in references {
        findings.push(reference_finding(reference));
    }

    let consequences = vec![Consequence {
        scenario: "Modification, déplacement ou suppression".to_string(),
        assessment: if findings.is_empty() {
            "Aucune relation observable n'a été trouvée dans les processus contrôlés et les répertoires analysés. Cela ne prouve pas l'absence de consommateurs.".to_string()
        } else {
            "Un consommateur peut être affecté si la relation observée est effective; valider le comportement du consommateur avant toute modification.".to_string()
        },
        confidence: "faible; conséquences conditionnelles, aucune dépendance indispensable établie",
    }];
    let report = ImpactReport {
        target: target.display().to_string(),
        scan_roots: resolved.existing_display(),
        skipped_scan_roots: resolved.skipped.clone(),
        caveat: CAVEAT,
        findings,
        possible_consequences: consequences,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Analyse d'impact : {}", report.target);
        println!(
            "Répertoires analysés : {}",
            if report.scan_roots.is_empty() {
                "aucun".to_string()
            } else {
                report.scan_roots.join(", ")
            }
        );
        if !report.skipped_scan_roots.is_empty() {
            println!(
                "Répertoires ignorés (absents ou inaccessibles) : {}",
                report.skipped_scan_roots.join(", ")
            );
        }
        println!("Précaution : {}", report.caveat);
        if report.findings.is_empty() {
            println!("Aucune relation observable trouvée.");
        }
        for finding in &report.findings {
            println!(
                "- [{}] {} — {} ({})",
                finding.kind, finding.subject, finding.evidence, finding.confidence
            );
            println!("  {}", finding.interpretation);
        }
        for consequence in &report.possible_consequences {
            println!(
                "Conséquence possible : {}. {} [{}]",
                consequence.scenario, consequence.assessment, consequence.confidence
            );
        }
    }
    Ok(())
}

fn reference_finding(reference: ReferenceEvidence) -> Finding {
    let extension = Path::new(&reference.source)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let (kind, confidence, interpretation) = if extension == "service" {
        (
            "service candidat",
            "faible",
            "Le fichier d'unité contient une mention; cela ne confirme ni chargement ni dépendance active." ,
        )
    } else if matches!(
        extension.as_str(),
        "sh" | "bash" | "zsh" | "py" | "rb" | "pl" | "ps1"
    ) {
        (
            "référence de script",
            if reference.exact_path { "modéré" } else { "faible" },
            "Le texte du script contient ce chemin ou ce nom; l'exécution de cette branche n'est pas prouvée." ,
        )
    } else if matches!(
        extension.as_str(),
        "conf" | "cfg" | "ini" | "yaml" | "yml" | "toml" | "json" | "xml"
    ) {
        (
            "référence de configuration",
            if reference.exact_path { "modéré" } else { "faible" },
            "Le texte de configuration contient ce chemin ou ce nom; cela ne prouve pas que l'application le consomme." ,
        )
    } else if reference.exact_path {
        (
            "référence de chemin",
            "modéré",
            "Le chemin littéral apparaît dans un fichier texte; une référence seule ne prouve pas l'usage." ,
        )
    } else {
        (
            "mention de nom",
            "faible",
            "Le nom apparaît dans un fichier texte; il peut s'agir d'une mention sans lien fonctionnel." ,
        )
    };
    Finding {
        kind: kind.to_string(),
        subject: reference.source,
        evidence: format!("ligne {} : {}", reference.line, reference.excerpt),
        confidence,
        interpretation: interpretation.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::reference_finding;
    use crate::scan::ReferenceEvidence;

    #[test]
    fn service_mentions_are_never_reported_as_confirmed_dependencies() {
        let finding = reference_finding(ReferenceEvidence {
            source: "/etc/systemd/system/example.service".to_string(),
            line: 4,
            excerpt: "ExecStart=/usr/bin/example".to_string(),
            exact_path: true,
        });
        assert_eq!(finding.kind, "service candidat");
        assert_eq!(finding.confidence, "faible");
        assert!(finding.interpretation.contains("ne confirme"));
    }

    #[test]
    fn configuration_references_are_not_called_dependencies() {
        let finding = reference_finding(ReferenceEvidence {
            source: "/etc/example.conf".to_string(),
            line: 2,
            excerpt: "file=/var/lib/example.db".to_string(),
            exact_path: true,
        });
        assert_eq!(finding.kind, "référence de configuration");
        assert_eq!(finding.confidence, "modéré");
        assert!(finding.interpretation.contains("ne prouve pas"));
    }
}
