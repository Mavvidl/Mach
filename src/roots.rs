//! Résolution centralisée des racines de scan.
//!
//! Avant ce module, `inspect`, `graph`, `impact` et `refs` refaisaient chacun
//! le tri entre racines existantes et ignorées, et `impact` portait seul les
//! répertoires système par défaut.

use std::io;
use std::path::PathBuf;

/// Racines de scan triées : celles qu'on peut parcourir et celles ignorées.
#[derive(Debug, Clone, Default)]
pub struct ScanRoots {
    pub existing: Vec<PathBuf>,
    pub skipped: Vec<String>,
}

impl ScanRoots {
    pub fn resolve(roots: &[PathBuf]) -> Self {
        let mut resolved = ScanRoots::default();
        for root in roots {
            if root.is_dir() {
                resolved.existing.push(root.clone());
            } else {
                resolved.skipped.push(root.display().to_string());
            }
        }
        resolved
    }

    pub fn existing_display(&self) -> Vec<String> {
        self.existing
            .iter()
            .map(|root| root.display().to_string())
            .collect()
    }
}

/// Répertoire courant quand aucune racine n'est fournie.
pub fn current_dir_if_empty(roots: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    if roots.is_empty() {
        Ok(vec![std::env::current_dir()?])
    } else {
        Ok(roots.to_vec())
    }
}

/// Répertoires système analysés par défaut par `impact`.
pub fn system_defaults() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        [
            "/etc",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
            "/usr/local/etc",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .map(|path| vec![PathBuf::from(path)])
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_existing_and_skipped_roots() {
        let existing = std::env::temp_dir();
        let missing = existing.join("mach-dossier-inexistant-xyz");
        let roots = ScanRoots::resolve(&[existing.clone(), missing.clone()]);
        assert_eq!(roots.existing, vec![existing]);
        assert_eq!(roots.skipped, vec![missing.display().to_string()]);
    }

    #[test]
    fn falls_back_to_current_dir_when_empty() {
        let roots = current_dir_if_empty(&[]).unwrap();
        assert_eq!(roots.len(), 1);
    }
}
