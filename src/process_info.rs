use chrono::{Local, TimeZone};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

/// Une façon dont un processus est lié au fichier ciblé.
#[derive(Debug, Clone, Serialize)]
pub struct Relation {
    /// open_fd | mapped | executable | working_dir | restart_manager
    /// | command_line | command_line_name
    pub kind: &'static str,
    pub detail: Option<String>,
    /// true = preuve directe fournie par l'OS, false = indice (heuristique)
    pub direct: bool,
}

/// Interprétation d'une relation : un seul endroit définit confiance, nature,
/// libellés et limites, réutilisés par `who`, `inspect`, `graph` et `impact`.
impl Relation {
    pub fn confidence(&self) -> &'static str {
        if self.direct {
            "élevé"
        } else if self.kind == "command_line" {
            "modéré"
        } else {
            "faible"
        }
    }

    pub fn nature(&self) -> &'static str {
        if self.direct {
            "directe"
        } else {
            "déduite"
        }
    }

    /// Verbe de la relation « fichier -> processus » pour le graphe.
    pub fn graph_label(&self) -> &'static str {
        match self.kind {
            "open_fd" => "ouvert par",
            "mapped" => "mappé en mémoire par",
            "executable" => "exécuté comme",
            "working_dir" => "dossier courant de",
            "restart_manager" => "verrouillé par",
            "command_line" => "passé en argument à",
            _ => "nom présent dans la commande de",
        }
    }

    pub fn source_label(&self) -> &'static str {
        match self.kind {
            "open_fd" => "descripteur observé dans /proc",
            "mapped" => "mappage mémoire observé dans /proc",
            "executable" => "exécutable du processus",
            "working_dir" => "dossier courant du processus",
            "restart_manager" => "Windows Restart Manager",
            "command_line" => "argument de la ligne de commande",
            _ => "nom présent dans la ligne de commande",
        }
    }

    pub fn limitation(&self) -> &'static str {
        match self.kind {
            "command_line" => {
                "Le chemin figure dans les arguments; le processus n'a pas forcément le fichier ouvert."
            }
            "command_line_name" => {
                "Correspondance de nom uniquement; aucune ouverture du fichier n'est prouvée."
            }
            _ => "Observé au moment du contrôle; ce n'est pas une dépendance permanente.",
        }
    }

    /// Source + détail, pour les rapports.
    pub fn describe_source(&self) -> String {
        match &self.detail {
            Some(d) => format!("{} — {d}", self.source_label()),
            None => self.source_label().to_string(),
        }
    }

    /// Ligne courte pour l'affichage texte : `open_fd (direct) : fd 3 (lecture)`.
    pub fn describe(&self) -> String {
        let level = if self.direct { "direct" } else { "indice" };
        match &self.detail {
            Some(d) => format!("{} ({level}) : {d}", self.kind),
            None => format!("{} ({level})", self.kind),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub user: String,
    pub status: String,
    /// Date de DÉMARRAGE du processus (nom conservé pour compatibilité JSON).
    pub last_used: String,
    /// true si au moins une relation est une preuve directe.
    pub confirmed: bool,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub relations: Vec<Relation>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProcessReport {
    pub entries: Vec<ProcessEntry>,
    /// Nombre de processus dont on n'a pas pu lire les infos (permissions).
    pub inaccessible: usize,
    /// Limites de collecte à afficher à l'utilisateur.
    pub notes: Vec<String>,
}

/// API historique : renvoie seulement la liste.
pub fn find_related_processes(path: &Path) -> Vec<ProcessEntry> {
    find_related_processes_report(path).entries
}

/// API complète : liste + limites de collecte.
///
/// Linux   : /proc/[pid]/fd (comparaison dev+inode, donc robuste aux liens
///           durs/symboliques et aux fichiers supprimés), /proc/[pid]/maps
///           (bibliothèques mappées), exe, cwd, arguments.
/// Windows : Restart Manager (API documentée, preuve directe d'un handle),
///           + exe, cwd, arguments.
pub fn find_related_processes_report(path: &Path) -> ProcessReport {
    let target = Target::new(path);
    let mut report = ProcessReport::default();

    if !target.exists {
        report
            .notes
            .push("Le fichier n'existe pas ou n'est pas accessible : seuls les indices de ligne de commande sont possibles.".into());
    }

    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );

    let mut hits: BTreeMap<u32, Vec<Relation>> = BTreeMap::new();

    #[cfg(target_os = "linux")]
    {
        report.inaccessible = linux_scan(&target, &mut hits);
        if report.inaccessible > 0 {
            report.notes.push(format!(
                "{} processus non lisibles (permissions) : relancer en root pour une couverture complète.",
                report.inaccessible
            ));
        }
    }

    #[cfg(windows)]
    {
        match win::scan(&target, &mut hits) {
            Ok(()) => {}
            Err(e) => report.notes.push(format!(
                "Restart Manager indisponible ({e}) : repli sur les indices de ligne de commande."
            )),
        }
        report.notes.push(
            "Windows : Restart Manager ne voit que les handles pris par des applications/services, pas ceux des processus protégés.".into(),
        );
    }

    generic_scan(&target, &system, &mut hits);

    let users = Users::new_with_refreshed_list();
    let mut entries: Vec<ProcessEntry> = hits
        .into_iter()
        .map(|(pid, relations)| build_entry(pid, &system, &users, relations))
        .collect();
    entries.sort_by(|a, b| b.confirmed.cmp(&a.confirmed).then(a.pid.cmp(&b.pid)));
    report.entries = entries;
    report
}

// ---------------------------------------------------------------- cible

struct Target {
    path: PathBuf,
    norm: String,
    file_name_lower: String,
    is_dir: bool,
    exists: bool,
    #[cfg(target_os = "linux")]
    dev: u64,
    #[cfg(target_os = "linux")]
    ino: u64,
}

impl Target {
    fn new(path: &Path) -> Self {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let meta = fs::metadata(&canonical).ok();
        #[allow(unused_mut)]
        let mut t = Target {
            norm: norm(&canonical),
            file_name_lower: canonical
                .file_name()
                .map(|f| f.to_string_lossy().to_lowercase())
                .unwrap_or_default(),
            is_dir: meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
            exists: meta.is_some(),
            path: canonical,
            #[cfg(target_os = "linux")]
            dev: 0,
            #[cfg(target_os = "linux")]
            ino: 0,
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(m) = &meta {
                t.dev = m.dev();
                t.ino = m.ino();
            }
        }
        t
    }
}

/// Chemin normalisé pour comparaison (préfixe \\?\ retiré, minuscules sous Windows).
fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().into_owned();
    let s = s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s);
    if cfg!(windows) {
        s.replace('/', "\\").to_lowercase()
    } else {
        s
    }
}

// ------------------------------------------------- scan multiplateforme

fn generic_scan(target: &Target, system: &System, hits: &mut BTreeMap<u32, Vec<Relation>>) {
    let self_pid = std::process::id();

    for (pid, process) in system.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid {
            continue;
        }

        // 1. Le fichier est l'exécutable du processus
        if let Some(exe) = process.exe() {
            if norm(exe) == target.norm {
                push(hits, pid_u32, "executable", Some("le processus est ce fichier".into()), true);
            }
        }

        // 2. Le fichier (répertoire) est le dossier courant du processus
        if target.is_dir {
            if let Some(cwd) = process.cwd() {
                if norm(cwd) == target.norm {
                    push(hits, pid_u32, "working_dir", None, true);
                }
            }
        }

        // 3. Arguments de la ligne de commande
        let cwd = process.cwd();
        for arg in process.cmd() {
            let arg = arg.to_string_lossy();
            match match_arg(target, &arg, cwd) {
                Some(true) => {
                    push(hits, pid_u32, "command_line", Some(truncate(&arg, 200)), false);
                    break;
                }
                Some(false) => {
                    push(hits, pid_u32, "command_line_name", Some(truncate(&arg, 200)), false);
                    break;
                }
                None => {}
            }
        }
    }
}

/// Some(true) = l'argument désigne exactement le fichier,
/// Some(false) = même nom de fichier mais chemin différent/indéterminé,
/// None = aucun rapport.
fn match_arg(target: &Target, arg: &str, cwd: Option<&Path>) -> Option<bool> {
    if target.file_name_lower.is_empty() || !arg.to_lowercase().contains(&target.file_name_lower) {
        return None;
    }
    let rhs = arg.split_once('=').map(|(_, r)| r).unwrap_or(arg); // --config=/etc/x
    let mut name_only = false;
    for cand in [arg, rhs] {
        let p = Path::new(cand);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(c) = cwd {
            c.join(p)
        } else {
            p.to_path_buf()
        };
        let canon = fs::canonicalize(&full).unwrap_or(full);
        if norm(&canon) == target.norm {
            return Some(true);
        }
        if p.file_name()
            .map(|f| f.to_string_lossy().to_lowercase() == target.file_name_lower)
            .unwrap_or(false)
        {
            name_only = true;
        }
    }
    if name_only {
        Some(false)
    } else {
        None
    }
}

fn push(
    hits: &mut BTreeMap<u32, Vec<Relation>>,
    pid: u32,
    kind: &'static str,
    detail: Option<String>,
    direct: bool,
) {
    hits.entry(pid).or_default().push(Relation { kind, detail, direct });
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…")
    }
}

// ------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
fn linux_scan(target: &Target, hits: &mut BTreeMap<u32, Vec<Relation>>) -> usize {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    if !target.exists {
        return 0;
    }
    let mut inaccessible = 0usize;
    let self_pid = std::process::id();

    let proc_entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return 0,
    };

    for entry in proc_entries.flatten() {
        let pid: u32 = match entry.file_name().to_str().and_then(|s| s.parse().ok()) {
            Some(n) => n,
            None => continue,
        };
        if pid == self_pid {
            continue;
        }
        let base = entry.path();

        // --- descripteurs ouverts (comparaison dev + inode)
        match fs::read_dir(base.join("fd")) {
            Err(e) => {
                if e.kind() == ErrorKind::PermissionDenied {
                    inaccessible += 1;
                }
            }
            Ok(fds) => {
                for fd in fds.flatten() {
                    // metadata() suit le lien magique : donne l'inode réel,
                    // même si le fichier a été supprimé ou renommé.
                    let m = match fs::metadata(fd.path()) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    if m.dev() == target.dev && m.ino() == target.ino {
                        let num = fd.file_name().to_string_lossy().to_string();
                        let mode = fd_mode(&base.join("fdinfo").join(&num));
                        push(
                            hits,
                            pid,
                            "open_fd",
                            Some(format!("fd {num} ({mode})")),
                            true,
                        );
                    }
                }
            }
        }

        // --- fichiers mappés en mémoire (bibliothèques, mmap)
        if !target.is_dir {
            if let Ok(maps) = fs::read_to_string(base.join("maps")) {
                for line in maps.lines() {
                    let mut it = line.split_whitespace();
                    let _range = it.next();
                    let perms = it.next().unwrap_or("");
                    let _offset = it.next();
                    let dev = it.next().unwrap_or("");
                    let inode: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                    if inode == target.ino && inode != 0 && dev_matches(dev, target.dev) {
                        push(hits, pid, "mapped", Some(format!("mappé en mémoire ({perms})")), true);
                        break;
                    }
                }
            }
        }
    }
    inaccessible
}

/// "08:01" (hex major:minor, format de /proc/PID/maps) vs st_dev.
#[cfg(target_os = "linux")]
fn dev_matches(maps_dev: &str, st_dev: u64) -> bool {
    let Some((maj, min)) = maps_dev.split_once(':') else {
        return false;
    };
    let (Ok(maj), Ok(min)) = (u64::from_str_radix(maj, 16), u64::from_str_radix(min, 16)) else {
        return false;
    };
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    major == maj && minor == min
}

/// Mode d'ouverture d'un fd à partir de /proc/PID/fdinfo/N (champ `flags`, octal).
#[cfg(target_os = "linux")]
fn fd_mode(fdinfo: &Path) -> &'static str {
    let Ok(content) = fs::read_to_string(fdinfo) else {
        return "mode inconnu";
    };
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("flags:") {
            if let Ok(flags) = u32::from_str_radix(v.trim(), 8) {
                return match flags & 0o3 {
                    0 => "lecture",
                    1 => "écriture",
                    _ => "lecture/écriture",
                };
            }
        }
    }
    "mode inconnu"
}

// ----------------------------------------------------------- Windows

#[cfg(windows)]
mod win {
    use super::{push, Target};
    use std::collections::BTreeMap;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, RM_PROCESS_INFO,
    };

    const ERROR_MORE_DATA: u32 = 234;

    /// Restart Manager : API documentée qui liste les applications/services
    /// détenant un handle sur un fichier. C'est une preuve directe.
    /// Limite : fichiers uniquement (pas les dossiers).
    pub fn scan(
        target: &Target,
        hits: &mut BTreeMap<u32, Vec<super::Relation>>,
    ) -> Result<(), String> {
        if target.is_dir {
            return Err("les dossiers ne sont pas gérés".into());
        }
        if !target.exists {
            return Err("fichier introuvable".into());
        }
        unsafe {
            let mut session: u32 = 0;
            let mut key = [0u16; 33]; // CCH_RM_SESSION_KEY + 1
            let rc = RmStartSession(&mut session, 0, key.as_mut_ptr());
            if rc != 0 {
                return Err(format!("RmStartSession code {rc}"));
            }
            let result = query(session, target, hits);
            RmEndSession(session);
            result
        }
    }

    unsafe fn query(
        session: u32,
        target: &Target,
        hits: &mut BTreeMap<u32, Vec<super::Relation>>,
    ) -> Result<(), String> {
        // chemin sans préfixe \\?\ (non géré par Restart Manager)
        let raw = target.path.to_string_lossy().into_owned();
        let raw = raw.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(raw);
        let wide: Vec<u16> = std::ffi::OsStr::new(&raw)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let files = [wide.as_ptr()];

        let rc = RmRegisterResources(
            session,
            1,
            files.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        );
        if rc != 0 {
            return Err(format!("RmRegisterResources code {rc}"));
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;
        let mut rc = RmGetList(
            session,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reasons,
        );

        for _ in 0..3 {
            if rc == 0 && needed == 0 {
                return Ok(());
            }
            if rc != ERROR_MORE_DATA && rc != 0 {
                return Err(format!("RmGetList code {rc}"));
            }
            let cap = needed as usize + 4;
            let mut buf: Vec<RM_PROCESS_INFO> = (0..cap).map(|_| std::mem::zeroed()).collect();
            count = cap as u32;
            rc = RmGetList(
                session,
                &mut needed,
                &mut count,
                buf.as_mut_ptr(),
                &mut reasons,
            );
            if rc == 0 {
                for info in &buf[..count as usize] {
                    let end = info
                        .strAppName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strAppName.len());
                    let app = String::from_utf16_lossy(&info.strAppName[..end]);
                    push(
                        hits,
                        info.Process.dwProcessId,
                        "restart_manager",
                        Some(format!("handle détecté ({app})")),
                        true,
                    );
                }
                return Ok(());
            }
        }
        Err("liste instable, réessayer".into())
    }
}

// ----------------------------------------------------- construction

fn build_entry(pid_num: u32, system: &System, users: &Users, relations: Vec<Relation>) -> ProcessEntry {
    let confirmed = relations.iter().any(|r| r.direct);
    let process = system.process(Pid::from_u32(pid_num));

    let (name, user, status, last_used, exe, cmdline) = match process {
        Some(p) => {
            let user = p
                .user_id()
                .and_then(|uid| users.get_user_by_id(uid))
                .map(|u| u.name().to_string())
                .unwrap_or_else(|| "?".to_string());
            let started = Local
                .timestamp_opt(p.start_time() as i64, 0)
                .single()
                .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "inconnu".to_string());
            let cmd: Vec<String> = p.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
            (
                p.name().to_string_lossy().into_owned(),
                user,
                p.status().to_string(),
                started,
                p.exe().map(|e| e.display().to_string()),
                if cmd.is_empty() { None } else { Some(truncate(&cmd.join(" "), 300)) },
            )
        }
        // processus terminé entre le scan et la lecture
        None => ("?".into(), "?".into(), "disparu".into(), "inconnu".into(), None, None),
    };

    ProcessEntry {
        pid: pid_num,
        name,
        user,
        status,
        last_used,
        confirmed,
        exe,
        cmdline,
        relations,
    }
}
