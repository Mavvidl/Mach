use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Taille de l'échantillon lu pour l'analyse (64 Kio).
const SAMPLE_SIZE: u64 = 64 * 1024;

/// Résultat de l'analyse de type d'un fichier
#[derive(Debug, Clone, Serialize)]
pub struct TypeInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_description: Option<String>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// directory, symlink, special, empty, executable, library, archive, image,
    /// audio, video, document, font, text, script, config, key, database, binary
    pub category: String,
    /// Détails complémentaires (architecture, encodage, fins de ligne, entropie...)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// Renseigné si l'extension ne correspond pas au contenu réel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_mismatch: Option<String>,
}

struct Detected {
    description: String,
    mime: Option<String>,
    category: &'static str,
    details: Vec<String>,
    expected_ext: Vec<String>,
}

impl Detected {
    fn new(desc: impl Into<String>, mime: Option<&str>, category: &'static str) -> Self {
        Detected {
            description: desc.into(),
            mime: mime.map(str::to_string),
            category,
            details: Vec::new(),
            expected_ext: Vec::new(),
        }
    }
    fn detail(mut self, d: impl Into<String>) -> Self {
        self.details.push(d.into());
        self
    }
    fn expect(mut self, exts: &[&str]) -> Self {
        self.expected_ext = exts.iter().map(|s| s.to_string()).collect();
        self
    }
}

/// Détecte l'extension déclarée et le type réel du fichier.
///
/// 0. Types non réguliers (dossier, FIFO, socket, périphérique, lien cassé, vide).
/// 1. En-têtes exécutables parsés à la main (ELF, PE/Windows, Mach-O).
/// 2. Conteneurs/formats spécifiques (PDF, SQLite, LNK, EVTX, OLE2).
/// 3. `infer` (signatures) + raffinement des ZIP (JAR, APK, WAR, wheel...).
/// 4. Analyse texte : encodage, fins de ligne, format (PEM, JSON, INI, systemd...).
/// 5. Repli : nom de fichier connu, extension, entropie pour les binaires inconnus.
pub fn analyze(path: &Path) -> std::io::Result<TypeInfo> {
    let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase());
    let extension_description = extension.as_deref().map(describe_by_extension);
    let ext = extension.as_deref();
    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let mut pre_details: Vec<String> = Vec::new();

    let link_meta = fs::symlink_metadata(path)?;
    let is_symlink = link_meta.file_type().is_symlink();
    if is_symlink {
        if let Ok(t) = fs::read_link(path) {
            pre_details.push(format!("lien symbolique vers {}", t.display()));
        }
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if is_symlink {
                return Ok(special(extension, extension_description, "lien symbolique cassé", "symlink", pre_details));
            }
            return Err(e);
        }
    };

    if meta.is_dir() {
        return Ok(special(extension, extension_description, "répertoire", "directory", pre_details));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = meta.file_type();
        let kind = if ft.is_fifo() {
            Some("tube nommé (FIFO)")
        } else if ft.is_socket() {
            Some("socket")
        } else if ft.is_char_device() {
            Some("périphérique caractère")
        } else if ft.is_block_device() {
            Some("périphérique bloc")
        } else {
            None
        };
        if let Some(k) = kind {
            // on n'ouvre jamais un fichier spécial (une FIFO bloquerait)
            return Ok(special(extension, extension_description, k, "special", pre_details));
        }
    }

    if !meta.is_file() {
        return Ok(special(extension, extension_description, "fichier spécial", "special", pre_details));
    }

    let size = meta.len();
    if size == 0 {
        return Ok(special(extension, extension_description, "fichier vide", "empty", pre_details));
    }

    let mut buf = Vec::with_capacity(8192);
    fs::File::open(path)?.take(SAMPLE_SIZE).read_to_end(&mut buf)?;

    let detected = detect_executable(&buf)
        .or_else(|| detect_container(&buf, ext))
        .or_else(|| detect_infer(&buf))
        .or_else(|| detect_text(&buf, size, &file_name, ext, extension_description.as_deref()))
        .unwrap_or_else(|| unknown_binary(&buf, extension_description.as_deref()));

    let extension_mismatch = compute_mismatch(ext, &detected);

    let mut details = pre_details;
    details.extend(detected.details);
    if size > SAMPLE_SIZE {
        details.push(format!("analyse sur les {} premiers Kio", SAMPLE_SIZE / 1024));
    }

    Ok(TypeInfo {
        extension,
        extension_description,
        description: detected.description,
        mime: detected.mime,
        category: detected.category.to_string(),
        details,
        extension_mismatch,
    })
}

fn special(
    extension: Option<String>,
    extension_description: Option<String>,
    desc: &str,
    category: &str,
    details: Vec<String>,
) -> TypeInfo {
    TypeInfo {
        extension,
        extension_description,
        description: desc.to_string(),
        mime: None,
        category: category.to_string(),
        details,
        extension_mismatch: None,
    }
}

// ------------------------------------------------------------ lecture

fn rd_u16(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    let a = [s[0], s[1]];
    Some(if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
}

fn rd_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
}

fn rd_u64(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
}

fn has(buf: &[u8], needle: &[u8]) -> bool {
    buf.windows(needle.len()).any(|w| w == needle)
}

// -------------------------------------------------------- exécutables

fn detect_executable(buf: &[u8]) -> Option<Detected> {
    detect_elf(buf)
        .or_else(|| detect_pe(buf))
        .or_else(|| detect_macho(buf))
}

fn detect_elf(buf: &[u8]) -> Option<Detected> {
    if buf.len() < 20 || &buf[..4] != b"\x7fELF" {
        return None;
    }
    let is64 = buf[4] == 2;
    let le = buf[5] != 2;
    let e_type = rd_u16(buf, 16, le)?;
    let machine = rd_u16(buf, 18, le)?;

    let arch = match machine {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        22 => "s390",
        40 => "ARM",
        42 => "SuperH",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "architecture inconnue",
    };
    let osabi = match buf[7] {
        0 => "System V",
        3 => "Linux",
        6 => "Solaris",
        9 => "FreeBSD",
        12 => "OpenBSD",
        _ => "ABI autre",
    };

    // en-têtes de programme : PT_INTERP => exécutable (PIE) vs bibliothèque
    let (phoff, phentsize, phnum) = if is64 {
        (
            rd_u64(buf, 32, le)? as usize,
            rd_u16(buf, 54, le)? as usize,
            rd_u16(buf, 56, le)? as usize,
        )
    } else {
        (
            rd_u32(buf, 28, le)? as usize,
            rd_u16(buf, 42, le)? as usize,
            rd_u16(buf, 44, le)? as usize,
        )
    };
    let mut has_interp = false;
    let mut interp: Option<String> = None;
    for i in 0..phnum.min(64) {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        let Some(p_type) = rd_u32(buf, off, le) else { break };
        if p_type == 3 {
            has_interp = true;
            let (po, ps) = if is64 {
                (rd_u64(buf, off + 8, le), rd_u64(buf, off + 32, le))
            } else {
                (
                    rd_u32(buf, off + 4, le).map(u64::from),
                    rd_u32(buf, off + 16, le).map(u64::from),
                )
            };
            if let (Some(po), Some(ps)) = (po, ps) {
                if let Some(end) = po.checked_add(ps) {
                    if let Some(s) = buf.get(po as usize..end as usize) {
                        interp = Some(String::from_utf8_lossy(s).trim_end_matches('\0').to_string());
                    }
                }
            }
        }
    }

    let (kind, category, mime) = match e_type {
        1 => ("relocatable object", "binary", "application/x-object"),
        2 => ("executable", "executable", "application/x-executable"),
        3 if has_interp => ("PIE executable", "executable", "application/x-pie-executable"),
        3 => ("shared object", "library", "application/x-sharedlib"),
        4 => ("core dump", "binary", "application/x-coredump"),
        _ => ("ELF file", "binary", "application/x-elf"),
    };

    let mut d = Detected::new(
        format!(
            "ELF {}-bit {} {} ({}, {})",
            if is64 { 64 } else { 32 },
            if le { "LSB" } else { "MSB" },
            kind,
            arch,
            osabi
        ),
        Some(mime),
        category,
    )
    .expect(&["so", "o", "ko", "elf", "bin", "out", "axf", "a", "run", "appimage"]);
    if let Some(i) = interp {
        d = d.detail(format!("interpréteur : {i}"));
    }
    Some(d)
}

fn detect_pe(buf: &[u8]) -> Option<Detected> {
    if buf.len() < 64 || &buf[..2] != b"MZ" {
        return None;
    }
    let exts: &[&str] = &["exe", "dll", "sys", "ocx", "scr", "cpl", "efi", "drv", "ax", "mui", "com", "tlb"];
    let pe = rd_u32(buf, 0x3C, true)? as usize;
    if buf.get(pe..pe.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return Some(
            Detected::new("DOS executable (MZ)", Some("application/x-dosexec"), "executable").expect(exts),
        );
    }
    let machine = rd_u16(buf, pe + 4, true)?;
    let chars = rd_u16(buf, pe + 22, true)?;
    let opt = pe + 24;
    let magic = rd_u16(buf, opt, true)?;
    let plus = magic == 0x20b;
    let subsystem = rd_u16(buf, opt + 68, true);

    let arch = match machine {
        0x14c => "x86",
        0x8664 => "x86-64",
        0x1c0 | 0x1c4 => "ARM",
        0xaa64 => "ARM64",
        0x200 => "Itanium",
        _ => "architecture inconnue",
    };
    let is_dll = chars & 0x2000 != 0;
    let sub = match subsystem {
        Some(1) => "natif/pilote",
        Some(2) => "GUI",
        Some(3) => "console",
        Some(9) => "Windows CE",
        Some(10) | Some(11) | Some(12) | Some(13) => "EFI",
        _ => "sous-système inconnu",
    };
    let dd_base = opt + if plus { 112 } else { 96 };
    let managed = rd_u32(buf, dd_base + 14 * 8, true).map(|rva| rva != 0).unwrap_or(false);

    let kind = if is_dll { "DLL" } else { "executable" };
    let mut d = Detected::new(
        format!(
            "PE32{} {} Windows ({}, {})",
            if plus { "+" } else { "" },
            kind,
            arch,
            sub
        ),
        Some(if is_dll {
            "application/vnd.microsoft.portable-executable-dll"
        } else {
            "application/vnd.microsoft.portable-executable"
        }),
        if is_dll { "library" } else { "executable" },
    )
    .expect(exts);
    if managed {
        d = d.detail("assembly .NET (code managé)");
    }
    Some(d)
}

fn detect_macho(buf: &[u8]) -> Option<Detected> {
    if buf.len() < 16 {
        return None;
    }
    let magic = [buf[0], buf[1], buf[2], buf[3]];
    // 0xCAFEBABE = Mach-O universel OU classe Java : on départage via le champ suivant
    if magic == [0xCA, 0xFE, 0xBA, 0xBE] {
        let n = rd_u32(buf, 4, false)?;
        if n < 45 {
            return Some(
                Detected::new(format!("Mach-O universal binary ({n} architectures)"), Some("application/x-mach-binary"), "executable")
                    .expect(&["dylib", "o", "bundle", "app"]),
            );
        }
        return Some(
            Detected::new(format!("Java class file (version majeure {n})"), Some("application/java-vm"), "binary")
                .expect(&["class"]),
        );
    }
    let (is64, le) = match magic {
        [0xFE, 0xED, 0xFA, 0xCE] => (false, false),
        [0xFE, 0xED, 0xFA, 0xCF] => (true, false),
        [0xCE, 0xFA, 0xED, 0xFE] => (false, true),
        [0xCF, 0xFA, 0xED, 0xFE] => (true, true),
        _ => return None,
    };
    let cpu = match rd_u32(buf, 4, le)? {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000c => "ARM64",
        18 => "PowerPC",
        _ => "architecture inconnue",
    };
    let (kind, category) = match rd_u32(buf, 12, le)? {
        1 => ("object", "binary"),
        2 => ("executable", "executable"),
        6 => ("dynamic library", "library"),
        8 => ("bundle", "library"),
        10 => ("debug symbols (dSYM)", "binary"),
        _ => ("file", "binary"),
    };
    Some(
        Detected::new(
            format!("Mach-O {}-bit {} ({})", if is64 { 64 } else { 32 }, kind, cpu),
            Some("application/x-mach-binary"),
            category,
        )
        .expect(&["dylib", "o", "bundle", "app", "so"]),
    )
}

// ------------------------------------------------ formats spécifiques

fn detect_container(buf: &[u8], ext: Option<&str>) -> Option<Detected> {
    if buf.starts_with(b"%PDF-") {
        let ver: String = buf[5..].iter().take(3).map(|&b| b as char).collect();
        return Some(
            Detected::new("PDF document", Some("application/pdf"), "document")
                .detail(format!("version PDF {ver}"))
                .expect(&["pdf"]),
        );
    }
    if buf.starts_with(b"SQLite format 3\0") {
        let page = rd_u16(buf, 16, false).unwrap_or(0);
        return Some(
            Detected::new("SQLite 3 database", Some("application/vnd.sqlite3"), "database")
                .detail(format!("taille de page : {page}"))
                .expect(&["db", "sqlite", "sqlite3", "db3", "sqlitedb"]),
        );
    }
    if buf.len() > 8 && buf[..4] == [0x4C, 0, 0, 0] && buf[4..8] == [0x01, 0x14, 0x02, 0x00] {
        return Some(
            Detected::new("Windows shortcut (.lnk)", Some("application/x-ms-shortcut"), "binary").expect(&["lnk"]),
        );
    }
    if buf.starts_with(b"ElfFile\0") {
        return Some(
            Detected::new("Windows event log (EVTX)", Some("application/x-ms-evtx"), "binary").expect(&["evtx"]),
        );
    }
    if buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        let (desc, exp): (&str, &[&str]) = match ext {
            Some("doc") | Some("dot") => ("Microsoft Word 97-2003 (OLE2)", &["doc", "dot"]),
            Some("xls") | Some("xlt") => ("Microsoft Excel 97-2003 (OLE2)", &["xls", "xlt"]),
            Some("ppt") | Some("pps") => ("Microsoft PowerPoint 97-2003 (OLE2)", &["ppt", "pps"]),
            Some("msi") | Some("msp") => ("Windows Installer package (OLE2)", &["msi", "msp"]),
            Some("msg") => ("Outlook message (OLE2)", &["msg"]),
            _ => ("OLE2 compound document", &[]),
        };
        return Some(Detected::new(desc, Some("application/x-ole-storage"), "document").expect(exp));
    }
    None
}

fn detect_infer(buf: &[u8]) -> Option<Detected> {
    let kind = infer::get(buf)?;
    // les formats texte (shell, html, xml) sont traités plus finement plus bas
    if matches!(kind.matcher_type(), infer::MatcherType::Text) {
        return None;
    }
    let mime = kind.mime_type();
    let ext = kind.extension();
    let category = match kind.matcher_type() {
        infer::MatcherType::Archive => "archive",
        infer::MatcherType::Audio => "audio",
        infer::MatcherType::Book | infer::MatcherType::Doc => "document",
        infer::MatcherType::Font => "font",
        infer::MatcherType::Image => "image",
        infer::MatcherType::Video => "video",
        _ => "binary",
    };

    if mime == "application/zip" {
        let refined: Option<(&str, &str, &[&str])> = if has(buf, b"AndroidManifest.xml") {
            Some(("Android package (APK)", "application/vnd.android.package-archive", &["apk"]))
        } else if has(buf, b"WEB-INF/") {
            Some(("Java web archive (WAR)", "application/java-archive", &["war"]))
        } else if has(buf, b"META-INF/MANIFEST.MF") {
            Some(("Java archive (JAR)", "application/java-archive", &["jar", "ear"]))
        } else if has(buf, b".dist-info/") {
            Some(("Python wheel", "application/zip", &["whl"]))
        } else if has(buf, b"extension.vsixmanifest") {
            Some(("VS Code extension (VSIX)", "application/zip", &["vsix"]))
        } else if has(buf, b".nuspec") {
            Some(("NuGet package", "application/zip", &["nupkg"]))
        } else {
            None
        };
        if let Some((desc, m, exp)) = refined {
            return Some(Detected::new(desc, Some(m), "archive").expect(exp));
        }
    }

    Some(
        Detected::new(format!("{} ({})", ext.to_uppercase(), mime), Some(mime), category)
            .expect(&[ext]),
    )
}

// -------------------------------------------------------------- texte

fn decode_text(buf: &[u8]) -> Option<(String, &'static str)> {
    // BOM
    if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some((String::from_utf8_lossy(&buf[3..]).into_owned(), "UTF-8 avec BOM"));
    }
    if buf.starts_with(&[0xFF, 0xFE]) || buf.starts_with(&[0xFE, 0xFF]) {
        let le = buf[0] == 0xFF;
        let units: Vec<u16> = buf[2..]
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        let s: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
        return Some((s, if le { "UTF-16 LE" } else { "UTF-16 BE" }));
    }
    if buf.contains(&0) {
        return None; // octets nuls => binaire
    }
    let control_ratio = |b: &[u8]| {
        let n = b
            .iter()
            .filter(|&&c| (c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b)) || c == 0x7f)
            .count();
        n as f64 / b.len().max(1) as f64
    };
    match std::str::from_utf8(buf) {
        Ok(s) => {
            if control_ratio(buf) > 0.05 {
                return None;
            }
            Some((s.to_string(), if buf.is_ascii() { "ASCII" } else { "UTF-8" }))
        }
        Err(e) => {
            if e.error_len().is_none() {
                // caractère coupé en fin d'échantillon : le texte reste valide
                let valid = &buf[..e.valid_up_to()];
                if control_ratio(valid) > 0.05 {
                    return None;
                }
                return Some((String::from_utf8_lossy(valid).into_owned(), "UTF-8"));
            }
            if control_ratio(buf) > 0.05 {
                return None;
            }
            let s: String = buf.iter().map(|&b| b as char).collect();
            Some((s, "8 bits (ISO-8859-1/Windows-1252 probable)"))
        }
    }
}

fn line_endings(text: &str) -> &'static str {
    let crlf = text.matches("\r\n").count();
    let lf = text.matches('\n').count().saturating_sub(crlf);
    let cr = text.matches('\r').count().saturating_sub(crlf);
    match (crlf > 0, lf > 0, cr > 0) {
        (false, false, false) => "sans retour à la ligne",
        (true, false, false) => "fins de ligne CRLF (Windows)",
        (false, true, false) => "fins de ligne LF (Unix)",
        (false, false, true) => "fins de ligne CR (Mac classique)",
        _ => "fins de ligne mixtes",
    }
}

fn detect_text(
    buf: &[u8],
    size: u64,
    file_name: &str,
    ext: Option<&str>,
    ext_desc: Option<&str>,
) -> Option<Detected> {
    let (text, encoding) = decode_text(buf)?;
    if text.trim().is_empty() {
        return Some(
            Detected::new("texte (espaces uniquement)", Some("text/plain"), "text")
                .detail(format!("encodage : {encoding}")),
        );
    }
    let complete = size as usize <= buf.len();

    let mut d = sniff_text(&text, file_name, ext, complete)
        .or_else(|| describe_by_filename(file_name).map(|(desc, cat)| Detected::new(desc, Some("text/plain"), cat)))
        .unwrap_or_else(|| {
            let desc = match ext_desc {
                Some(e) => e.to_string(),
                None => format!("{encoding} text"),
            };
            Detected::new(desc, Some("text/plain"), "text")
        });
    d.details.push(format!("encodage : {encoding}"));
    d.details.push(line_endings(&text).to_string());
    Some(d)
}

fn sniff_text(text: &str, file_name: &str, ext: Option<&str>, complete: bool) -> Option<Detected> {
    let head = text.trim_start_matches('\u{feff}').trim_start();
    let lower_head: String = head.chars().take(1024).collect::<String>().to_lowercase();
    let t = |desc: &str, cat: &'static str| Detected::new(desc, Some("text/plain"), cat);

    // --- shebang
    if head.starts_with("#!") {
        let line = head.lines().next().unwrap_or("");
        let mut toks = line[2..].split_whitespace();
        let first = toks.next().unwrap_or("");
        let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
        let mut interp = base(first);
        if interp == "env" {
            if let Some(n) = toks.find(|t| !t.starts_with('-')) {
                interp = base(n);
            }
        }
        let lang = if interp.starts_with("python") {
            "Python".to_string()
        } else if matches!(interp.as_str(), "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "ash") {
            format!("shell ({interp})")
        } else if interp.is_empty() {
            "inconnu".to_string()
        } else {
            interp.clone()
        };
        return Some(
            Detected::new(format!("script {lang} (shebang)"), Some("text/x-script"), "script")
                .detail(format!("shebang : {}", line.trim())),
        );
    }

    // --- PEM
    if head.starts_with("-----BEGIN ") {
        let label = head["-----BEGIN ".len()..].split("-----").next().unwrap_or("");
        let (desc, cat): (String, &'static str) = match label {
            "OPENSSH PRIVATE KEY" => ("OpenSSH private key".into(), "key"),
            "RSA PRIVATE KEY" => ("RSA private key (PEM)".into(), "key"),
            "EC PRIVATE KEY" => ("EC private key (PEM)".into(), "key"),
            "DSA PRIVATE KEY" => ("DSA private key (PEM)".into(), "key"),
            "PRIVATE KEY" => ("PKCS#8 private key (PEM)".into(), "key"),
            "ENCRYPTED PRIVATE KEY" => ("PKCS#8 encrypted private key (PEM)".into(), "key"),
            "PUBLIC KEY" => ("public key (PEM, SPKI)".into(), "key"),
            "RSA PUBLIC KEY" => ("RSA public key (PEM)".into(), "key"),
            "CERTIFICATE" => ("X.509 certificate (PEM)".into(), "key"),
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => ("certificate signing request (PEM)".into(), "key"),
            "X509 CRL" => ("X.509 revocation list (PEM)".into(), "key"),
            "PGP PUBLIC KEY BLOCK" => ("PGP public key (armored)".into(), "key"),
            "PGP PRIVATE KEY BLOCK" => ("PGP private key (armored)".into(), "key"),
            "PGP MESSAGE" => ("PGP message (armored)".into(), "key"),
            other => (format!("PEM block ({other})"), "key"),
        };
        let mut d = t(&desc, cat);
        let blocks = text.matches("-----BEGIN ").count();
        if blocks > 1 {
            d = d.detail(format!("{blocks} blocs PEM (chaîne probable)"));
        }
        if label.contains("PRIVATE KEY") || label.contains("PGP PRIVATE") {
            d = d.detail("matériel sensible : clé privée");
        }
        if label.contains("ENCRYPTED") || text.contains("Proc-Type: 4,ENCRYPTED") {
            d = d.detail("protégée par mot de passe");
        }
        return Some(d);
    }

    // --- clés publiques SSH
    for algo in ["ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-", "sk-ssh-ed25519", "sk-ecdsa-sha2-"] {
        if head.starts_with(algo) {
            let mut parts = head.lines().next().unwrap_or("").split_whitespace();
            let alg = parts.next().unwrap_or(algo);
            let _blob = parts.next();
            let mut d = t("OpenSSH public key", "key").detail(format!("algorithme : {alg}"));
            if let Some(c) = parts.next() {
                d = d.detail(format!("commentaire : {c}"));
            }
            return Some(d);
        }
    }

    // --- Windows : .reg, batch
    if head.starts_with("Windows Registry Editor Version") || head.starts_with("REGEDIT4") {
        return Some(t("Windows registry export (.reg)", "config"));
    }
    if lower_head.starts_with("@echo off") || (lower_head.starts_with("rem ") && matches!(ext, Some("bat") | Some("cmd"))) {
        return Some(t("Windows batch script", "script"));
    }

    // --- JSON
    if head.starts_with('{') || head.starts_with('[') {
        let trimmed_end = head.trim_end();
        if complete {
            if serde_json::from_str::<serde_json::Value>(head).is_ok() {
                return Some(Detected::new("JSON data", Some("application/json"), "text"));
            }
        } else if (head.starts_with('{') && trimmed_end.contains('"'))
            || (head.starts_with('[') && trimmed_end.len() > 2)
        {
            return Some(
                Detected::new("JSON data (probable)", Some("application/json"), "text")
                    .detail("échantillon tronqué, validité non vérifiée"),
            );
        }
    }

    // --- XML / HTML / SVG / plist
    if lower_head.starts_with("<!doctype html") || lower_head.contains("<html") {
        return Some(Detected::new("HTML document", Some("text/html"), "text"));
    }
    if lower_head.starts_with("<svg") || (lower_head.starts_with("<?xml") && lower_head.contains("<svg")) {
        return Some(Detected::new("SVG image (XML)", Some("image/svg+xml"), "image"));
    }
    if lower_head.starts_with("<?xml") {
        if lower_head.contains("<plist") {
            return Some(Detected::new("Apple property list (XML)", Some("application/x-plist"), "config"));
        }
        return Some(Detected::new("XML document", Some("application/xml"), "text"));
    }

    // --- systemd
    if text.lines().any(|l| {
        matches!(l.trim(), "[Unit]" | "[Service]" | "[Install]" | "[Timer]" | "[Socket]" | "[Mount]" | "[Path]")
    }) {
        return Some(t("systemd unit file", "config"));
    }

    // --- YAML
    if head.starts_with("---") && text.contains(':') {
        return Some(t("YAML document (probable)", "config"));
    }

    // --- dotenv
    if file_name == ".env" || file_name.starts_with(".env.") || ext == Some("env") {
        return Some(t("dotenv file (variables d'environnement)", "config").detail("peut contenir des secrets"));
    }

    // --- INI / TOML
    let (mut sections, mut kv, mut toml_hint) = (0usize, 0usize, 0usize);
    for l in text.lines().take(200) {
        let s = l.trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
            continue;
        }
        if s.starts_with('[') && s.ends_with(']') && s.len() > 2 {
            sections += 1;
        } else if let Some((k, v)) = s.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || "_-.".contains(c)) {
                kv += 1;
                if v.trim().starts_with('"') {
                    toml_hint += 1;
                }
            }
        }
    }
    if sections >= 1 && kv >= 1 {
        let desc = if ext == Some("toml") {
            "TOML data"
        } else if matches!(ext, Some("ini") | Some("inf") | Some("cfg") | Some("conf") | Some("desktop")) {
            "INI configuration file"
        } else if toml_hint > 0 {
            "TOML data (probable)"
        } else {
            "INI-style configuration (probable)"
        };
        return Some(t(desc, "config"));
    }

    // --- CSV / TSV
    if matches!(ext, Some("csv") | Some("tsv") | Some("txt") | Some("dat") | None) {
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).take(10).collect();
        if lines.len() >= 3 {
            for (delim, name) in [(',', "CSV"), (';', "CSV (;)"), ('\t', "TSV"), ('|', "données délimitées par |")] {
                let c0 = lines[0].matches(delim).count();
                let min = if matches!(ext, Some("csv") | Some("tsv")) { 1 } else { 2 };
                if c0 >= min && lines.iter().all(|l| l.matches(delim).count() == c0) {
                    return Some(
                        Detected::new(format!("{name} (probable)"), Some("text/csv"), "text")
                            .detail(format!("{} colonnes", c0 + 1)),
                    );
                }
            }
        }
    }

    None
}

fn describe_by_filename(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "sshd_config" => ("OpenSSH server configuration", "config"),
        "ssh_config" => ("OpenSSH client configuration", "config"),
        "authorized_keys" => ("OpenSSH authorized_keys", "config"),
        "known_hosts" => ("OpenSSH known_hosts", "config"),
        "passwd" => ("/etc/passwd (comptes utilisateurs)", "config"),
        "shadow" => ("/etc/shadow (empreintes de mots de passe)", "config"),
        "group" => ("/etc/group (groupes)", "config"),
        "sudoers" => ("sudoers (droits sudo)", "config"),
        "hosts" => ("table d'hôtes (hosts)", "config"),
        "fstab" => ("fstab (points de montage)", "config"),
        "crontab" => ("crontab (tâches planifiées)", "config"),
        "resolv.conf" => ("configuration DNS (resolv.conf)", "config"),
        "os-release" => ("os-release", "config"),
        "dockerfile" => ("Dockerfile", "source"),
        "makefile" => ("Makefile", "source"),
        "cargo.lock" => ("Cargo.lock (dépendances Rust)", "config"),
        ".bashrc" | ".zshrc" | ".profile" | ".bash_profile" => ("script d'initialisation shell", "script"),
        ".bash_history" | ".zsh_history" => ("historique de commandes shell", "text"),
        ".gitignore" => ("règles .gitignore", "config"),
        _ => return None,
    })
}

// --------------------------------------------------- binaire inconnu

fn entropy(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let n = buf.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn unknown_binary(buf: &[u8], ext_desc: Option<&str>) -> Detected {
    let e = entropy(buf);
    let desc = match ext_desc {
        Some(d) => format!("{d} (contenu binaire non reconnu)"),
        None => "data (type inconnu)".to_string(),
    };
    let mut d = Detected::new(desc, None, "binary").detail(format!("entropie : {e:.2} bits/octet"));
    if e > 7.5 {
        d = d.detail("entropie très élevée : données compressées ou chiffrées probables");
    }
    d
}

// ------------------------------------------------- extension vs contenu

const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "exe", "dll", "pdf", "zip", "gz", "7z", "rar", "mp3", "mp4", "docx", "xlsx",
    "pptx", "so", "iso",
];
const ZIP_FAMILY: &[&str] = &[
    "zip", "jar", "war", "ear", "apk", "whl", "vsix", "nupkg", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "xpi",
    "aar",
];

fn ext_matches(ext: &str, expected: &str) -> bool {
    if ext == expected {
        return true;
    }
    if expected == "zip" && ZIP_FAMILY.contains(&ext) {
        return true;
    }
    const ALIASES: &[(&str, &str)] = &[
        ("jpg", "jpeg"), ("tif", "tiff"), ("gz", "tgz"), ("xz", "txz"), ("bz2", "tbz2"),
        ("mpg", "mpeg"), ("ogg", "oga"), ("ogg", "ogv"), ("mp4", "m4a"), ("mp4", "m4v"),
        ("mkv", "webm"), ("woff", "woff2"), ("exe", "dll"),
    ];
    ALIASES.iter().any(|&(a, b)| (a == ext && b == expected) || (b == ext && a == expected))
}

fn compute_mismatch(ext: Option<&str>, det: &Detected) -> Option<String> {
    let ext = ext?;
    // .so.6, .1 ... : extensions numériques non significatives
    if ext.is_empty() || ext.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !det.expected_ext.is_empty() {
        if det.expected_ext.iter().any(|e| ext_matches(ext, e)) {
            return None;
        }
        return Some(format!(
            "l'extension .{ext} ne correspond pas au contenu détecté ({})",
            det.description
        ));
    }
    if matches!(det.category, "text" | "script" | "config" | "key") && BINARY_EXTS.contains(&ext) {
        return Some(format!(
            "l'extension .{ext} suggère un binaire, mais le contenu est du texte ({})",
            det.description
        ));
    }
    None
}

fn describe_by_extension(ext: &str) -> String {
    match ext {
        "bin" => "fichier binaire".to_string(),
        "d" => "fichier source D".to_string(),
        "c" => "fichier source C".to_string(),
        "h" => "fichier d'en-tête C/C++".to_string(),
        "cpp" | "cc" | "cxx" => "fichier source C++".to_string(),
        "rs" => "fichier source Rust".to_string(),
        "py" => "fichier source Python".to_string(),
        "js" | "mjs" | "cjs" => "fichier source JavaScript".to_string(),
        "jsx" => "fichier source JavaScript avec JSX".to_string(),
        "ts" => "fichier source TypeScript".to_string(),
        "tsx" => "fichier source TypeScript avec JSX".to_string(),
        "go" => "fichier source Go".to_string(),
        "java" => "fichier source Java".to_string(),
        "cs" => "fichier source C#".to_string(),
        "rb" => "fichier source Ruby".to_string(),
        "php" => "fichier source PHP".to_string(),
        "sh" | "bash" | "zsh" => "script shell".to_string(),
        "ps1" | "psm1" => "script PowerShell".to_string(),
        "bat" | "cmd" => "script batch Windows".to_string(),
        "reg" => "export de registre Windows".to_string(),
        "sql" => "script SQL".to_string(),
        "html" | "htm" => "document HTML".to_string(),
        "css" => "feuille de style CSS".to_string(),
        "scss" | "sass" => "feuille de style Sass".to_string(),
        "less" => "feuille de style Less".to_string(),
        "json" => "données JSON".to_string(),
        "xml" => "document XML".to_string(),
        "txt" => "fichier texte".to_string(),
        "csv" => "fichier de valeurs séparées par des virgules".to_string(),
        "pdf" => "document PDF".to_string(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" => "fichier image".to_string(),
        "mp3" | "wav" | "flac" => "fichier audio".to_string(),
        "mp4" | "avi" | "mkv" | "mov" => "fichier vidéo".to_string(),
        "zip" | "tar" | "gz" | "bz2" | "xz" | "7z" | "rar" => "archive compressée".to_string(),
        "pem" | "key" => "PEM/clé (contenu non déterminé)".to_string(),
        "pub" => "clé publique probable".to_string(),
        "conf" | "cfg" | "ini" => "fichier de configuration".to_string(),
        "service" | "socket" | "timer" => "unité systemd".to_string(),
        "desktop" => "lanceur d'application (.desktop)".to_string(),
        "log" => "fichier journal (log)".to_string(),
        "toml" => "TOML data".to_string(),
        "yaml" | "yml" => "YAML data".to_string(),
        "md" => "Markdown document".to_string(),
        "exe" => "exécutable Windows".to_string(),
        "dll" => "bibliothèque Windows (DLL)".to_string(),
        "sys" => "pilote Windows".to_string(),
        "msi" => "paquet Windows Installer".to_string(),
        "lnk" => "raccourci Windows".to_string(),
        "evtx" => "journal d'événements Windows".to_string(),
        "so" => "bibliothèque partagée Linux".to_string(),
        "ko" => "module noyau Linux".to_string(),
        "deb" => "paquet Debian".to_string(),
        "rpm" => "paquet RPM".to_string(),
        "iso" => "image disque ISO".to_string(),
        "db" | "sqlite" | "sqlite3" => "base de données".to_string(),
        "lock" => "fichier de verrouillage/dépendances".to_string(),
        other => format!("fichier .{other} (type non identifié)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_binary_extension() {
        assert_eq!(describe_by_extension("bin"), "fichier binaire");
    }

    #[test]
    fn detects_elf_shared_object() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64 bits
        b[5] = 1; // little endian
        b[16] = 3; // ET_DYN
        b[18] = 0x3e; // x86-64
        let d = detect_elf(&b).unwrap();
        assert!(d.description.contains("x86-64"));
        assert!(d.description.contains("shared object"));
    }

    #[test]
    fn detects_shebang_python() {
        let d = sniff_text("#!/usr/bin/env python3\nprint(1)\n", "", None, true).unwrap();
        assert!(d.description.contains("Python"));
    }

    #[test]
    fn detects_json() {
        let d = sniff_text("{\"a\": 1}", "", None, true).unwrap();
        assert_eq!(d.description, "JSON data");
    }

    #[test]
    fn decodes_utf16_le_bom() {
        let buf = [0xFF, 0xFE, b'h', 0, b'i', 0];
        let (s, enc) = decode_text(&buf).unwrap();
        assert_eq!(s, "hi");
        assert_eq!(enc, "UTF-16 LE");
    }

    #[test]
    fn flags_extension_mismatch() {
        let d = Detected::new("ELF", None, "executable").expect(&["so"]);
        assert!(compute_mismatch(Some("txt"), &d).is_some());
        assert!(compute_mismatch(Some("so"), &d).is_none());
    }
}
