#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! system-certificate-store — TLS trust store inspection.
//!
//! Real implementation inspired by ca-certificates (Debian) and
//! OpenSSL's default verify paths:
//! - Parse ca-certificates.conf (`name.crt [trusted|untrusted]`).
//! - Scan /etc/ssl/certs hash symlinks (OpenSSL subject-hash `.0`
//!   names) and plain PEM files.
//! - Per-cert metadata via `openssl x509 -noout` (subject, issuer,
//!   enddate, SHA-256 fingerprint).
//! - Expiry report (days remaining, expired / expiring-soon buckets).
//! - Local admin CA dir (/usr/local/share/ca-certificates) scan.
//!
//! Env: SIGMAOS_OPENSSL (default "openssl"),
//! SIGMAOS_CA_CERTS_DIR (default /etc/ssl/certs),
//! SIGMAOS_CA_CONF (default /etc/ca-certificates.conf),
//! SIGMAOS_LOCAL_CA_DIR (default /usr/local/share/ca-certificates).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn openssl_bin() -> String {
    std::env::var("SIGMAOS_OPENSSL").unwrap_or_else(|_| "openssl".into())
}

pub fn certs_dir() -> PathBuf {
    std::env::var("SIGMAOS_CA_CERTS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/ssl/certs"))
}

pub fn ca_conf() -> PathBuf {
    std::env::var("SIGMAOS_CA_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/ca-certificates.conf"))
}

pub fn local_ca_dir() -> PathBuf {
    std::env::var("SIGMAOS_LOCAL_CA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/local/share/ca-certificates"))
}

/// Trust decision for a certificate name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Trust {
    Trusted,
    Untrusted,
    /// not listed in ca-certificates.conf (e.g. local admin CAs)
    #[default]
    Unlisted,
}

/// One certificate in the store.
#[derive(Debug, Clone, Default)]
pub struct Cert {
    /// file / symlink name in the certs dir
    pub name: String,
    /// resolved PEM path
    pub path: PathBuf,
    /// openssl subject line (CN=... full string)
    pub subject: String,
    pub issuer: String,
    /// notAfter as unix seconds (None if unparseable)
    pub not_after: Option<i64>,
    /// days until expiry (negative = expired)
    pub days_left: Option<i64>,
    pub sha256: String,
    pub trust: Trust,
    /// true for files under the local admin CA dir
    pub local: bool,
}

/// Parse ca-certificates.conf: `name.crt` optionally followed by
/// `trusted`/`untrusted`. `#` comments.
pub fn parse_ca_conf(text: &str) -> BTreeMap<String, Trust> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut it = t.split_whitespace();
        let Some(name) = it.next() else { continue };
        let trust = match it.next() {
            Some("untrusted") => Trust::Untrusted,
            _ => Trust::Trusted,
        };
        m.insert(name.to_string(), trust);
    }
    m
}

/// Parse `openssl x509 -noout` fields into a Cert (metadata only).
pub fn parse_x509_out(name: &str, path: &Path, out: &str, trust: Trust, local: bool) -> Cert {
    let mut c = Cert {
        name: name.to_string(),
        path: path.to_path_buf(),
        trust,
        local,
        ..Default::default()
    };
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("subject=") {
            c.subject = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("issuer=") {
            c.issuer = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            c.not_after = parse_asn1_time(v.trim());
        } else if let Some(v) = line.strip_prefix("sha256 Fingerprint=") {
            c.sha256 = v.trim().replace(':', "").to_ascii_uppercase();
        }
    }
    if let (Some(exp), Some(now)) = (c.not_after, now_unix()) {
        c.days_left = Some((exp - now) / 86400);
    }
    c
}

/// Parse ASN.1 time "Nov 20 12:34:56 2030 GMT" → unix secs.
/// Falls back to None on unknown formats (still reports raw string).
pub fn parse_asn1_time(s: &str) -> Option<i64> {
    // "MMM DD HH:MM:SS YYYY GMT"
    let mut it = s.split_whitespace();
    let mon_s = it.next()?;
    let day: i64 = it.next()?.parse().ok()?;
    let hms = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let mut t = hms.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let mi: i64 = t.next()?.parse().ok()?;
    let se: i64 = t.next()?.parse().ok()?;
    let mon: i64 = match mon_s {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    // days-from-civil (Howard Hinnant)
    let y = if mon <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (mon + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

pub fn now_unix() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

/// Trust lookup for a certs-dir file name. Hash symlinks like
/// `00673b5b.0` map to `cert_name.pem` via the symlink target; we check
/// both the file name stem and the resolved target name.
fn trust_for(conf: &BTreeMap<String, Trust>, name: &str, resolved_name: &str) -> Trust {
    // candidate file names: the dir entry name and the resolved target
    // name, plus stems with common CA extensions.
    let mut cands: Vec<String> = vec![name.to_string()];
    if !resolved_name.is_empty() {
        cands.push(resolved_name.to_string());
    }
    let base = cands.clone();
    for c in &base {
        for ext in [".pem", ".crt", ".cer"] {
            if let Some(stem) = c.strip_suffix(ext) {
                cands.push(stem.to_string());
                cands.push(format!("{stem}.crt"));
            }
        }
    }
    for cand in &cands {
        // exact match, or conf key ending in "/<cand>" (mozilla/NAME.crt)
        for (k, t) in conf {
            if k == cand || k.ends_with(&format!("/{cand}")) {
                return *t;
            }
        }
    }
    Trust::Unlisted
}

/// Inspect one PEM file with openssl.
pub fn inspect_pem(path: &Path) -> Result<String, String> {
    let out = Command::new(openssl_bin())
        .args([
            "x509",
            "-noout",
            "-in",
            &path.to_string_lossy(),
            "-subject",
            "-issuer",
            "-enddate",
            "-fingerprint",
            "-sha256",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Scan a certs directory. `hash_links` mode: files named `<hash>.0`
/// are OpenSSL hash symlinks — resolve target for real name and trust.
pub fn scan_dir(dir: &Path, conf: &BTreeMap<String, Trust>) -> Vec<Cert> {
    let mut certs = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return certs;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        // skip non-cert artifacts
        let name = ent.file_name().to_string_lossy().into_owned();
        if name == "ca-certificates.crt" || name.ends_with(".p7c") {
            continue;
        }
        // resolve symlink target name for trust lookup
        let resolved_name = fs::canonicalize(&p)
            .ok()
            .and_then(|c| c.file_name().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let trust = trust_for(conf, &name, &resolved_name);
        match inspect_pem(&p) {
            Ok(out) => {
                let c = parse_x509_out(&name, &p, &out, trust, false);
                if !c.subject.is_empty() {
                    certs.push(c);
                }
            }
            Err(_) => {
                // hash symlink may point to a bundle or non-PEM; skip silently
            }
        }
    }
    certs
}

/// Full store scan: system dir + local admin dir.
pub fn scan_store() -> Vec<Cert> {
    let conf_path = ca_conf();
    let conf = fs::read_to_string(&conf_path)
        .map(|t| parse_ca_conf(&t))
        .unwrap_or_default();
    let mut certs = scan_dir(&certs_dir(), &conf);
    // local admin CAs are implicitly trusted (ca-certificates semantics)
    let mut local = scan_dir(&local_ca_dir(), &conf);
    for c in &mut local {
        c.local = true;
        if c.trust == Trust::Unlisted {
            c.trust = Trust::Trusted;
        }
    }
    certs.append(&mut local);
    certs.sort_by(|a, b| a.subject.cmp(&b.subject));
    certs
}

/// Expiry buckets.
#[derive(Debug, Default)]
pub struct ExpiryReport {
    pub expired: Vec<String>,
    pub expiring_30d: Vec<String>,
    pub expiring_90d: Vec<String>,
    pub valid: usize,
    pub unknown: usize,
}

pub fn expiry_report(certs: &[Cert]) -> ExpiryReport {
    let mut r = ExpiryReport::default();
    for c in certs {
        match c.days_left {
            None => r.unknown += 1,
            Some(d) if d < 0 => r.expired.push(c.subject.clone()),
            Some(d) if d <= 30 => r.expiring_30d.push(c.subject.clone()),
            Some(d) if d <= 90 => r.expiring_90d.push(c.subject.clone()),
            Some(_) => r.valid += 1,
        }
    }
    r
}

/// Count trusted vs untrusted.
pub fn trust_summary(certs: &[Cert]) -> (usize, usize, usize) {
    let mut t = 0;
    let mut u = 0;
    let mut un = 0;
    for c in certs {
        match c.trust {
            Trust::Trusted => t += 1,
            Trust::Untrusted => u += 1,
            Trust::Unlisted => un += 1,
        }
    }
    (t, u, un)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_parse() {
        let t = "# header\nmozilla/ACCVRAIZ1.crt\ncert.pem trusted\nold.crt untrusted\n\n";
        let m = parse_ca_conf(t);
        assert_eq!(m["mozilla/ACCVRAIZ1.crt"], Trust::Trusted);
        assert_eq!(m["cert.pem"], Trust::Trusted);
        assert_eq!(m["old.crt"], Trust::Untrusted);
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn asn1_time() {
        // 2030-11-20 12:34:56 UTC
        let t = parse_asn1_time("Nov 20 12:34:56 2030 GMT").unwrap();
        assert!(t > 1_800_000_000 && t < 2_000_000_000);
        // 2000-01-01 00:00:00 = 946684800
        let t2 = parse_asn1_time("Jan  1 00:00:00 2000 GMT").unwrap();
        assert_eq!(t2, 946684800);
        assert_eq!(parse_asn1_time("bogus"), None);
    }

    #[test]
    fn x509_fields() {
        let out = "subject=CN = Test CA\nissuer=CN = Root\nnotAfter=Nov 20 12:34:56 2030 GMT\nsha256 Fingerprint=AA:BB:CC\n";
        let c = parse_x509_out("x.pem", Path::new("/x.pem"), out, Trust::Trusted, false);
        assert_eq!(c.subject, "CN = Test CA");
        assert_eq!(c.sha256, "AABBCC");
        assert!(c.not_after.is_some());
        assert!(c.days_left.is_some());
    }

    #[test]
    fn expiry_buckets() {
        let mk = |d: Option<i64>| Cert {
            subject: "s".into(),
            days_left: d,
            ..Default::default()
        };
        let certs = vec![
            mk(Some(-5)),
            mk(Some(10)),
            mk(Some(60)),
            mk(Some(400)),
            mk(None),
        ];
        let r = expiry_report(&certs);
        assert_eq!(r.expired.len(), 1);
        assert_eq!(r.expiring_30d.len(), 1);
        assert_eq!(r.expiring_90d.len(), 1);
        assert_eq!(r.valid, 1);
        assert_eq!(r.unknown, 1);
    }

    #[test]
    fn trust_summary_counts() {
        let certs = vec![
            Cert {
                trust: Trust::Trusted,
                ..Default::default()
            },
            Cert {
                trust: Trust::Trusted,
                ..Default::default()
            },
            Cert {
                trust: Trust::Untrusted,
                ..Default::default()
            },
            Cert {
                trust: Trust::Unlisted,
                ..Default::default()
            },
        ];
        assert_eq!(trust_summary(&certs), (2, 1, 1));
    }
}
pub mod sigmacertificatemanager;
