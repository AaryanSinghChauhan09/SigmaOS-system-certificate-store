#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-system-certificate-store — TLS trust store CLI.

use std::process::ExitCode;
use system_certificate_store as lib;

fn usage() -> ! {
    eprintln!("usage: sigmaos-system-certificate-store <cmd> [args]");
    eprintln!("  list [--expiring N]   list certificates (N-day expiry filter)");
    eprintln!("  show <name>           show one certificate");
    eprintln!("  expiry                expiry report buckets");
    eprintln!("  trust                 trust summary");
    eprintln!("  conf                  show ca-certificates.conf entries");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "list" => {
            let within: Option<i64> = args
                .windows(2)
                .find(|w| w[0] == "--expiring")
                .and_then(|w| w[1].parse().ok());
            let certs = lib::scan_store();
            let mut shown = 0;
            for c in &certs {
                if let Some(d) = within {
                    match c.days_left {
                        Some(x) if x >= 0 && x <= d => {}
                        _ => continue,
                    }
                }
                shown += 1;
                println!(
                    "{:<16} {:<6} {:<6} {:>6}  {}",
                    c.name,
                    match c.trust {
                        lib::Trust::Trusted => "trust",
                        lib::Trust::Untrusted => "untrust",
                        lib::Trust::Unlisted => "unlist",
                    },
                    if c.local { "local" } else { "sys" },
                    c.days_left
                        .map(|d| format!("{d}d"))
                        .unwrap_or_else(|| "?".into()),
                    c.subject
                );
            }
            eprintln!("{shown} certificates");
            ExitCode::SUCCESS
        }
        "show" if args.len() == 2 => {
            let certs = lib::scan_store();
            match certs
                .iter()
                .find(|c| c.name == args[1] || c.subject.contains(&args[1]))
            {
                Some(c) => {
                    println!("name:     {}", c.name);
                    println!("subject:  {}", c.subject);
                    println!("issuer:   {}", c.issuer);
                    println!("sha256:   {}", c.sha256);
                    println!(
                        "expires:  {:?} ({} days)",
                        c.not_after,
                        c.days_left
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "?".into())
                    );
                    println!(
                        "trust:    {:?}{}",
                        c.trust,
                        if c.local { " (local)" } else { "" }
                    );
                    println!("path:     {}", c.path.display());
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("certificate not found");
                    ExitCode::FAILURE
                }
            }
        }
        "expiry" => {
            let r = lib::expiry_report(&lib::scan_store());
            println!("expired:        {}", r.expired.len());
            for s in r.expired.iter().take(10) {
                println!("  EXPIRED  {s}");
            }
            println!("expiring <=30d: {}", r.expiring_30d.len());
            for s in r.expiring_30d.iter().take(10) {
                println!("  <30d     {s}");
            }
            println!("expiring <=90d: {}", r.expiring_90d.len());
            println!("valid >90d:     {}", r.valid);
            println!("unknown expiry: {}", r.unknown);
            ExitCode::SUCCESS
        }
        "trust" => {
            let (t, u, un) = lib::trust_summary(&lib::scan_store());
            println!("trusted:   {t}");
            println!("untrusted: {u}");
            println!("unlisted:  {un}");
            ExitCode::SUCCESS
        }
        "conf" => {
            let p = lib::ca_conf();
            match std::fs::read_to_string(&p) {
                Ok(t) => {
                    let m = lib::parse_ca_conf(&t);
                    println!("# {} entries from {}", m.len(), p.display());
                    for (k, v) in &m {
                        println!("{k:<50} {v:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error reading {}: {e}", p.display());
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
