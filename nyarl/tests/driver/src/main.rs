//! Nyarl backend test driver.

#![allow(dead_code, unused_imports, unused_mut, unused_variables)]

mod process;
mod relay;
mod report;
mod scenarios;

use std::sync::Arc;
use tokio::sync::Mutex;

const DEFAULT_GROUPS: &str = "A,C,D,E,F,G,H,I,J,K,L,M";
const ALLOWED_GROUPS: &[&str] = &[
    "A", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "P", "ALL",
];

fn parse_groups(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Err("NYARL_DRIVER_GROUPS must not be empty".to_owned());
    }

    let mut selected = Vec::new();
    for item in raw.split(',') {
        let group = item.trim().to_ascii_uppercase();
        if group.is_empty() {
            return Err("NYARL_DRIVER_GROUPS contains an empty group".to_owned());
        }
        if !ALLOWED_GROUPS.contains(&group.as_str()) {
            return Err(format!(
                "unknown driver group {group:?}; allowed groups: {}",
                ALLOWED_GROUPS.join(",")
            ));
        }
        if !selected.contains(&group) {
            selected.push(group);
        }
    }
    Ok(selected)
}

fn group_enabled(selected: &[String], group: &str) -> bool {
    selected
        .iter()
        .any(|item| item == "ALL" || item.eq_ignore_ascii_case(group))
}

#[tokio::main]
async fn main() {
    match run().await {
        Ok(0) => {}
        Ok(failed) => {
            eprintln!("[DRIVER] {failed} scenario(s) failed");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!("[DRIVER] fatal: {error}");
            std::process::exit(2);
        }
    }
}

async fn run() -> Result<usize, String> {
    eprintln!("[DRIVER] start");
    let raw_groups =
        std::env::var("NYARL_DRIVER_GROUPS").unwrap_or_else(|_| DEFAULT_GROUPS.to_owned());
    let selected = parse_groups(&raw_groups)?;
    let binary = process::ensure_current_nyarl_binary()?;
    eprintln!("[DRIVER] nyarl binary: {}", binary.display());

    let results = Arc::new(Mutex::new(Vec::new()));

    if group_enabled(&selected, "A") {
        eprintln!("[DRIVER] A group...");
        scenarios::a_startup::run(results.clone()).await;
        eprintln!("[DRIVER] A done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "C") {
        eprintln!("[DRIVER] C group...");
        scenarios::c_relay_manager::run(results.clone()).await;
        eprintln!("[DRIVER] C done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "D") {
        eprintln!("[DRIVER] D group...");
        scenarios::d_room_process::run(results.clone()).await;
        eprintln!("[DRIVER] D done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "E") {
        eprintln!("[DRIVER] E group...");
        scenarios::e_file_transfer::run(results.clone()).await;
        eprintln!("[DRIVER] E done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "F") {
        eprintln!("[DRIVER] F group...");
        scenarios::f_network::run(results.clone()).await;
        eprintln!("[DRIVER] F done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "G") {
        eprintln!("[DRIVER] G group...");
        scenarios::g_concurrency::run(results.clone()).await;
        eprintln!("[DRIVER] G done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "H") {
        eprintln!("[DRIVER] H group...");
        scenarios::h_persistence::run(results.clone()).await;
        eprintln!("[DRIVER] H done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "I") {
        eprintln!("[DRIVER] I group...");
        scenarios::i_fuzz::run(results.clone()).await;
        eprintln!("[DRIVER] I done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "J") {
        eprintln!("[DRIVER] J group...");
        scenarios::j_robustness::run(results.clone()).await;
        eprintln!("[DRIVER] J done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "K") {
        eprintln!("[DRIVER] K group...");
        scenarios::k_security_codes_tls::run(results.clone()).await;
        eprintln!("[DRIVER] K done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "L") {
        eprintln!("[DRIVER] L group...");
        scenarios::l_legacy_opcode_rejection::run(results.clone()).await;
        eprintln!("[DRIVER] L done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "M") {
        eprintln!("[DRIVER] M group...");
        scenarios::m_file_security::run(results.clone()).await;
        eprintln!("[DRIVER] M done, {} items", results.lock().await.len());
    }
    if group_enabled(&selected, "P") {
        eprintln!("[DRIVER] P group...");
        scenarios::p_performance::run(results.clone()).await;
        eprintln!("[DRIVER] P done, {} items", results.lock().await.len());
    }

    eprintln!("[DRIVER] writing results...");
    let results = Arc::try_unwrap(results)
        .map_err(|_| "driver result state still has outstanding owners".to_owned())?
        .into_inner();
    if results.is_empty() {
        return Err(format!(
            "selected groups {} produced zero scenarios",
            selected.join(",")
        ));
    }
    let failed = results.iter().filter(|item| !item.passed).count();
    report::write_all(&results)?;
    eprintln!("[DRIVER] done, {} total", results.len());
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_parser_rejects_empty_and_unknown_values() {
        assert!(parse_groups("").is_err());
        assert!(parse_groups("A,,B").is_err());
        assert!(parse_groups("B").is_err());
        assert!(parse_groups("Z").is_err());
    }

    #[test]
    fn group_parser_normalizes_and_deduplicates() {
        assert_eq!(parse_groups("a, C,a").unwrap(), vec!["A", "C"]);
    }
}
