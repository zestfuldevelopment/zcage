//! How long a writer takes to open a store of a given size, for `README.md`.
//!
//! `cargo run --release -p zcage-audit-store --example start_time -- <records>`

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::Value;
    use std::time::Instant;
    use zcage_audit_store::Store;

    let records: u64 = std::env::args().nth(1).ok_or("how many records")?.parse()?;
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/audit/accept/decision-granted.json"
    );
    let mut record: Value = serde_json::from_slice(&std::fs::read(fixture)?)?;
    let dir = std::env::temp_dir().join(format!("zcage-start-time-{}", std::process::id()));
    Store::init(&dir)?;
    // Every record is synced, so making a large store this way would take hours
    // on a disk. Put TMPDIR on a filesystem in memory.
    let (mut store, _) = Store::open(&dir)?;
    for n in 1..=records {
        record["event_id"] = format!("00000000-0000-4000-8000-{n:012}").into();
        record["producer"]["sequence"] = n.into();
        record["ingestion"]["log_position"] = n.into();
        store.append(1000, &record)?;
    }
    drop(store);
    let mut bytes = 0;
    for entry in std::fs::read_dir(&dir)? {
        bytes += entry?.metadata()?.len();
    }
    let started = Instant::now();
    let opened = Store::open(&dir)?;
    let took = started.elapsed();
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let peak = status
        .lines()
        .find(|l| l.starts_with("VmHWM"))
        .unwrap_or("");
    println!(
        "{} records, {} MiB: opened in {took:.2?}. {peak}",
        opened.1.records,
        bytes >> 20
    );
    drop(opened);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    println!("a store is written on Unix only");
}
