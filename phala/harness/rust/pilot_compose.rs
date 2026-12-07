// Lugano Labs verifier pilot: cross-check the TS compose result with Phala's
// own Rust mechanism (private-ai-gateway crates/aci-verify, same commit).
// Copied into crates/aci-verify/examples/ and run with
//   cargo run --locked -p aci-verify --example pilot_compose -- <report.json>...
// RTMR3 is read from the raw quote at the same v4 offset the TS verifier uses
// (520); the quote itself is verified separately by dcap-qvl.
use aci_verify::dstack::{verify_dstack_compose_measurement, verify_dstack_event_log};
use serde_json::Value;

fn main() {
    for path in std::env::args().skip(1) {
        let report: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        let evidence = &report["attestation"]["evidence"];
        let quote = hex::decode(evidence["quote"].as_str().expect("quote")).expect("hex");
        let rtmr3: [u8; 48] = quote[520..568].try_into().expect("rtmr3");
        let result = verify_dstack_event_log(evidence, Some(&rtmr3))
            .and_then(|log| verify_dstack_compose_measurement(evidence, &log));
        match result {
            Ok(hash) => println!("{path}: ACCEPT compose-hash={hash}"),
            Err(e) => println!("{path}: REJECT {e}"),
        }
    }
}
