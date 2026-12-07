// Lugano Labs verifier pilot: dcap-qvl v0.7.1 (Rust) on a shipped sample quote.
// Copied into dcap-qvl/examples/ and run with `cargo run --locked --example pilot_tcb`.
//
// Usage: pilot_tcb <quote_file> <collateral_json> <now_secs>
// Prints one JSON line per policy: default verify(), QuotePolicy::strict(now),
// and strict(now).allow_status(OutOfDate).
use dcap_qvl::{verify::QuoteVerifier, QuoteCollateralV3, QuotePolicy, TcbStatus};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quote = std::fs::read(&args[1]).expect("read quote");
    let collateral: QuoteCollateralV3 =
        serde_json::from_str(&std::fs::read_to_string(&args[2]).expect("read collateral"))
            .expect("parse collateral");
    let now: u64 = args[3].parse().expect("now_secs");
    let verifier = QuoteVerifier::new_prod();

    let default = verifier.verify(&quote, &collateral, now);
    match default {
        Ok(r) => println!(
            "{{\"policy\":\"default verify()\",\"now\":{now},\"ok\":true,\"status\":\"{}\",\"advisories\":{:?}}}",
            r.status, r.advisory_ids
        ),
        Err(e) => println!(
            "{{\"policy\":\"default verify()\",\"now\":{now},\"ok\":false,\"error\":{:?}}}",
            format!("{e:#}")
        ),
    }

    let policies: Vec<(&str, QuotePolicy)> = vec![
        ("QuotePolicy::strict(now)", QuotePolicy::strict(now)),
        (
            "QuotePolicy::strict(now).allow_status(OutOfDate)",
            QuotePolicy::strict(now).allow_status(TcbStatus::OutOfDate),
        ),
    ];
    for (name, policy) in policies {
        match verifier.verify_with_policy(&quote, &collateral, now, &policy) {
            Ok(c) => println!(
                "{{\"policy\":\"{name}\",\"now\":{now},\"ok\":true,\"status\":\"{:?}\"}}",
                c.tcb.status
            ),
            Err(e) => println!(
                "{{\"policy\":\"{name}\",\"now\":{now},\"ok\":false,\"error\":{:?}}}",
                format!("{e:#}")
            ),
        }
    }
}
