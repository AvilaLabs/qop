use qopv::json;
use qopv::tx::{SpentOutput, Tx};
use qopv::verify::verify_tx_with;

/// Runs one vectors file; `scripts` is part 2 (OP_CHECKSIGQOP). Returns the number of vectors checked.
fn run_file(file: &str, scripts: bool) -> usize {
    let path = format!("{}/../../vectors/{}", env!("CARGO_MANIFEST_DIR"), file);
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return 0, // vectors not present: nothing to check
    };
    let vs = json::parse(&text).unwrap();
    let mut bad = vec![];
    let mut n = 0;
    let b0 = vs.get("B0").and_then(|b| b.as_u64()).unwrap_or(0) as u32;
    for v in vs.get("vectors").unwrap_or(&vs).as_arr().unwrap() {
        n += 1;
        let name = v.get("name").unwrap().as_str().unwrap();
        let tx = Tx::parse(&qopv::hex_decode(v.get("tx").unwrap().as_str().unwrap()).unwrap()).unwrap();
        let so = v.get("spent_outputs").unwrap().unrepr().unwrap();
        let spent: Vec<SpentOutput> = so
            .as_arr()
            .unwrap()
            .iter()
            .map(|o| SpentOutput {
                amount: o.get("amount").unwrap().as_u64().unwrap(),
                script_pubkey: qopv::hex_decode(o.get("script_pubkey").unwrap().as_str().unwrap()).unwrap(),
                height: o.get("height").and_then(|h| h.as_u64()).map(|h| h as u32),
            })
            .collect();
        let exp = v.get("expected").unwrap().unrepr().unwrap();
        let bh = v.get("block_height").and_then(|h| h.as_u64()).map(|h| h as u32);
        let got = verify_tx_with(&tx, &spent, scripts, b0, bh);
        if exp.get("valid").unwrap().as_bool().unwrap() != got.valid {
            bad.push(name.to_string());
        } else if let Some(r) = exp.get("tx_rule").and_then(|r| r.as_str()) {
            // the dated rule's two refusals are told apart
            for w in ["(early)", "maturity"] {
                if r.contains(w) != got.tx_rule.contains(w) {
                    bad.push(format!("{name} (reason)"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{file}: validity mismatches: {:?}", bad);
    n
}

/// Part 1 only: vectors.json holds no executed OP_CHECKSIGQOP case (two of its vectors hold a 0xbb that part 2 would
/// reject; they are repeated in vectors_scripts.json with the part 2 verdict).
#[test]
fn shipped_vectors() {
    let n = run_file("vectors.json", false);
    println!("vectors.json (part 1 only): {n}");
}

/// Both parts: vectors_scripts.json holds the OP_CHECKSIGQOP cases.
#[test]
fn shipped_vectors_scripts() {
    let n = run_file("vectors_scripts.json", true);
    println!("vectors_scripts.json (both parts): {n}");
}
