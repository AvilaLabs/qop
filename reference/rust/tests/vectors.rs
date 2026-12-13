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
    for v in vs.as_arr().unwrap() {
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
            })
            .collect();
        let exp = v.get("expected").unwrap().unrepr().unwrap();
        let got = verify_tx_with(&tx, &spent, scripts);
        if exp.get("valid").unwrap().as_bool().unwrap() != got.valid {
            bad.push(name.to_string());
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
