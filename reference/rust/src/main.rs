use qopv::json::{self, escape, J};
use qopv::tx::{SpentOutput, Tx};
use qopv::verify::{verify_tx_with, Verdict};
use qopv::hex_decode;

fn spent_from_json(j: &J) -> Result<Vec<SpentOutput>, String> {
    let j = j.unrepr()?;
    let arr = j.as_arr().ok_or("spent_outputs is not an array")?;
    arr.iter()
        .map(|o| {
            let amount = o.get("amount").and_then(|a| a.as_u64()).ok_or("bad amount")?;
            let spk = o.get("script_pubkey").and_then(|a| a.as_str()).ok_or("bad script_pubkey")?;
            let height = o.get("height").and_then(|a| a.as_u64()).map(|h| h as u32);
            Ok(SpentOutput { amount, script_pubkey: hex_decode(spk)?, height })
        })
        .collect()
}

fn run_case(tx_hex: &str, spent: &J, scripts: bool, b0: u32, block_height: Option<u32>) -> Result<Verdict, String> {
    let tx = Tx::parse(&hex_decode(tx_hex)?)?;
    let spent = spent_from_json(spent)?;
    Ok(verify_tx_with(&tx, &spent, scripts, b0, block_height))
}

fn class(s: &str) -> &str {
    s.split([':', ' ']).next().unwrap_or("")
}

fn verdict_json(v: &Verdict) -> String {
    let ins: Vec<String> = v.inputs.iter().map(|s| escape(s)).collect();
    let un: Vec<String> = v.unsupported.iter().map(|s| escape(s)).collect();
    format!(
        "{{\"valid\":{},\"inputs\":[{}],\"tx_rule\":{},\"unsupported\":[{}]}}",
        v.valid,
        ins.join(","),
        escape(&v.tx_rule),
        un.join(",")
    )
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // --part1: part 1 only (0xbb is OP_SUCCESS187); the default is both parts.
    let scripts = !args.iter().any(|a| a == "--part1");
    args.retain(|a| a != "--part1");
    if !args.is_empty() && args[0] == "--case" {
        if args.len() != 3 && args.len() != 4 {
            eprintln!("usage: qop-verify [--part1] --case <hex tx> <spent_outputs json or file> [block height]");
            std::process::exit(2);
        }
        let so = if args[2].trim_start().starts_with(['[', '{']) {
            args[2].clone()
        } else {
            std::fs::read_to_string(&args[2]).unwrap_or_else(|e| {
                eprintln!("cannot read {}: {}", args[2], e);
                std::process::exit(2)
            })
        };
        let out = json::parse(&so).and_then(|j| run_case(&args[1], &j, scripts, 0, args.get(3).and_then(|h| h.parse().ok())));
        match out {
            Ok(v) => println!("{}", verdict_json(&v)),
            Err(e) => println!("{{\"valid\":false,\"error\":{}}}", escape(&e)),
        }
        return;
    }
    if args.len() != 1 {
        eprintln!("usage: qop-verify [--part1] <vectors.json> | --case <hex tx> <spent_outputs json>");
        std::process::exit(2);
    }
    let text = std::fs::read_to_string(&args[0]).unwrap_or_else(|e| {
        eprintln!("cannot read {}: {}", args[0], e);
        std::process::exit(2)
    });
    let doc = json::parse(&text).expect("vectors json");
    // {"B0": activation height, "vectors": [...]}; a bare array is read with B0 = 0
    let b0 = doc.get("B0").and_then(|b| b.as_u64()).unwrap_or(0) as u32;
    let vectors = doc.get("vectors").unwrap_or(&doc);
    let (mut pass, mut exact, mut total) = (0, 0, 0);
    for v in vectors.as_arr().expect("array") {
        total += 1;
        let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        let tx_hex = v.get("tx").and_then(|n| n.as_str()).unwrap_or("");
        let exp = match v.get("expected").map(|e| e.unrepr()) {
            Some(Ok(e)) => e,
            _ => {
                println!("FAIL {name}: unreadable expected");
                continue;
            }
        };
        let bh = v.get("block_height").and_then(|h| h.as_u64()).map(|h| h as u32);
        let got = match run_case(tx_hex, v.get("spent_outputs").unwrap_or(&J::Null), scripts, b0, bh) {
            Ok(g) => g,
            Err(e) => {
                println!("FAIL {name}: error {e}");
                continue;
            }
        };
        let exp_valid = exp.get("valid").and_then(|b| b.as_bool());
        let exp_inputs: Vec<String> = exp
            .get("inputs")
            .and_then(|a| a.as_arr())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let exp_rule = exp.get("tx_rule").and_then(|s| s.as_str()).unwrap_or("").to_string();
        let ok = exp_valid == Some(got.valid)
            && exp_inputs.len() == got.inputs.len()
            && exp_inputs.iter().zip(&got.inputs).all(|(a, b)| class(a) == class(b))
            && class(&exp_rule) == class(&got.tx_rule);
        let same = ok && exp_inputs == got.inputs && exp_rule == got.tx_rule;
        if ok {
            pass += 1;
            if same {
                exact += 1;
                println!("PASS {name}");
            } else {
                println!("PASS {name}  (detail text differs: got {:?} / {}; expected {:?} / {})", got.inputs, got.tx_rule, exp_inputs, exp_rule);
            }
        } else {
            println!(
                "FAIL {name}: got valid={} {:?} rule={}; expected valid={:?} {:?} rule={}",
                got.valid, got.inputs, got.tx_rule, exp_valid, exp_inputs, exp_rule
            );
        }
        for u in &got.unsupported {
            println!("     note: {u} (unsupported by this verifier)");
        }
    }
    println!("{pass}/{total} passed ({exact} with identical status text)");
    if pass != total {
        std::process::exit(1);
    }
}
