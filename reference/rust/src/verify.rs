//! Per-input QOP spending rules (spec sections 2, 3) and the transaction-wide
//! facts/followers rule (section 5).

use crate::qop::{dated_content, parse_path, qtag, recover_e, split_sig, tree_content, w_recover};
use crate::script::{run, Env, Outcome, MAX_ELEM};
use crate::sighash::{annex_of, program_of, tapbranch_hash, tapleaf_hash, TxCtx};
use crate::tx::{witness_size, SpentOutput, Tx};

#[derive(Clone, Debug, PartialEq)]
pub enum InStatus {
    /// Succeeded; Some(q) when it is a fact (hash type 0x04 on E or W).
    Ok(Option<[u8; 32]>),
    /// Succeeded through the dated form of W (spec 3.2.1): the program, whether it is a fact (0x04), and the day t.
    Dated([u8; 32], bool, u32),
    /// Succeeded through an unknown leaf version: an open fact for q (section 5). It never counts toward uniqueness.
    Open([u8; 32]),
    Follower([u8; 32]),
    Skipped,
    Fail(String),
    Unsupported(String),
}

impl InStatus {
    pub fn text(&self) -> String {
        match self {
            InStatus::Ok(_) | InStatus::Open(_) | InStatus::Dated(..) => "ok".into(),
            InStatus::Follower(_) => "follower".into(),
            InStatus::Skipped => "skipped (not v3)".into(),
            InStatus::Fail(s) => format!("fail: {}", s),
            InStatus::Unsupported(s) => format!("fail: {}", s),
        }
    }
    pub fn passed(&self) -> bool {
        matches!(self, InStatus::Ok(_) | InStatus::Open(_) | InStatus::Dated(..) | InStatus::Follower(_) | InStatus::Skipped)
    }
}

#[derive(Debug)]
pub struct Verdict {
    pub valid: bool,
    pub inputs: Vec<String>,
    pub tx_rule: String,
    /// Inputs that hit an opcode this verifier does not implement.
    pub unsupported: Vec<String>,
}

fn msg_for(ctx: &TxCtx, idx: usize, ht: u8) -> Result<[u8; 32], String> {
    if ht == 0x04 {
        Ok(ctx.txwide)
    } else {
        ctx.sighash(idx, ht, None)
    }
}

pub fn check_input(ctx: &TxCtx, idx: usize) -> InStatus {
    let spk = &ctx.spent[idx].script_pubkey;
    let q: [u8; 32] = match program_of(spk, 3) {
        Some(p) => p.try_into().unwrap(),
        None => return InStatus::Skipped,
    };
    let witness = &ctx.tx.inputs[idx].witness;
    match check_v3(ctx, idx, &q, witness) {
        Ok(s) => s,
        Err(e) => InStatus::Fail(e),
    }
}

fn check_v3(ctx: &TxCtx, idx: usize, q: &[u8; 32], witness: &[Vec<u8>]) -> Result<InStatus, String> {
    // 1. annex
    let mut stack: Vec<Vec<u8>> = witness.to_vec();
    if annex_of(witness).is_some() {
        stack.pop();
    }
    // 2. follower
    if stack.len() == 1 && stack[0] == [0x04] {
        return Ok(InStatus::Follower(*q));
    }
    // 3. control block
    if stack.len() < 2 {
        return Err("fewer than two stack items".into());
    }
    let c = stack.pop().unwrap();
    if c.is_empty() {
        return Err("control block bad length".into());
    }
    let v = c[0] & 0xfe;
    // path nodes, and for E the gate g and the control block with the gate replaced by its hash (spec 3.1)
    let mut nodes: Vec<[u8; 32]> = vec![];
    let mut gate = [0u8; 16];
    let mut ctilde: Vec<u8> = vec![];
    if v == 0xe2 {
        if c.len() == 33 {
            nodes.push(qtag("sib", &[&c[17..33]]));
        } else if c.len() >= 17 && (c.len() - 17).is_multiple_of(32) && (c.len() - 17) / 32 <= 127 {
            for o in (17..c.len()).step_by(32) {
                nodes.push(c[o..o + 32].try_into().unwrap());
            }
        } else {
            return Err("control block bad length".into());
        }
        gate = qtag("gate", &[&c[1..17]])[..16].try_into().unwrap();
        ctilde.push(c[0]);
        ctilde.extend_from_slice(&gate);
        ctilde.extend_from_slice(&c[17..]);
    } else {
        if !(c.len() - 1).is_multiple_of(32) || (c.len() - 1) / 32 > 128 {
            return Err("control block bad length".into());
        }
        for o in (1..c.len()).step_by(32) {
            nodes.push(c[o..o + 32].try_into().unwrap());
        }
    }
    if c[0] & 1 == 0 {
        return Err("control byte low bit clear".into());
    }
    let m = (c.len() - 1) / 32;
    // 4. leaf
    let mut fact = false;
    let mut day: Option<u32> = None;
    let content: Vec<u8> = match v {
        0xe2 => {
            if stack.len() != 1 {
                return Err("E leaf needs exactly one stack item".into());
            }
            let (body, ht) = split_sig(&stack[0], 64)?;
            let mm = msg_for(ctx, idx, ht)?;
            let p = recover_e(&ctilde, body, &mm)?;
            fact = ht == 0x04;
            let mut content = p.to_vec();
            content.extend_from_slice(&gate);
            content
        }
        0xe4 => {
            if stack.len() != 2 && stack.len() != 6 {
                return Err("W leaf needs two or six stack items".into());
            }
            let (body, ht) = split_sig(&stack[0], 266)?;
            if m == 0 {
                return Err("W with m = 0".into());
            }
            let pt: [u8; 16] = qtag("seed", &[&c[1..]])[..16].try_into().unwrap();
            let mm = msg_for(ctx, idx, ht)?;
            let k;
            
            let out: Vec<u8> = if stack.len() == 6 {
                let (t, d) = dated_content(&c[1..], &pt, body, &stack[1], &stack[2], &stack[3], &stack[4], &stack[5], &mm)?;
                day = Some(d);
                t.to_vec()
            } else {
                let path = &stack[1];
                let (j, h) = parse_path(path)?;
                let ps = qtag("seed", &[&c[1..], &j.to_be_bytes()]);
                k = w_recover(&ps[..16], body, &mm)?;
                tree_content(&pt, j, h, path, &k).to_vec()
            };
            fact = ht == 0x04;
            out
        }
        _ => stack.last().unwrap().clone(),
    };
    let unknown = !matches!(v, 0xe2 | 0xe4 | 0xc0);
    // 5. commitment
    let mut k = tapleaf_hash(v, &content);
    let leaf_hash = k;
    if v == 0xe4 {
        k = qtag("sib", &[&k[..16]]);
    }
    for node in &nodes {
        k = tapbranch_hash(&k, node);
    }
    if k != *q {
        return Err("commitment mismatch".into());
    }
    // 6. execution
    if v == 0xc0 {
        let script = stack.pop().unwrap();
        for it in &stack {
            if it.len() > MAX_ELEM {
                return Err("stack item over 520 bytes".into());
            }
        }
        let mut env = Env {
            ctx,
            idx,
            leaf_hash,
            budget: witness_size(witness) as i64 + 50,
        };
        return match run(&mut env, &script, stack) {
            Outcome::Ok => Ok(InStatus::Ok(None)),
            Outcome::Fail(e) => Err(e),
            Outcome::Unsupported(e) => Ok(InStatus::Unsupported(e)),
        };
    }
    if unknown {
        return Ok(InStatus::Open(*q));
    }
    if let Some(d) = day {
        return Ok(InStatus::Dated(*q, fact, d));
    }
    Ok(InStatus::Ok(if fact { Some(*q) } else { None }))
}

/// Facts-and-followers rule over per-input results (section 5). Only E/W facts count toward uniqueness; a follower
/// needs a fact of either kind (open facts included) at a lower input index.
pub fn tx_rule(statuses: &[InStatus]) -> Result<(), String> {
    let fact_of = |s: &InStatus| match s {
        InStatus::Ok(Some(q)) => Some(*q),
        InStatus::Dated(q, true, _) => Some(*q),
        _ => None,
    };
    let mut facts: Vec<[u8; 32]> = vec![];
    // per program, the lowest input index of a fact of either kind
    let mut first: Vec<([u8; 32], usize)> = vec![];
    for (i, s) in statuses.iter().enumerate() {
        let q = if let Some(q) = fact_of(s) {
            if facts.contains(&q) {
                return Err("more than one fact for a program".into());
            }
            facts.push(q);
            q
        } else if let InStatus::Open(q) = s {
            *q
        } else {
            continue;
        };
        if !first.iter().any(|(p, _)| *p == q) {
            first.push((q, i));
        }
    }
    for (i, s) in statuses.iter().enumerate() {
        if let InStatus::Follower(q) = s {
            match first.iter().find(|(p, _)| p == q) {
                None => return Err("follower without a fact for its program".into()),
                Some((_, fi)) if *fi >= i => return Err("follower not after its fact".into()),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Section 5 (dated spends): a coin spent by a dated input, or by a follower of a dated lead, must have been created at
/// height T - DATED_MATURITY or below, where T = b0 + 144 t is the horizon of the day.
pub const DATED_MATURITY: u64 = 100;

/// The dated-spend rule of section 5: the spend is in a block at height T = b0 + 144 t or above (`block_height`, the next
/// block's height in the mempool), and the coin of a dated input, and of every follower of a dated lead, was created at
/// height T - 100 or below. The early rule is settled over every dated input first. Either half is skipped when its height
/// is missing.
pub fn dated_rule(statuses: &[InStatus], spent: &[SpentOutput], b0: u32, block_height: Option<u32>) -> Result<(), String> {
    if let Some(bh) = block_height {
        for s in statuses {
            if let InStatus::Dated(_, _, day) = s {
                if (bh as u64) < b0 as u64 + 144 * *day as u64 {
                    return Err("dated spend in a block before its day (early)".into());
                }
            }
        }
    }
    for (i, s) in statuses.iter().enumerate() {
        if let InStatus::Dated(q, lead, day) = s {
            let newest = (b0 as u64 + 144 * *day as u64) as i64 - DATED_MATURITY as i64;
            let too_new = |k: usize| spent[k].height.is_some_and(|h| h as i64 > newest);
            if too_new(i) {
                return Err("dated spend of a coin newer than its horizon less the maturity".into());
            }
            if *lead {
                for (k, f) in statuses.iter().enumerate().skip(i + 1) {
                    if matches!(f, InStatus::Follower(fq) if fq == q) && too_new(k) {
                        return Err("follower of a dated lead spends a coin newer than its horizon less the maturity".into());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Both parts active.
pub fn verify_tx(tx: &Tx, spent: &[SpentOutput]) -> Verdict {
    verify_tx_with(tx, spent, true, 0, None)
}

/// `scripts` is part 2 (OP_CHECKSIGQOP); with it off only part 1 applies. `b0` is the activation height, from which the
/// horizon of a dated spend is counted; `block_height` is the height of the block that holds the spend.
pub fn verify_tx_with(tx: &Tx, spent: &[SpentOutput], scripts: bool, b0: u32, block_height: Option<u32>) -> Verdict {
    if spent.len() != tx.inputs.len() {
        return Verdict {
            valid: false,
            inputs: vec![],
            tx_rule: "fail: spent_outputs count does not match inputs".into(),
            unsupported: vec![],
        };
    }
    let ctx = TxCtx::new(tx, spent).with_scripts(scripts);
    let statuses: Vec<InStatus> = (0..tx.inputs.len()).map(|i| check_input(&ctx, i)).collect();
    let all_pass = statuses.iter().all(|s| s.passed());
    let rule = if all_pass { tx_rule(&statuses).and_then(|_| dated_rule(&statuses, spent, b0, block_height)) } else { Ok(()) };
    let unsupported = statuses
        .iter()
        .filter_map(|s| if let InStatus::Unsupported(e) = s { Some(e.clone()) } else { None })
        .collect();
    Verdict {
        valid: all_pass && rule.is_ok(),
        inputs: statuses.iter().map(|s| s.text()).collect(),
        tx_rule: match rule {
            Ok(()) => "ok".into(),
            Err(e) => format!("fail: {}", e),
        },
        unsupported,
    }
}
