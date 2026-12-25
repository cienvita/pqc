//! Conformance harness. Reads one command per line on stdin and writes one
//! result line on stdout. The protocol is described in spec/README.md.

use std::io::{self, BufRead, Write};

use pqc::mldsa::{self, Params};
use pqc::shake::Shake;

fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    if text == "-" {
        return Ok(Vec::new());
    }
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return Err("bad hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect()
}

fn params(name: &str) -> Result<&'static Params, String> {
    [&mldsa::ML_DSA_44, &mldsa::ML_DSA_65, &mldsa::ML_DSA_87]
        .into_iter()
        .find(|p| p.name() == name)
        .ok_or_else(|| "unknown parameter set".to_string())
}

fn run(args: &[&str]) -> Result<String, String> {
    match args {
        ["shake", alg, msg, out_len] => {
            let mut shake = match *alg {
                "SHAKE128" => Shake::shake128(),
                "SHAKE256" => Shake::shake256(),
                "SHA3-256" => Shake::sha3_256(),
                "SHA3-512" => Shake::sha3_512(),
                _ => return Err("unknown algorithm".into()),
            };
            let out_len: usize = out_len.parse().map_err(|_| "bad output length")?;
            if out_len > 1 << 20 {
                return Err("bad output length".into());
            }
            let mut out = vec![0; out_len];
            shake.absorb(&from_hex(msg)?);
            shake.squeeze(&mut out);
            Ok(to_hex(&out))
        }
        ["keygen", set, seed] => {
            let p = params(set)?;
            let seed: [u8; 32] = from_hex(seed)?.try_into().map_err(|_| "bad seed length")?;
            let mut pk = vec![0; p.public_key_bytes()];
            let mut sk = vec![0; p.private_key_bytes()];
            mldsa::generate_key(p, &seed, &mut pk, &mut sk).map_err(|e| e.to_string())?;
            Ok(format!("{} {}", to_hex(&pk), to_hex(&sk)))
        }
        ["sign", set, sk, msg, ctx, rnd] => {
            let p = params(set)?;
            let rnd: [u8; 32] = from_hex(rnd)?.try_into().map_err(|_| "bad rnd length")?;
            let mut sig = vec![0; p.signature_bytes()];
            mldsa::sign(
                p,
                &from_hex(sk)?,
                &from_hex(msg)?,
                &from_hex(ctx)?,
                &rnd,
                &mut sig,
            )
            .map_err(|e| e.to_string())?;
            Ok(to_hex(&sig))
        }
        [op @ ("sign-internal" | "sign-mu"), set, sk, input, rnd] => {
            let p = params(set)?;
            let rnd: [u8; 32] = from_hex(rnd)?.try_into().map_err(|_| "bad rnd length")?;
            let (sk, input) = (from_hex(sk)?, from_hex(input)?);
            let mut sig = vec![0; p.signature_bytes()];
            let passes = if *op == "sign-mu" {
                let mu: [u8; 64] = input.try_into().map_err(|_| "bad mu length")?;
                mldsa::sign_mu(p, &sk, &mu, &rnd, &mut sig)
            } else {
                mldsa::sign_internal(p, &sk, &input, &rnd, &mut sig)
            }
            .map_err(|e| e.to_string())?;
            Ok(format!("{} {passes}", to_hex(&sig)))
        }
        ["verify", set, pk, msg, ctx, sig] => {
            let p = params(set)?;
            let ok = mldsa::verify(
                p,
                &from_hex(pk)?,
                &from_hex(msg)?,
                &from_hex(ctx)?,
                &from_hex(sig)?,
            );
            Ok(ok.to_string())
        }
        _ => Err("unknown command".into()),
    }
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let args: Vec<&str> = line.split_whitespace().collect();
        if args.is_empty() {
            continue;
        }
        match run(&args) {
            Ok(result) => writeln!(out, "{result}")?,
            Err(error) => writeln!(out, "error {error}")?,
        }
        out.flush()?;
    }
    Ok(())
}
