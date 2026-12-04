use crate::disk::*;
use anyhow::{ensure, Context, Result};
use pqmix_kem::{freeze_terminal, TerminalHeader};
use pqmix_relation::{hash, roster_digest, Hash};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    pub authority: String,
    pub count: u32,
    pub roster: String,
    pub slots: String,
    #[serde(default)]
    pub casts: Option<String>,
    #[serde(default)]
    pub stages: [Option<String>; 3],
    #[serde(default)]
    pub roots: [Option<String>; 4],
    #[serde(default)]
    pub chain: Option<String>,
    #[serde(default)]
    pub quorum: Option<String>,
    #[serde(default)]
    pub terminal_root: Option<String>,
}
pub fn value(v: &Option<String>) -> Result<&str> {
    Ok(v.as_deref().context("missing authenticated phase pin")?)
}
pub fn digest(s: &str) -> Result<[u8; 48]> {
    ensure!(
        s.len() == 96 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid SHA-384 pin"
    );
    Ok(hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid digest"))?)
}
pub fn pair(s: &str) -> Result<[u8; 2]> {
    Ok(match s {
        "12" => [1, 2],
        "13" => [1, 3],
        "23" => [2, 3],
        _ => anyhow::bail!("invalid trustee quorum"),
    })
}
pub fn sane_count(n: u32) -> Result<()> {
    ensure!((1..=100000).contains(&n), "invalid fixed slot count");
    Ok(())
}
impl Pins {
    pub fn read(path: &Path, allow_synthetic: bool, untrusted: &[&Path]) -> Result<Self> {
        let file = path.canonicalize()?;
        for d in untrusted {
            if d.exists() {
                ensure!(
                    !file.starts_with(d.canonicalize()?),
                    "authentication file inside submitted evidence"
                );
            }
        }
        let p: Self = serde_json::from_slice(&bytes(&file, 8192)?)?;
        sane_count(p.count)?;
        ensure!(
            p.authority == "externally-authenticated"
                || (allow_synthetic && p.authority == "synthetic-self-pinned"),
            "external authenticated pins required"
        );
        for x in [&p.roster, &p.slots]
            .into_iter()
            .chain(p.casts.iter())
            .chain(p.chain.iter())
            .chain(p.terminal_root.iter())
            .chain(p.stages.iter().flatten())
            .chain(p.roots.iter().flatten())
        {
            digest(x)?;
        }
        Ok(p)
    }
    pub fn verify_registration(&self, public: &Path) -> Result<()> {
        let (roster, slots, _) = registered(public, self.count)?;
        ensure!(
            digest(&self.roster)? == roster && digest(&self.slots)? == slots,
            "registration or fixed slots changed"
        );
        Ok(())
    }
}
pub fn registered(public: &Path, n: u32) -> Result<(Hash, Hash, TerminalHeader)> {
    sane_count(n)?;
    let session: [u8; 32] = exact(&public.join("session.bin"), 32)?.try_into().unwrap();
    let keys = exact(&public.join("keys.bin"), 9408)?;
    let mut ids = [[0u8; 48]; 6];
    for (i, key) in keys.chunks_exact(1568).enumerate() {
        for t in key[..1536].chunks_exact(3) {
            let a = u16::from(t[0]) | (u16::from(t[1] & 15) << 8);
            let b = u16::from(t[1] >> 4) | (u16::from(t[2]) << 4);
            ensure!(a < 3329 && b < 3329, "noncanonical public key");
        }
        ids[i] = hash(&[key]);
    }
    ensure!(
        ids.iter().collect::<HashSet<_>>().len() == 6,
        "duplicate role key"
    );
    let commitments = exact(&public.join("tag-commitments.bin"), 144)?;
    let commits: [Hash; 3] =
        std::array::from_fn(|i| commitments[i * 48..(i + 1) * 48].try_into().unwrap());
    let raw = exact(&public.join("credentials.bin"), 32 * n as usize)?;
    ensure!(
        raw.chunks_exact(32).collect::<HashSet<_>>().len() == n as usize,
        "duplicate slot handle"
    );
    let slots = hash(&[
        b"pqmix/board/v1/credentials",
        &session,
        &n.to_be_bytes(),
        &raw,
    ]);
    Ok((
        roster_digest(&session, &ids, &commits),
        slots,
        TerminalHeader::new(n, [1, 2], session, ids)?,
    ))
}
pub fn header(public: &Path, pins: &Pins) -> Result<TerminalHeader> {
    let (_, _, mut h) = registered(public, pins.count)?;
    h.quorum = pair(value(&pins.quorum)?)?;
    Ok(h)
}
fn scan(board: &Path, public: &Path, n: u32, phase: &str) -> Result<Value> {
    let output = Command::new(board)
        .arg("inspect")
        .arg(public)
        .args(["--count", &n.to_string(), "--phase", phase])
        .stderr(Stdio::null())
        .output()?;
    ensure!(
        output.status.success() && output.stdout.len() < 16384,
        "board inspection failed"
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}
fn field(json: &Value, key: &str) -> Result<String> {
    let s = json
        .get(key)
        .and_then(Value::as_str)
        .context("board inspector omitted the requested pin")?;
    digest(s)?;
    Ok(s.to_ascii_lowercase())
}
pub fn root(board: &Path, public: &Path, n: u32, phase: u8) -> Result<String> {
    field(
        &scan(board, public, n, &format!("board{phase}"))?,
        &format!("root{phase}"),
    )
}
pub fn candidate(
    board: Option<&Path>,
    public: &Path,
    n: u32,
    last: Option<u8>,
    quorum: Option<&str>,
) -> Result<Pins> {
    let (r, c, mut head) = registered(public, n)?;
    let mut p = Pins {
        authority: "synthetic-self-pinned".into(),
        count: n,
        roster: hex::encode(r),
        slots: hex::encode(c),
        casts: None,
        stages: Default::default(),
        roots: Default::default(),
        chain: None,
        quorum: None,
        terminal_root: None,
    };
    if let Some(last) = last {
        ensure!(last <= 3, "bad board number");
        let b = board.context("board program required")?;
        p.casts = Some(field(&scan(b, public, n, "casts")?, "casts")?);
        for level in 0..=last {
            p.roots[usize::from(level)] = Some(root(b, public, n, level)?);
            if level > 0 {
                let stage = level - 1;
                p.stages[usize::from(stage)] = Some(field(
                    &scan(b, public, n, &stage.to_string())?,
                    &format!("stage{stage}"),
                )?);
            }
        }
        if last == 3 {
            p.chain = Some(field(&scan(b, public, n, "chain")?, "chain")?);
            if let Some(q) = quorum {
                head.quorum = pair(q)?;
                p.quorum = Some(q.to_owned());
                p.terminal_root = Some(hex::encode(freeze_terminal(
                    &head,
                    regular(&public.join("board-3.bin"))?,
                )?));
            }
        }
    }
    Ok(p)
}
pub(crate) fn receipt_ack(success: bool, stdout: &[u8]) -> Result<()> {
    ensure!(
        success && stdout == b"proof_verification=pass\n",
        "receipt rejected"
    );
    Ok(())
}
pub fn receipt_ok(host: &Path, journal: &Path, receipt: &Path) -> Result<()> {
    let res = Command::new(host)
        .arg("verify")
        .arg(journal)
        .arg(receipt)
        .stderr(Stdio::null())
        .output()?;
    receipt_ack(res.status.success(), &res.stdout)
}
pub fn audited(board: &Path, host: &Path, data: &Path, p: &Pins, phase: Option<u8>) -> Result<()> {
    p.verify_registration(&data.join("public"))?;
    let (verb, tag, anchor) = match phase {
        None => ("verify-chain", "chain".to_owned(), value(&p.chain)?),
        Some(0) => ("verify-casts", "casts".to_owned(), value(&p.casts)?),
        Some(level) if level <= 3 => (
            "verify-stage",
            format!("stage{}", level - 1),
            value(&p.stages[usize::from(level - 1)])?,
        ),
        _ => anyhow::bail!("invalid verification phase"),
    };
    let mut cmd = Command::new(board);
    cmd.arg(verb)
        .arg(data.join("public"))
        .arg(data.join("receipts"))
        .args([
            "--count",
            &p.count.to_string(),
            "--roster",
            &p.roster,
            "--anchor",
            anchor,
            "--verifier",
        ])
        .arg(host);
    if let Some(level @ 1..=3) = phase {
        cmd.args(["--stage", &(level - 1).to_string()]);
    }
    let out = cmd.stderr(Stdio::null()).output()?;
    let expected = format!(
        "scope={} count={} phase={tag} receipt_verification=pass\n",
        &verb[7..],
        p.count
    );
    ensure!(
        out.status.success() && out.stdout == expected.as_bytes(),
        "complete public phase failed"
    );
    Ok(())
}
pub fn prefix(board: &Path, host: &Path, data: &Path, p: &Pins, last: u8) -> Result<()> {
    for phase in 0..=last {
        audited(board, host, data, p, Some(phase))?;
        ensure!(
            digest(&root(board, &data.join("public"), p.count, phase)?)?
                == digest(value(&p.roots[usize::from(phase)])?)?,
            "authorized positional root differs"
        );
    }
    Ok(())
}
pub fn tally(
    board: &Path,
    host: &Path,
    opener: &Path,
    data: &Path,
    terminal: &Path,
    p: &Pins,
) -> Result<Value> {
    let out = Command::new(board)
        .arg("verify-tally")
        .arg(data.join("public"))
        .arg(data.join("receipts"))
        .args([
            "--count",
            &p.count.to_string(),
            "--roster",
            &p.roster,
            "--anchor",
            value(&p.chain)?,
            "--verifier",
        ])
        .arg(host)
        .arg("--terminal")
        .arg(terminal)
        .args(["--terminal-root", value(&p.terminal_root)?, "--opener"])
        .arg(opener)
        .stderr(Stdio::null())
        .output()?;
    ensure!(
        out.status.success() && out.stdout.len() < 16384,
        "tally audit failed"
    );
    let stdout = std::str::from_utf8(&out.stdout)?;
    let mut lines = stdout.lines();
    let response: Value = serde_json::from_str(lines.next().context("no tally result")?)?;
    let target = format!(
        "scope=tally count={} phase=chain receipt_verification=pass",
        p.count
    );
    ensure!(
        lines.next() == Some(target.as_str()) && lines.next().is_none(),
        "wrong public tally acknowledgement"
    );
    ensure!(
        response["quorum"].as_str() == p.quorum.as_deref()
            && digest(
                response["terminal_root"]
                    .as_str()
                    .context("terminal root")?
            )? == digest(value(&p.terminal_root)?)?,
        "wrong release binding"
    );
    Ok(response)
}
