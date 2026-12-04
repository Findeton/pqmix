//! Strict whole-stage typed statement, witness and publication rules.
use anyhow::{anyhow, ensure, Context, Result};
use pqmix_batch_io::{election_argument as argument, BatchPublic};
use pqmix_relation::{Hash, MAX_BALLOTS};
use pqmix_specialized::{batch, batch_statement_digest, Circuit, STRICT_REPETITIONS};
use std::{
    fs::{self, File},
    path::Path,
};

pub fn proof_name(stage: u8) -> String {
    format!("stage-{stage}.proof")
}

fn index(name: &str, prefix: &str, suffix: &str, bound: u32) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .is_some_and(|s| {
            s.parse::<u32>()
                .is_ok_and(|i| i < bound && s == i.to_string())
        })
}

/// Public full-profile data contain no old per-row tag or proof files.
pub fn check_layout(public: &Path, receipts: &Path, n: u32) -> Result<()> {
    ensure!((1..=MAX_BALLOTS).contains(&n), "invalid fixed batch count");
    for (dir, is_public) in [(public, true), (receipts, false)] {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("nonstandard public batch filename")?;
            ensure!(
                entry.file_type()?.is_file(),
                "full-profile publication requires regular files"
            );
            let allowed = if is_public {
                matches!(
                    name,
                    "session.bin"
                        | "keys.bin"
                        | "tag-commitments.bin"
                        | "credentials.bin"
                        | "terminal.pqmx"
                ) || index(name, "board-", ".bin", 4)
                    || index(name, "cast-", ".journal", n)
            } else {
                index(name, "cast-", ".receipt", n) || index(name, "stage-", ".proof", 3)
            };
            ensure!(allowed, "unexpected full-profile publication member {name}");
        }
    }
    Ok(())
}

pub struct StrictStage {
    public: BatchPublic,
    roster: Hash,
    anchor: Hash,
    count: usize,
}
impl StrictStage {
    pub fn open(
        public: &Path,
        count: u32,
        stage: u8,
        roster: &Hash,
        raw_anchor: Option<&Hash>,
    ) -> Result<Self> {
        let public = BatchPublic::read(public, count, stage)?;
        let candidate = public.candidate_pins()?;
        ensure!(candidate.roster == *roster, "batch registration differs");
        if let Some(expected) = raw_anchor {
            ensure!(
                candidate.anchor == *expected,
                "whole-stage board roots differ"
            );
        }
        Ok(Self {
            public,
            roster: *roster,
            anchor: candidate.anchor,
            count: count as usize,
        })
    }
    pub fn raw_anchor(&self) -> Hash {
        self.anchor
    }
    pub fn proof_len(&self) -> Result<u64> {
        let frozen = self.public.freeze(&self.roster, &self.anchor)?;
        let keys = vec![[0; 64]; self.count];
        let switches = vec![false; batch::switch_count(self.count)];
        let mut c = Circuit::new();
        batch::predicate(&mut c, &frozen, &keys, &switches).map_err(|e| anyhow!(e))?;
        let shape = c.counts();
        argument::proof_bytes(STRICT_REPETITIONS, shape.inputs, shape.ands)
    }
    pub fn verify(&self, file: File) -> Result<()> {
        let expected = self.proof_len()?;
        ensure!(
            file.metadata()?.is_file() && file.metadata()?.len() == expected,
            "incorrect strict whole-stage proof length"
        );
        let frozen = self.public.freeze(&self.roster, &self.anchor)?;
        let keys = vec![[0; 64]; self.count];
        let switches = vec![false; batch::switch_count(self.count)];
        let stats = argument::verify(
            file,
            &batch_statement_digest(&frozen),
            STRICT_REPETITIONS,
            |c| batch::predicate(c, &frozen, &keys, &switches).map_err(|e| anyhow!(e)),
        )?;
        ensure!(
            stats.proof_bytes == expected,
            "wrong whole-stage proof extent"
        );
        Ok(())
    }
    pub fn prove(&self, private: &Path, out: &mut File) -> Result<()> {
        let frozen = self.public.freeze(&self.roster, &self.anchor)?;
        let (keys, switches) = self.public.witness(&frozen, private)?;
        let stats = argument::prove(
            &mut *out,
            &batch_statement_digest(&frozen),
            STRICT_REPETITIONS,
            |c| batch::predicate(c, &frozen, &keys, &switches).map_err(|e| anyhow!(e)),
        )?;
        ensure!(
            out.metadata()?.len() == stats.proof_bytes,
            "incomplete whole-stage proof"
        );
        out.sync_all()?;
        Ok(())
    }
}
