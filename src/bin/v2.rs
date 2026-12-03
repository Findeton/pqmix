//! Single-process synthetic exercise of three proof profiles and the co-endorsed opening.
use pqmix::ballot;
use pqmix::dkg::{self, DkgPublic};
use pqmix::hash::{Digest, Hasher};
use pqmix::params::{Config, Params};
use pqmix::pke::{encode, Ct};
use pqmix::sample::{enable_public_fixture, fresh_seed};
use pqmix::shuffle;
use pqmix::v2_auth::{self, Signers};
use pqmix::v2_board::{self, AcceptedCheck, BoardConfig, Profile, PublicChain};
use pqmix::v2_open::{self, Stage};
use pqmix::v2_private_check::OfflineInput;
use pqmix::v2_replicated;
use pqmix::v2_witness::{self, WitnessBoard};
use std::time::Instant;

const USAGE: &str =
    "usage: ./run.sh [toy|candidate] [fresh|replay] [replicated|witness|fs] [ab|ba] [01|02|12]";
const VOTES: [u8; 8] = [0, 1, 0, 2, 1, 0, 2, 0];

struct Produced<'a> {
    fixed: Digest,
    chain: PublicChain,
    local_evaluator: Option<WitnessBoard<'a>>,
}

fn witness_chain<'a>(
    p: &'a Params,
    d: &'a DkgPublic,
    cfg: &BoardConfig,
    ctx: &Digest,
    expected: &[Vec<u64>],
    sign: &mut Signers,
) -> Result<Produced<'a>, String> {
    let mut service = WitnessBoard::new(p, &d.pk, ctx, &cfg.voters, &cfg.mixers)?;
    let mut ballots = Vec::with_capacity(expected.len());
    for (i, m) in expected.iter().enumerate() {
        let seed = fresh_seed();
        let raw = v2_witness::cast(p, &d.pk, m, &seed)?;
        let stmt = service.submit_ballot(cfg.voters[i], i, &raw, m, &seed)?;
        ballots.push((raw, AcceptedCheck::Witness(sign.receipt(i, &stmt)?)));
    }
    let fixed = service.freeze()?;
    let mut stages = Vec::new();
    for (i, &role) in cfg.mixers.iter().enumerate() {
        let seed = fresh_seed();
        let out = shuffle::mix(p, &d.pk, service.current()?, &seed);
        let stmt = service.submit_mix(role, i, &out, &seed)?;
        stages.push((
            out,
            AcceptedCheck::Witness(sign.receipt(expected.len() + i, &stmt)?),
        ));
    }
    Ok(Produced {
        fixed,
        chain: PublicChain::Registered { ballots, stages },
        local_evaluator: Some(service),
    })
}
fn replicated_chain<'a>(
    p: &'a Params,
    d: &'a DkgPublic,
    cfg: &BoardConfig,
    ctx: &Digest,
    expected: &[Vec<u64>],
    signers: &mut Signers,
    input_tickets: Vec<OfflineInput>,
) -> Result<Produced<'a>, String> {
    let setup = v2_witness::setup_statement(p, &d.pk, ctx, &cfg.voters, &cfg.mixers);
    let mut ballots = Vec::new();
    let mut checks = Vec::new();
    let mut current = Vec::new();
    let mut tickets = input_tickets.into_iter();
    let mut bits = 0usize;
    let mut bytes = 0usize;
    let mut statements = 0usize;
    for (i, m) in expected.iter().enumerate() {
        let seed = fresh_seed();
        let raw = v2_witness::cast(p, &d.pk, m, &seed)?;
        let id = cfg.voters[i];
        let statement = v2_witness::ballot_statement(&setup, i, id, &raw);
        let (approval, digest) = v2_replicated::certify_cast(
            p,
            &d.pk,
            signers,
            &statement,
            i,
            id,
            &raw,
            m,
            &seed,
            tickets.next().ok_or("missing offline cast ticket")?,
        )?;
        v2_replicated::simulate_cast_check(p, &d.pk, &statement, i, id, &raw, i % 3)?;
        if !approval.matches_each_corrupt_residual_view(p)? {
            return Err("private cast-check simulation differs".into());
        }
        bits += approval.masked.bit_count;
        bytes += approval.masked.packed.len()
            + approval
                .posts
                .iter()
                .map(|x| 8 * x.residue_words())
                .sum::<usize>();
        statements += 1;
        checks.push(digest);
        current.push(raw.project(p)?);
        ballots.push((raw, AcceptedCheck::Replicated(Box::new(approval))));
    }
    let fixed = v2_witness::board_statement(&setup, &checks);
    let mut previous = fixed;
    let mut stages = Vec::new();
    for (i, &id) in cfg.mixers.iter().enumerate() {
        let seed = fresh_seed();
        let next = shuffle::mix(p, &d.pk, &current, &seed);
        let statement = v2_witness::mix_statement(&fixed, &previous, i, id, &current, &next);
        let (approval, digest) = v2_replicated::certify_mix(
            p,
            &d.pk,
            signers,
            &statement,
            i,
            id,
            expected.len() + i,
            &current,
            &next,
            &seed,
            tickets.next().ok_or("missing offline mix ticket")?,
        )?;
        v2_replicated::simulate_mix_check(
            p,
            &d.pk,
            &statement,
            i,
            id,
            &current,
            &next,
            (expected.len() + i) % 3,
        )?;
        if !approval.matches_each_corrupt_residual_view(p)? {
            return Err("private mix-check simulation differs".into());
        }
        bits += approval.masked.bit_count;
        bytes += approval.masked.packed.len()
            + approval
                .posts
                .iter()
                .map(|x| 8 * x.residue_words())
                .sum::<usize>();
        statements += 1;
        previous = digest;
        current = next.clone();
        stages.push((next, AcceptedCheck::Replicated(Box::new(approval))));
    }
    if tickets.next().is_some() {
        return Err("unconsumed offline ticket".into());
    }
    println!("private_checks={statements} offline_input_mask_bits={bits} coupled_residual_views={} independent_private_check_simulations={statements} packed_mask_and_public_residue_bytes={bytes} online_witness_evaluator=absent",3*statements);
    Ok(Produced {
        fixed,
        chain: PublicChain::Registered { ballots, stages },
        local_evaluator: None,
    })
}

fn fs_chain<'a>(
    p: &'a Params,
    d: &'a DkgPublic,
    cfg: &BoardConfig,
    ctx: &Digest,
    expected: &[Vec<u64>],
) -> Result<Produced<'a>, String> {
    let ballots: Vec<_> = expected
        .iter()
        .enumerate()
        .map(|(i, m)| {
            ballot::encrypt(
                p,
                &d.pk,
                &v2_board::fs_ballot_context(ctx, i, cfg.voters[i]),
                m,
                &fresh_seed(),
            )
        })
        .collect();
    let fixed = v2_board::fs_frozen(ctx, &ballots);
    let mut current: Vec<Ct> = ballots.iter().map(|b| ballot::strip(p, b)).collect();
    let mut stages = Vec::new();
    for (i, &role) in cfg.mixers.iter().enumerate() {
        let seed = fresh_seed();
        let out = shuffle::mix(p, &d.pk, &current, &seed);
        let proof = shuffle::prove(
            p,
            &d.pk,
            &v2_board::fs_mix_context(&fixed, i, role),
            &current,
            &out,
            &seed,
        );
        current = out.clone();
        stages.push((out, proof));
    }
    Ok(Produced {
        fixed,
        chain: PublicChain::FiatShamir { ballots, stages },
        local_evaluator: None,
    })
}
fn hex(d: &Digest) -> String {
    d.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(p: &Params, profile: Profile, swap: bool, quorum: Vec<usize>) -> Result<(), String> {
    let start = Instant::now();
    let (d, keys) = dkg::run(p);
    let cfg = BoardConfig {
        profile,
        nonce: fresh_seed(),
        voters: (100..108).collect(),
        mixers: (0..p.cfg.mixers).map(|i| 200 + i as u64).collect(),
        quorum,
    };
    let basis = cfg.basis(p, &d)?;
    let requests = cfg.voters.len() + cfg.mixers.len();
    let receipts = match profile {
        Profile::Witness => requests,
        Profile::Replicated => 3 * requests,
        Profile::FiatShamir => 0,
    };
    let (public, mut signing) = v2_auth::setup(&basis, receipts);
    let ctx = cfg.context(p, &d, &public)?;
    let prep_roles = start.elapsed();
    let dealer_start = Instant::now();
    let mut input_tickets = Vec::new();
    if profile == Profile::Replicated {
        for (slot, &id) in cfg.voters.iter().enumerate() {
            input_tickets.push(OfflineInput::ballot(p, slot, id)?);
        }
        for (stage, &id) in cfg.mixers.iter().enumerate() {
            input_tickets.push(OfflineInput::mix(p, stage, id, cfg.voters.len())?);
        }
    }
    let opening_ticket = v2_open::precompute(p, cfg.voters.len())?;
    let offline = dealer_start.elapsed();
    let mut votes = VOTES;
    if swap {
        votes.swap(0, 1);
    }
    let expected: Vec<_> = votes.iter().map(|&v| encode(p, &[v])).collect();
    let mark = Instant::now();
    let data = match profile {
        Profile::Replicated => {
            replicated_chain(p, &d, &cfg, &ctx, &expected, &mut signing, input_tickets)?
        }
        Profile::Witness => witness_chain(p, &d, &cfg, &ctx, &expected, &mut signing)?,
        Profile::FiatShamir => fs_chain(p, &d, &cfg, &ctx, &expected)?,
    };
    let final_rows = v2_board::verify_chain(p, &d, &cfg, &public, &data.fixed, &data.chain)?;
    let election = mark.elapsed();
    println!(
        "board={} synthetic_ballots={} mixes={} quorum={:?} cast_mix_endorsements={}",
        hex(&data.fixed),
        votes.len(),
        cfg.mixers.len(),
        cfg.quorum,
        receipts
    );
    let mark = Instant::now();
    let masks = opening_ticket.bind(p, &data.fixed, &d, &cfg.quorum, &final_rows)?;
    let views = (0..3)
        .map(|c| masks.corrupt_view(c))
        .collect::<Result<Vec<_>, _>>()?;
    let (opening, certificate) = v2_auth::certified_open(signing, &public, |gate| {
        v2_open::open_attested(
            p,
            &data.fixed,
            &d,
            &keys,
            &cfg.quorum,
            &final_rows,
            masks,
            gate,
        )
    })?;
    let online = mark.elapsed();
    let mark = Instant::now();
    let labels = v2_board::verify_tally(
        p,
        &d,
        &cfg,
        &public,
        &data.fixed,
        &data.chain,
        &opening,
        &certificate,
    )?;
    let external = mark.elapsed();
    if let Some(service) = data.local_evaluator {
        if !service.labels_match(&labels)? {
            return Err("ordered labels differ from private reference".into());
        }
        println!("evaluator_ordered_reference=pass");
    }
    let mut got = labels.clone();
    got.sort_unstable();
    let mut want = expected;
    want.sort_unstable();
    if got != want {
        return Err("synthetic payload multiset differs".into());
    }
    let mut counts = [0; 3];
    for row in &got {
        counts[row[0] as usize] += 1;
    }
    let mark = Instant::now();
    let y: Vec<_> = opening
        .rows
        .iter()
        .map(|r| r.iter().map(|s| s.y.clone()).collect())
        .collect();
    for c in 0..3 {
        let coupled = v2_open::simulate_at(
            p,
            &data.fixed,
            &d,
            &keys[c],
            &cfg.quorum,
            &final_rows,
            &views[c],
            &labels,
            &y,
        )?;
        if coupled != opening {
            return Err("conditional trustee-view equality differs".into());
        }
        let (_, sampled) = v2_open::simulate(
            p,
            &data.fixed,
            &d,
            &keys[c],
            &cfg.quorum,
            &final_rows,
            &labels,
        )?;
        if v2_open::check_public(p, &data.fixed, &d, &cfg.quorum, &final_rows, &sampled)? != labels
        {
            return Err("independent simulator recovered different labels".into());
        }
    }
    let simulations = mark.elapsed();
    let mut fingerprint = Hasher::new("pqmix/v2/fixture-public-output");
    fingerprint
        .bytes(&ctx)
        .bytes(&data.fixed)
        .bytes(&opening.context);
    for stage in [Stage::Phase, Stage::Round] {
        for h in opening.attestation_digests(stage) {
            fingerprint.bytes(&h);
        }
    }
    println!("public_verification=pass coholder_signatures=12 masks_used={} counts={counts:?} payload_multiset=pass", final_rows.len()*p.cfg.ell);
    println!(
        "coupled_corrupt_views=3 independent_simulator_decodes=3 fingerprint={}",
        hex(&fingerprint.finish())
    );
    println!("seconds setup_and_keys={:.3} cast_mix_and_precheck={:.3} dealer={:.3} signed_opening={:.3} public_recheck={:.3} simulations={:.3} total={:.3}",
      prep_roles.as_secs_f64(),election.as_secs_f64(),offline.as_secs_f64(),online.as_secs_f64(),external.as_secs_f64(),simulations.as_secs_f64(),start.elapsed().as_secs_f64());
    Ok(())
}
fn main_result() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() > 5 {
        return Err(USAGE.into());
    }
    let arg = |i: usize, default: &'static str| args.get(i).map(String::as_str).unwrap_or(default);
    let scale = arg(0, "toy");
    let mut config = match scale {
        "toy" => Config::toy(),
        "candidate" => Config::candidate(),
        _ => return Err(USAGE.into()),
    };
    config.mixers = 3;
    let coins = arg(1, "fresh");
    if !["fresh", "replay"].contains(&coins) {
        return Err(USAGE.into());
    }
    let protocol = arg(2, "replicated");
    let profile = match protocol {
        "replicated" => Profile::Replicated,
        "witness" => Profile::Witness,
        "fs" => Profile::FiatShamir,
        _ => return Err(USAGE.into()),
    };
    let world = arg(3, "ab");
    let swap = match world {
        "ab" => false,
        "ba" => true,
        _ => return Err(USAGE.into()),
    };
    let quorum = match arg(4, "01") {
        "01" => vec![0, 1],
        "02" => vec![0, 2],
        "12" => vec![1, 2],
        _ => return Err(USAGE.into()),
    };
    let p = Params::new(config);
    println!(
        "pqmix_v2 synthetic profile={scale} coins={coins} protocol={protocol} n={} ell={}",
        p.cfg.n, p.cfg.ell
    );
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .map_err(|e| e.to_string())?;
    pool.install(|| {
        if coins == "replay" {
            enable_public_fixture();
        }
        run(&p, profile, swap, quorum)
    })
}
fn main() {
    if let Err(e) = main_result() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
