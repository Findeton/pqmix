//! Reproduce the paper's finite-query table for its fixed 512-repetition profile.
//! Every logarithm printed is base two. The oracle model and the other
//! election-level security assumptions are specified separately in the paper.
const REPETITIONS: u32 = 512;
const CASTS: u32 = 100_000;

fn reprogramming_gap(queries: f64, entropy_bits: i32) -> f64 {
    let mass = queries * 2.0_f64.powi(-entropy_bits);
    mass.sqrt() + mass * 0.5
}

fn main() {
    let r = f64::from(REPETITIONS);
    let proofs = f64::from(CASTS + 3);
    let rounds = r * proofs;
    // The exact maximum two-trit mass is (2/3) * (1 + 2^-65).
    // next_up on 2/3 dominates the tiny correction. This margin
    // leaves the table's three displayed decimals unchanged.
    let biased_two_trits = (2.0_f64 / 3.0).next_up();
    let box_mass = biased_two_trits.powi(REPETITIONS as i32);
    println!("r={REPETITIONS}, N={CASTS}, honest_proofs={proofs}, honest_rounds={rounds}");
    println!(
        "log2 interactive bad-box mass (rounded) = {:.3}",
        box_mass.log2()
    );
    println!("log2 Q   single extraction   joint extraction   proof simulation");
    for log_queries in [40, 64] {
        let q = 2.0_f64.powi(log_queries);
        let extraction =
            (66.0 * r + 60.0) * q.powi(3) * 2.0_f64.powi(-384) + 20.0 * q.powi(2) * box_mass;
        let hidden_patch = q * 2.0_f64.powi(-256);
        let tapes = (reprogramming_gap(2.0 * q, 512) + 4.0 * hidden_patch).min(1.0);
        let simulation = proofs * reprogramming_gap(q, 384)
            + rounds * (reprogramming_gap(q, 512) + 2.0 * hidden_patch + tapes);
        println!(
            "{log_queries:>6}   {:>17.3}   {:>16.3}   {:>16.3}",
            extraction.log2(),
            (proofs * extraction).log2(),
            simulation.log2()
        );
    }
    println!("Simulation excludes salt reuse. All entries exclude envelope and host assumptions.");
}
