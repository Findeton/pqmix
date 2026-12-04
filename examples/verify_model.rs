//! Independent finite checks and exact candidate arithmetic for the original Ring-LWE model.
use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::collections::{BTreeMap, BTreeSet};

fn scalar_checks() -> usize {
    let mut count = 0;
    for (q, t) in [(15i64, 7i64), (21, 5), (35, 3)] {
        for message in 0..t {
            let doubled = 2 * message % t;
            for phase in 0..q {
                let distance = (t * phase - doubled * q).rem_euclid(q * t);
                if 4 * distance.min(q * t - distance) >= q {
                    continue;
                }
                for mask in 0..q {
                    let public = (phase + mask) % q;
                    let fraction = 4 * (t * public % q);
                    let nearest = i64::from(!(q..=3 * q).contains(&fraction));
                    let quantize = |value| ((2 * t * value + nearest * q) / (2 * q)) % t;
                    assert_eq!(
                        ((t + 1) / 2 * (quantize(public) - quantize(mask))).rem_euclid(t),
                        message
                    );
                    count += 1;
                }
            }
        }
    }
    for absent in 0..3 {
        let view_law = |bit: i64| {
            let mut counts = BTreeMap::new();
            for pad in 0i64..2 {
                for first in 0i64..15 {
                    for second in 0i64..15 {
                        let shares = [first, second, (pad - first - second).rem_euclid(15)];
                        let key = (
                            shares[(absent + 1) % 3],
                            shares[(absent + 2) % 3],
                            pad ^ bit,
                        );
                        *counts.entry(key).or_insert(0u32) += 1;
                    }
                }
            }
            counts
        };
        assert_eq!(view_law(0), view_law(1));
    }
    count
}

fn permutations(prefix: usize, positions: &mut [usize; 4], result: &mut Vec<[usize; 4]>) {
    if prefix == positions.len() {
        result.push(*positions);
        return;
    }
    for i in prefix..positions.len() {
        positions.swap(prefix, i);
        permutations(prefix + 1, positions, result);
        positions.swap(prefix, i);
    }
}

fn terminal_swap() -> usize {
    let mut all = Vec::new();
    permutations(0, &mut [0, 1, 2, 3], &mut all);
    let left = [20, 37, 101, 203];
    let right = [37, 20, 101, 203];
    let mut checks = 0;
    for before in &all {
        let a = before.iter().position(|v| *v == 0).unwrap();
        let b = before.iter().position(|v| *v == 1).unwrap();
        let mut image = BTreeSet::new();
        for mix in &all {
            let other = mix.map(|j| {
                if j == a {
                    b
                } else if j == b {
                    a
                } else {
                    j
                }
            });
            image.insert(other);
            let public = |j, k| {
                if j == a || j == b {
                    (true, k)
                } else {
                    (false, j)
                }
            };
            for k in 0..4 {
                assert_eq!(public(mix[k], k), public(other[k], k));
            }
            let lhs = mix.map(|j| left[before[j]]);
            let rhs = other.map(|j| right[before[j]]);
            for after in &all {
                let x = after.map(|j| lhs[j]);
                let y = after.map(|j| rhs[j]);
                for prefix in 0..=4 {
                    assert_eq!(x[..prefix], y[..prefix]);
                }
                checks += 1;
            }
        }
        assert_eq!(image, all.iter().copied().collect());
    }
    checks
}

// Print a positive proper fraction to 30 significant digits, with ties to even.
fn decimal(mut numerator: BigUint, denominator: &BigUint) -> String {
    assert!(!numerator.is_zero() && &numerator < denominator);
    let mut exponent: i32 = 0;
    while &numerator < denominator {
        numerator *= 10u8;
        exponent -= 1;
    }
    let scaled = numerator * BigUint::from(10u8).pow(29);
    let mut digits = &scaled / denominator;
    let twice_rem = (scaled % denominator) * 2u8;
    if &twice_rem > denominator || (&twice_rem == denominator && digits.bit(0)) {
        digits += BigUint::one();
    }
    let mut s = digits.to_string();
    if s.len() > 30 {
        s.pop();
        exponent += 1;
    }
    if exponent == 0 {
        return format!("{}.{}", &s[..1], &s[1..]);
    }
    if exponent < -6 {
        format!("{}.{}E{exponent}", &s[..1], &s[1..])
    } else {
        format!("0.{}{}", "0".repeat((-exponent - 1) as usize), s)
    }
}

fn candidate() {
    let (n, ell, t, mixers) = (8192u64, 30u64, 257u64, 3u64);
    let q = BigUint::from(2251799813554177u64) * 2251799813472257u64 * 2251799813406721u64;
    let bound: BigUint = "1021327082317539960616955306574121662775834"
        .parse()
        .unwrap();
    let residue = &q % t;
    assert_eq!(residue, BigUint::from(143u8));
    assert!((&bound + &residue) * (4 * t) < q);
    let h = (mixers + 1) * (n * (24 + 6 * 4) + 4);
    let exact = BigUint::from(2 * t * h) + &residue * (2 * (t - 1));
    assert_eq!(h, 1572880);
    assert_eq!(exact, BigUint::from(808533536u64));
    println!(
        "normalized_doubled_error_for_accepted_replicated_witnesses {}",
        decimal(exact, &q)
    );
    for (voters, expected) in [(8u64, 1840240u64), (65536, 27958575104)] {
        let bits = voters * (10 * n + 9 * ell) + mixers * voters * (6 * n + 4 * ell + voters);
        assert_eq!(bits, expected);
        println!(
            "N {voters} input_mask_bits {bits} opening_masks {}",
            voters * ell
        );
    }
    println!("old_grid_margin {}", decimal((bound + residue) * t, &q));
}

fn main() {
    println!("finite_valid_roundings {}", scalar_checks());
    println!(
        "four_row_swap_permutation_triples_and_all_release_prefixes {}",
        terminal_swap()
    );
    candidate();
}
