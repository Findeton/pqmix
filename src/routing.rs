use crate::group::random_below;
use std::io::{self, Read};

pub(crate) fn permutation(n: usize, rng: &mut impl Read) -> io::Result<Vec<usize>> {
    let mut p: Vec<_> = (0..n).collect();
    for i in (1..n).rev() {
        p.swap(i, random_below(rng, i + 1)?);
    }
    Ok(p)
}

/// The middle layer has the largest stride. All mixers use this fixed public topology.
pub(crate) fn strides(n: usize) -> Vec<usize> {
    let half: Vec<_> = (0..n.ilog2()).map(|i| 1usize << i).collect();
    half.iter()
        .copied()
        .chain(half.iter().rev().skip(1).copied())
        .collect()
}
pub(crate) fn switches(n: usize, stride: usize) -> impl Iterator<Item = [usize; 2]> {
    (0..n)
        .filter(move |&i| i & stride == 0)
        .map(move |i| [i, i + stride])
}
fn switch_index(first: usize, stride: usize) -> usize {
    (first / (2 * stride)) * stride + first % stride
}

pub(crate) fn route(destination: &[usize]) -> Vec<Vec<bool>> {
    let n = destination.len();
    let mut layers = vec![vec![false; n / 2]; 2 * n.ilog2() as usize - 1];
    route_subnet(destination, 0, 1, 0, &mut layers);
    layers
}

// A ballot is an edge between its input pair and its output pair. Each pair
// has exactly two edges. Alternating colors around each cycle sends one edge
// through each subnetwork at both ends, leaving two smaller permutations.
fn route_subnet(
    dest: &[usize],
    offset: usize,
    stride: usize,
    depth: usize,
    layers: &mut [Vec<bool>],
) {
    if dest.len() == 2 {
        layers[depth][switch_index(offset, stride)] = dest[0] == 1;
        return;
    }
    let n = dest.len();
    let mut inverse = vec![0; n];
    for (src, &dst) in dest.iter().enumerate() {
        inverse[dst] = src;
    }
    let mut colors = vec![None; n];
    for start in 0..n {
        if colors[start].is_some() {
            continue;
        }
        let mut src = start;
        loop {
            colors[src] = Some(false);
            let mate = src ^ 1;
            colors[mate] = Some(true);
            src = inverse[dest[mate] ^ 1];
            if src == start {
                break;
            }
        }
    }
    let far = layers.len() - 1 - depth;
    let mut inner = [vec![0; n / 2], vec![0; n / 2]];
    for pair in 0..n / 2 {
        let pos = switch_index(offset + 2 * pair * stride, stride);
        layers[depth][pos] = colors[2 * pair].unwrap();
        layers[far][pos] = colors[inverse[2 * pair]].unwrap();
    }
    for (src, &dst) in dest.iter().enumerate() {
        inner[usize::from(colors[src].unwrap())][src / 2] = dst / 2;
    }
    for (side, perm) in inner.iter().enumerate() {
        route_subnet(perm, offset + side * stride, stride * 2, depth + 1, layers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(p: &[usize]) {
        let mut wires: Vec<_> = (0..p.len()).collect();
        for (stride, settings) in strides(p.len()).into_iter().zip(route(p)) {
            for ([a, b], swap) in switches(p.len(), stride).zip(settings) {
                if swap {
                    wires.swap(a, b);
                }
            }
        }
        for (output, &input) in wires.iter().enumerate() {
            assert_eq!(p[input], output);
        }
    }
    fn permutations(p: &mut [usize], at: usize) {
        if at == p.len() {
            check(p);
            return;
        }
        for i in at..p.len() {
            p.swap(at, i);
            permutations(p, at + 1);
            p.swap(at, i);
        }
    }
    #[test]
    fn routes_all_permutations_through_eight() {
        for n in [2, 4, 8] {
            permutations(&mut (0..n).collect::<Vec<_>>(), 0);
        }
    }
    #[test]
    fn routes_sampled_permutations_at_every_supported_depth() {
        for n in [16, 32, 64, 128, 256, 512, 1024] {
            for seed in 0..16 {
                let mut tape = crate::tests::TestTape::new(seed);
                check(&permutation(n, &mut tape).unwrap());
            }
        }
    }
    #[test]
    fn routes_large_asymmetric_fixture() {
        check(&(0..64).map(|i| (13 * i + 7) % 64).collect::<Vec<_>>());
    }
}
