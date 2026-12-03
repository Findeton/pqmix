"""Enumerate two small security lemmas and reproduce candidate arithmetic."""
from collections import Counter
from decimal import Decimal, getcontext
from itertools import permutations, product

def scalar_checks():
    checks = 0
    for q, t in [(15, 7), (21, 5), (35, 3)]:
        for m in range(t):
            mu = (2 * m) % t
            for x in range(q):
                error = min((t*x - mu*q) % (q*t), (mu*q - t*x) % (q*t))
                if 4 * error >= q:
                    continue
                for r in range(q):
                    y = (x+r) % q
                    nearest = int(not (q <= 4*((t*y) % q) <= 3*q))
                    def quant(z):
                        return ((2*t*z + nearest*q)//(2*q)) % t
                    assert pow(2, -1, t)*(quant(y)-quant(r)) % t == m
                    checks += 1
    # Complete statistic of both legitimate pad pieces and the public masked bit.
    for c in range(3):
        laws = []
        for witness_bit in [0, 1]:
            obs = Counter()
            for a, s0, s1 in product(range(2), range(15), range(15)):
                parts = [s0, s1, (a-s0-s1) % 15]
                obs[tuple(parts[i] for i in range(3) if i != c)+(a ^ witness_bit,)] += 1
            laws.append(obs)
        assert laws[0] == laws[1]
    return checks

def terminal_swap():
    # In the terminal hybrid the two tagged outgoing rows use fresh independent
    # uniform pairs. Use the same two public placeholder rows at the same outgoing
    # positions in each world and enumerate the secret permutation coupling.
    n = 4
    left, right = (20, 37, 101, 203), (37, 20, 101, 203)
    perms = list(permutations(range(n)))
    checked = 0
    for before in perms:
        a, b = before.index(0), before.index(1)
        def transpose(j):
            return b if j == a else a if j == b else j
        images = set()
        for pi in perms:
            pi_other = tuple(transpose(j) for j in pi)
            images.add(pi_other)
            def public_rows(order):
                return tuple(("tag", k) if j in (a,b) else ("other", j)
                             for k,j in enumerate(order))
            assert public_rows(pi) == public_rows(pi_other)
            first = tuple(left[before[j]] for j in pi)
            second = tuple(right[before[j]] for j in pi_other)
            for after in perms:
                x, y = tuple(first[j] for j in after), tuple(second[j] for j in after)
                assert x == y
                assert all(x[:end] == y[:end] for end in range(n+1))
                checked += 1
        assert images == set(perms)
    return checked

def candidate():
    n, ell, t, mixes = 8192, 30, 257, 3
    q = 2251799813554177*2251799813472257*2251799813406721
    W = 1021327082317539960616955306574121662775834
    assert q % t == 143 and 4*t*(W+q%t) < q
    H = (mixes+1)*(n*(24+6*4)+4)
    exact = 2*t*H+2*(t-1)*(q%t)
    assert H == 1572880 and exact == 808533536
    getcontext().prec = 30
    print("normalized_doubled_error_for_accepted_replicated_witnesses", Decimal(exact)/Decimal(q))
    for N in (8, 65536):
        bits = N*(10*n+9*ell) + mixes*N*(6*n+4*ell+N)
        assert bits == {8:1840240, 65536:27958575104}[N]
        print("N", N, "input_mask_bits", bits, "opening_masks", N*ell)
    print("old_grid_margin", Decimal(t*(W+q%t))/Decimal(q))

if __name__ == "__main__":
    print("finite_valid_roundings", scalar_checks())
    print("four_row_swap_permutation_triples_and_all_release_prefixes",terminal_swap())
    candidate()
