# Conditional quantum binding of the hash commitment

This note concerns the 178-byte commitment in `src/pq_commitment.rs`. It makes one additional, unverified computational assumption about the concrete digest. The ordinary archive experiment in the [security analysis](SECURITY.md) uses a different commitment scheme.

## Game and assumption

Fix the public 32-byte election and 4-byte slot context u, or let the sender choose it classically. The scheme accepts a canonical public commitment C = (d,T,z) and an opening (m,X) exactly when H(u,X) = d and m = z XOR TX. Here X has 896 bits, m has eight and H is the exact personalized, fixed-length BLAKE2b-512 computation in the implementation. Invalid encodings reject before evaluating this relation.

Use the following measurement experiment. A quantum sender chooses a classical C and delivers possibly entangled registers for m and X, retaining arbitrary auxiliary state. The challenger coherently checks the opening and measures the accept bit. Both worlds handle rejection identically. On acceptance the challenger either leaves the registers untouched or measures and forgets m in the computational basis, then gives the registers back. Advantage is the absolute difference of a distinguisher's acceptance probabilities over the entire experiment. This is the string-message version of the ordinary collapse-binding measurement game. [Unruh](https://eprint.iacr.org/2015/361) · [Dupuis et al., Definition 11 and Appendix B](https://arxiv.org/pdf/2610.33185)

**Additional assumption.** In the collapsing-hash game for the exact H and its 148-byte inputs, measuring its input after its classical output has been measured is indistinguishable from leaving its input coherent, with arbitrary auxiliary registers. Write δ for the maximum distinguishing advantage at the resources of either reduction below. This is stronger than the two-opening collision assumption. There is no concrete estimate for δ here.

## Reduction

**Claim.** The commitment measurement advantage in this game is at most 2δ. When the challenger measures the whole valid opening (m,X), the corresponding bound is δ.

1. Let ρ be the subnormalized accepted state including the sender's auxiliary state, the classical context u and C. Its basis support satisfies H(u,X) = d and m = z XOR TX. Write D_X and D_m for computational-basis dephasing of X and m. A hash challenger applied to (u,X) therefore obtains d with certainty on this branch, and its two worlds produce ρ and D_Xρ. A reduction implements opening verification before calling the challenger and returns the same rejection behavior in both worlds. It keeps the original acceptance weight and never postselects for free.
2. On this support m is a deterministic function of X for each classical C. Consequently D_m D_Xρ = D_Xρ, including in the presence of entangled auxiliary registers. Dephasing both m and X has exactly the same effect as dephasing X.
3. For any efficient distinguisher B, compare its output on ρ, D_Xρ and D_mρ. The first difference is bounded by δ using B after the hash challenge. The second is bounded by δ using B after applying D_m to either hash-challenger output, since D_m D_Xρ = D_Xρ. The triangle inequality gives 2δ.

This calculation permits a malicious sender to choose T and z. The separate statistical hiding bound requires honest, independent uniform T and X. The result applies to a fixed authenticated commitment and the opening check in this experiment. It supplies no opening extractor by itself. To turn it into a voting protocol one must still instantiate a joint argument of knowledge for a bijection and consistent ballot openings, prove privacy of its public transcript, handle the private quorum and authenticate the time-ordered challenges or prove a noninteractive transform secure. Neither its quantum security at concrete parameters nor its runtime follows from this lemma. [Target relation and published proof routes](SECURITY.md#an-interactive-post-quantum-proof-route)
