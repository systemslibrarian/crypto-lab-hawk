# crypto-lab-hawk

## What It Is

Browser-based educational demo of HAWK, the post-quantum signature scheme by Léo Ducas, Eamonn W. Postlethwaite, Ludo N. Pulles, and Wessel van Woerden. HAWK was the last lattice-based scheme standing in NIST's Additional Digital Signatures process — advanced to Round 2 by NIST IR 8528 (October 2024) and to Round 3 by NIST IR 8610 (2026) — until its designers **withdrew it on 29 July 2026**, one day after a key-recovery result lowered its estimated security. The lab covers integer-only reference signing and verification and discrete Gaussian sampling through fixed lookup tables. The fixed table walk removes an accept/reject loop inside the coefficient sampler. Physical leakage requires separate evaluation.

> **HAWK is withdrawn.** On 28 July 2026 Straznickas and Weis published an unconditional reduction from HAWK-*n* key recovery to exact-SVP calls in dimension at most *n*/2 + 1. The gate model put the HAWK-512 total at or below 2¹⁰⁸ gates, versus the specification’s 2¹⁵⁰. Their measured recoveries used HAWK-256 challenge keys. On 29 July the HAWK team withdrew the scheme on the NIST pqc-forum, judging that doubling parameters or moving to higher-rank modules would leave it uncompetitive. NIST lists it as withdrawn. See [Security status](#security-status-the-july-2026-key-recovery-attack) and the small-dimensional model of the reduction below.

This is a Vite + TypeScript + vanilla CSS educational lab that compares Falcon, ML-DSA, and HAWK side by side. The simplified signing model uses dimensions 512 and 1024 and illustrates selected algebra from the HAWK v1.1 specification dated February 5, 2025. It is intentionally not a production implementation and does not claim byte-exact compatibility with the official reference code.

HAWK’s designers used concrete cryptanalysis and lattice-reduction experiments to estimate the security of the practical parameter sets. Direct recovery of an equivalent signing key from the public Gram matrix is an instance of search module-LIP. The specification separately reduces breaking strong unforgeability to the one-more approximate shortest vector problem (omSVP) under its stated assumptions. See [HAWK v1.1, introduction and §§5–6](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/hawk-spec-round2-web.pdf#page=2).

The emphasis is on HAWK's architectural differences from Falcon:

- The reference implementation signs and verifies with integer arithmetic. Its key generation emulates IEEE-754 binary64, and the authors’ optimized AVX2 implementation uses floating-point operations. [Implementation notes in the HAWK paper](https://eprint.iacr.org/2022/1155).
- No accept/reject loop inside the sampler, unlike ML-DSA's outer rejection loop and Falcon's internal SamplerZ rejection (Falcon's signing restarts outside the sampler too, in two places — Falcon spec, Algorithm 10). HAWK signing can still restart after the sampled vector fails the norm bound. See [HAWK v1.1, Algorithm 15](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/hawk-spec-round2-web.pdf#page=28).
- Integer-only discrete Gaussian sampling over Z with fixed tables
- A simplified public/private basis story tied to the Lattice Isomorphism Problem
- A browser-native exhibit showing why HAWK was positioned as Falcon's conceptual successor, and what the July 2026 key-recovery attack did to that story

The UI opens with an exhibit strip that jumps to each exhibit and then walks through six exhibits:

- The three lattice signatures at a glance, including a full side-by-side comparison matrix
- A short basis versus a bad basis of *one* lattice — the basis-reduction picture, which shows why a short basis is worth having: both bases are unimodular recombinations (determinant 4) that render the identical dot grid, and a draggable hash target animates coordinate rounding as basis-step arrows from the origin, showing how the choice of basis changes the rounded point even though the grid stays fixed — and why module-LIP is a different problem: an isometry between two forms (given the public Gram matrix Q = B\*B, find the unimodular U with Q = U\*U; HAWK v1.1 §6.6, Definition 7), not a change of basis within one lattice, which is only linear algebra — followed by a cryptanalysis panel carrying the July 2026 result, because that exhibit is exactly where the assumption moved — including a live runner that executes the key-recovery reduction at toy parameters and recovers a working basis from the public key alone, and a short related note on Polar-KEM, a 2026 NGCC candidate whose LIP-based key falls to one line of linear algebra because its public key was not a random LIP instance
- The Gaussian sampling difference between Falcon and HAWK, with a step-through of a single CDT draw (pre-seeded with a worked example on load) that accumulates into a live tally, plus a synchronized bell-curve panel that marks where the random word lands on the discrete Gaussian and shades the tail regions the crossed thresholds correspond to, making "how many thresholds it falls under = magnitude" visually obvious. The step-through shows signed output probabilities calculated from the classroom table. The aggregate histogram separately uses the ideal Gaussian as its reference.
- A live HAWK signing walkthrough that shows the verification identity in the open: recompute the message's parity target, check the signature's lattice coset against it with the public parity basis, and check the lattice point's Euclidean length via the public Gram matrix Q = B*B, with the actual numbers — plus a public-key-only forgery you can run, and a sampler-gap bench that measures whether swapping in a real discrete-Gaussian coset sampler would have stopped it (it does not, and the bench shows exactly which property is the reason)
- A standardization roadmap from the 2022 on-ramp through the July 2026 attack and withdrawal, plus deployment guidance for real 2026 systems
- A glossary of every key term plus a six-question self-check that grades entirely in the browser

A self-test runs on page load — a real keygen → sign → verify → tamper-reject round-trip, plus a public-key-only forgery that this build is expected to accept — so the honesty claims are machine-checked in both directions, not just asserted. The result shows as a badge in the header.

The verification path is a genuine, integer-only lattice round-trip, not a forced arithmetic identity. Keys are a real short basis B = [[f,F],[g,G]] sampled from the discrete Gaussian; the public key is its Gram matrix Q = B*B computed with actual polynomial multiplication and ring adjoints. A signature is a short lattice vector B·c whose coset is bound to the message, and verification uses only the public key: it checks the coset with the public parity basis (via polynomial multiplication mod 2) and measures the vector's length as c*·Q·c. The classroom test suite checks example rejections for a different public key, a coefficient change and a vector that preserves the coset but exceeds the norm bound (see `verify:phase4`). Those examples exercise the verification conditions.

### The signing path has no trapdoor, and the demo says so

This is the one thing to know before using this repo to teach unforgeability: **it cannot.** `hawkSign` takes the private key as an argument but reads nothing from it that the public key does not already publish — the parity basis B mod 2, which keygen ships verbatim as `publicKey.basisMod2`, and the Gram matrix Q. So anyone holding only the public key can recompute identical signature coordinates and the unmodified verifier accepts them. Exhibit 3 has a **Forge with only the public key** button that does exactly this, live, and the on-load self-test asserts the forgery succeeds.

The reference key generator solves f·G − g·F = 1 in the integer polynomial ring modulo Xⁿ + 1, so the private basis has an integer inverse. The classroom checks only invertibility mod 2. The reference verifier uses rounded values derived from q00 and q01 and implements verification with integer arithmetic. See [HAWK v1.1 §§3.1.1, 3.4 and 3.6](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/hawk-spec-round2-web.pdf#page=14).

### The sampler gap is measured, not asserted

The natural next question is whether the *sampler* is the problem: if this build drew its coset representative from a real discrete Gaussian instead of solving a linear system mod 2, would the forgery stop? Exhibit 3 answers that with a bench rather than a paragraph. **Measure the sampler gap** builds a genuine discrete-Gaussian coset sampler — `solveCosetGaussian` draws one integer per coordinate coefficient from this build's table T₁ through the same fixed-length CDT table scan shown in Exhibit 2. The browser code branches on the comparisons and skips the sign draw for zero, so the fixed comparison count establishes neither constant-time execution nor resistance to power leakage. The classroom benchmark adds 2z to the mod-2 solution, then runs both samplers against the same live key and message, measuring five structural properties plus the forgery outcome for each.

What comes out (measured on every run; typical figures at n = 512):

| Measured property | mod-2 linear solve | + discrete-Gaussian coset offset |
|---|---|---|
| Two signings of one (message, salt) differ in | 0 of 1024 coefficients | ~800–830 of 1024 |
| c(hₐ ⊕ h_b) = c(hₐ) ⊕ c(h_b) over Z | 1024 of 1024 | ~260–300 of 1024 |
| …the same comparison mod 2 | 1024 of 1024 | **1024 of 1024** |
| Distinct coefficient values · entropy | 2 · 1.00 bits | ~18 · ~3.5 bits |
| Mean ‖B·c‖² | ~1.1e6–1.5e6 | ~1.5e7–2.5e7 (13–25× — it varies with the sampled basis, and the bench prints the ratio it measured) |
| Public-key-only forgery, judged by the unmodified verifier | **ACCEPTED** | **ACCEPTED** |

The Gaussian moves four of the five structural properties and leaves forgeability exactly where it was, because the one row it does not move is additivity mod 2: the offset is a multiple of 2, so the representative stays in the same parity coset, and the parity coset is the only thing a forger holding `publicKey.basisMod2` needs. That is the honest shape of this build's gap — the missing piece is a smaller public key, not a better sampler. Each column is judged under a bound derived from its own measured norms, because a Gaussian coset representative is genuinely longer than the bare {0,1} one; sampler width and acceptance bound are coupled, and the bench shows by how much.

`scripts/verify-phase5.ts` pins every one of those properties, including the negative results and the failure paths — a shifted coefficient, a bound tightened below the norm, and a foreign public key each reject a Gaussian-coset signature — plus a check that the public Gram-matrix norm equals ‖B·c‖² recomputed from the secret basis at Gaussian coordinate magnitudes. `e2e/sampler-gap.spec.ts` pins that the browser really computes and renders them.

What stays simplified elsewhere: a mod-2 coset solve instead of the full discrete-Gaussian lattice sampler, and two sampling tables of this lab's own (in the HAWK v1.1 specification T0 and T1 are *both* signing tables: equations (36) and (37) of §3.5.1 define them as the tail probabilities of the two parity cosets 2Z and 2Z+1, and Algorithm 14, `SamplerSign`, walks both on every draw, while key generation samples f and g from a centred binomial and solves the NTRU equation for F and G — §3.4, Algorithm 12. This build's two tables are instead near-identical educational tables for a single discrete Gaussian over Z at sigma ≈ 1.425, and it uses them differently: the one it labels T0 is what its keygen draws f, g, F and G from, and the one it labels T1 is not reached by the default signing path at all — it runs for real in Exhibit 2 and in the Gaussian column of the sampler-gap bench above); schoolbook multiplication instead of the NTT; different encodings, so the default n=512 example uses a 920 B bit-packed signature and a 14,336 B uncompressed public key. HAWK v1.1 Table 4 specifies 555 B and 1,024 B, respectively, for its HAWK-512 formats; and a demo-calibrated acceptance bound roughly 12x above where genuine signatures land, which Exhibit 3 exposes as a slider so the norm-rejection loop and the restart counter become reachable instead of permanently reading 0. All of it is disclosed in the in-app honesty panel.

## Security status: the July 2026 key-recovery attack

HAWK is withdrawn as of 29 July 2026. Here is what ended it.

On 28 July 2026, Zygimantas Straznickas and Stephen A. Weis (Anthropic) published *HAWK-n Key Recovery Reduces to SVP in Dimension n/2 + 1*: an unconditional, deterministic polynomial-time reduction from HAWK key recovery to polynomially many exact-SVP calls in **half** the dimension HAWK's parameters were sized against.

**What the attack uses.** HAWK's public key is the Gram matrix Q = B\*B of a secret short basis B over the power-of-two cyclotomic field Q(ζ). That field has three order-2 Galois involutions; every prior module-LIP attack worked only with complex conjugation. The new attack uses a second one, τ: ζ ↦ −ζ, and shows that Q *by itself* cuts out a publicly computable lattice of rank n whose shortest vector is the τ-cocycle V = B⁻¹τ(B). That lattice is near-hypercubic — isometric up to scale to Z^(n/2+1) ⊕ √2·Z^(n/2−1) — so Ducas's block reduction returns V with SVP-oracle calls in dimension n/2 + 1, and the van Gent–Pulles descent turns V back into a basis that signs.

Van Gent and Pulles gave a conditional reduction. It assumed a nontrivial automorphism of the key lattice was supplied, and its concrete lattice-reduction cost relied on standard heuristics. The July result establishes an unconditional reduction to exact shortest-vector calls using the public key as its starting point. The cost of those calls still matters.

**What it costs.** Modeled total gates using the AGPS20 model that the specification uses:

| Parameter set | HAWK v1.1 claim | After the reduction | Heuristic, spec's own methodology |
|---|---|---|---|
| HAWK-512 | 2¹⁵⁰ | ≤2¹⁰⁸ | ~2⁸⁰·⁸ |
| HAWK-1024 | 2²⁸⁸ | ≤2¹⁸² | ~2¹⁴⁶·⁵ |

[Straznickas and Weis, §6.1 Table 1 and §6.2](https://assets.claude.com/e8d50c167ad47beeb03d6109a4a484be95cb38ea.pdf#page=11) give a separate per-call comparison for the HAWK-256 challenge: 2⁷⁴ versus 2⁵² modeled gates per solver call. The HAWK specification gives no total gate count for this set. The authors recovered equivalent signing keys for two HAWK-256 public keys in a few hours on one 96-core server and checked them with the reference implementation. The July paper reports measured recoveries only at HAWK-256.

**What happened next.** On 29 July 2026, one day after publication, the HAWK team withdrew the scheme from the NIST process on the pqc-forum. They confirmed the attack "approximately halves the block size required in lattice reduction to recover an equivalent secret key," and concluded that the straightforward mitigations — doubling the parameters or moving to higher-rank modules — "make HAWK uncompetitive." NIST updated its third-round candidate page to mark HAWK withdrawn. Four years of expert review, and the scheme was retired a day after the attack landed.

**Scope of the July result.** NIST lists HAWK as withdrawn from its additional digital signature process. No NIST HAWK standard was published. The paper analyzes HAWK’s choice of ring and does not establish a break of Falcon or ML-DSA. The attack needs a Galois involution other than complex conjugation, which exists exactly when (Z/m)× is non-cyclic — so conductors m ∈ {p^k, 2p^k} for an odd prime p lack that involution. [Theorem 7.1](https://assets.claude.com/e8d50c167ad47beeb03d6109a4a484be95cb38ea.pdf#page=13) gives the conditions for this ingredient. The half-dimension reduction is proved for the power-of-two setting. Other rings need their own security analysis.

**Provenance.** The mathematics was found by Claude Mythos Preview working semi-autonomously inside a multi-agent scaffold built on Claude Code, with access to Python, Sage, and a library of published cryptography — roughly 60 hours of model work and about $100,000 in API cost, directed by one non-specialist researcher. Anthropic disclosed to the HAWK designers in June 2026 and published in coordination with the NIST PQC forum in July; Thomas Pornin and the HAWK team reviewed the work. The paper's own acknowledgements state that the majority of its mathematical discoveries were AI-assisted, with the human authors directing, organizing, and verifying.

**A companion result, same program.** The same effort produced *Cryptanalysis of 7-Round AES via the Algebraic Structure of its S-box* (Milad Nasr and Nicholas Carlini), which introduces an algebraic **Möbius bridge** exploiting the invert-then-affine structure of the AES S-box to eliminate one of the nine key bytes guessed by Derbez–Fouque–Jean, cutting the attack on 7-round AES from 2⁹⁹ to between 2⁸⁹·³ and 2⁹¹·⁴ time at the same 2¹⁰⁵ chosen-plaintext data complexity. Full 10-round AES as deployed is untouched and the attack is completely impractical. It is unrelated to HAWK and is noted here only because it is the other half of the same disclosure.

**What this repo did about it.** Every status claim in the app and this README now reads *withdrawn* rather than Round 2 or Round 3, Exhibit 1.5 gained a cryptanalysis panel carrying the result and the numbers above, the roadmap ends at the withdrawal, the glossary gained a Galois-automorphism entry, and the self-check gained a question on the attack.

### November 2026 follow-up: HAWK-256 challenge

On 20 November 2026, MiniMax released [*Improved Practical Key Recovery on HAWK*](https://github.com/MiniMax-AI/Research/blob/main/Cryptography/HAWK/paper/main.pdf). The preprint reports recovering an equivalent signing key from a genuine HAWK-256 public key in **30.9 CPU minutes on one core** (31.0 minutes elapsed). HAWK-256 was a 64-bit research challenge. Compared with the July run on 96 cores, the authors report using 690× less allocated CPU core time and finishing 7.2× sooner in elapsed time.

The preprint gives lower heuristic cost estimates for HAWK-512 and HAWK-1024 without reporting measured recoveries at those sizes. The July table above records the original result. HAWK remains withdrawn. The browser runner below demonstrates the July reduction at toy sizes and does not run the November solver.

### The attack runs live, at toy parameters

Exhibit 1.5 does not just describe the reduction — it runs it. **Recover the key from the public key** generates a genuine unimodular toy basis B over Z[x]/(xⁿ+1), publishes only Q = B\*B, and then executes the paper's three steps against Q alone:

1. Build the τ-cocycle lattice from Q: the integer solutions of τ(Y) = adj(Y) and QY = adj(Y)\*τ(Q), whose coefficients come only from Q and τ(Q). Rank comes out exactly n.
2. LLL-reduce and enumerate. There are exactly 2(n/2 + 1) shortest vectors, at the key-independent minimum n/4 that Lemma 4.4 predicts.
3. Parity-test Y ≡ I (mod 2). Exactly two survive, and they are ±V_τ. Descend through the kernel sublattice M_Y = {x : τ(x) = adj(V_τ)x} to a basis B′, and check B′\*B′ = Q.

It runs at n = 4 (SVP dimension 3, a few milliseconds) and n = 8 (dimension 5, about a second). Plain LLL stands in for the sieve a real attack needs; at HAWK-512 the proven oracle dimension is 257, which is why this demonstrates the mechanism rather than breaking anything.

The detail worth pausing on: **the recovered basis is usually not the original one.** It is a different basis with the same Gram matrix, and it signs just as well — because key recovery asks for any B′ with B′\*B′ = Q. The paper reports exactly this from its HAWK-256 runs ("distinct but unitarily-equivalent secret keys"). The exhibit prints Q, B′ and B side by side so you can see it.

This is a separate module (`src/lip-attack.ts`) from the HAWK-512/1024 teaching build, and it has to be: this demo's own keys are sampled independently rather than by solving the NTRU equation, so they are not unimodular and have no cocycle to recover. That is a pre-existing, thoroughly documented limitation (see below), not something the attack introduced. Arbitrary-precision arithmetic throughout — the raw kernel basis carries entries hundreds of digits long before reduction.

`scripts/verify-phase6.ts` pins all of it: the rank, the 2(n/2 + 1) count, the two parity survivors matching ±V_τ, the final B′\*B′ = Q, that at least one run recovers a *distinct* but equivalent basis, and a negative control that two different public keys do not yield the same recovered basis. `e2e/lip-attack.spec.ts` pins that the browser really runs it. The authors' own implementation, which reaches HAWK-256 for real, is at [anthropics/cryptography-research-demo](https://github.com/anthropics/cryptography-research-demo).

### Related note: Polar-KEM, and why its break is not a break of LIP

*As of November 2026, NGCC is in its first round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). Nothing in round one is standardized or deployed, and candidates can be revised between rounds.*

Exhibit 1.5 ends with a short note on Polar-KEM, a first-round key-encapsulation candidate in NGCC, the open post-quantum competition run by China's Institute of Commercial Cryptography Standards. Polar-KEM claims security from a lattice isomorphism problem over lattices built from polar codes. Its specified key generation publishes B_pk = O·B_red, where O is the secret orthogonal matrix and B_red is a reduced basis that anyone can recompute from public parameters. The secret then follows in one step: O = B_pk·B_red⁻¹ (Xiao, Chen and Zhang, *Structural Cryptanalysis of Polar-KEM: Direct Recovery of the Secret Isometry*, abstract and §5; the authors report exact recovery at PolarKEM-128, N = 512, with a 0.235 s linear solve in §5.5, Table 3).

The lesson is that the LIP assumption was not broken. A general LIP instance is B₂ = O·B₁·U with an unknown unimodular U; Polar-KEM published the special case U = I, so its public key was not a random LIP instance (§5.6). That is the same line the exhibit's opening paragraph draws: relating two known bases is linear algebra. HAWK is a different case. Its public key is a Gram matrix, which does not hand over a basis, and the July 2026 attack needed real lattice reduction.

The note carries a 2 × 2 worked example computed in exact rational arithmetic by `src/aligned-basis.ts` from the exhibit's own short and bad bases and the 3-4-5 rotation the paper uses for its experiments. It is a model, labelled as one on the page: it runs nothing of Polar-KEM. `scripts/verify-phase8.ts` pins it in both directions — the aligned case returns O exactly, the general case returns a matrix that is neither O nor orthogonal, and with U = I the two cases coincide.

Version and scope: the result is against the construction as specified (Polar-KEM specification, Version 1.0 Draft, dated 30 April 2026; round-one package `Polar-KEM.zip`, SHA-256 `3ae9d4f1a717fb473e76447014d585cd5d14fe38728f02b1a044cc6a2d03e16d`), under what the paper calls the natural executable interpretation of that specification, which leaves one parameter and the reduction's tie-breaking unspecified. The public tracker records it as finding kem-29-2 and notes that the submitted reference code does not implement that construction (a separate finding, kem-29-1).

## When to Use It

Use this repo when you want to:

- Understand how the lattice-signature frontier looked in 2026, and how fast it moved
- Explain Falcon’s precision-sensitive Gaussian sampling and implementation-specific side-channel risks, including floating-point reference implementations and fixed-point alternatives
- Compare HAWK's smLIP-based design against ML-DSA and Falcon
- Show students how discrete Gaussian sampling over Z differs from Falcon's lattice-centered sampling
- Illustrate why HAWK was attractive for constrained devices, FHE, and MPC-oriented discussions — and why that was not enough
- Teach how a scheme's security assumption can move underneath a well-engineered implementation, using the July 2026 automorphism attack as the worked example — and let students run that attack themselves at a size that finishes instantly
- Study a complete arc: proposal, four years of expert review, an AI-found structural attack, and withdrawal in a day
- Do NOT use this repo for production signatures — if you need production-ready PQ signatures now, use ML-DSA per FIPS 204 and deploy with crypto agility.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hawk](https://systemslibrarian.github.io/crypto-lab-hawk/)**

The lab opens with an exhibit strip, then six exhibits: the three lattice signatures at a glance, a module-LIP short-basis vs bad-basis view, a step-through of HAWK's integer-only discrete Gaussian sampling against Falcon's, a live HAWK-512/1024 signing walkthrough that exposes the verification identity and norm bound with real numbers, a standardization roadmap ending in the July 2026 withdrawal, and a glossary plus self-check. A keygen → sign → verify → tamper-reject self-test runs on page load and reports as a header badge.

## What Can Go Wrong

- HAWK is withdrawn. It is not a standard and will not become one on its current design. Nothing here is a deployment path; it is a case study.
- The July paper estimated at most 2¹⁰⁸ total gates for HAWK-512 in its cost model, compared with the specification’s 2¹⁵⁰. The sizes and parameters shown here describe the historical HAWK v1.1 specification.
- This code is educational, not byte-exact reference code. The parameter handling and verification structure are simplified to make the design legible in a browser demo.
- Cryptanalysis is ongoing and just proved the point. Security estimates, implementation guidance, and even parameter choices may still change again — the open question the attack's authors leave is whether the same rank-4 module structure admits a solver below dimension n/2.
- Fixed table traversal avoids early-exit timing differences. Power and electromagnetic leakage require separate evaluation and validated countermeasures on the target device.
  [Chi, Lee and Lee’s HAWK-1024 preprint](https://doi.org/10.1145/3830454.3846757)
  reports measurements on one fixed key and separate controlled tests with many generated keys.
  Its noisy-sign trials use simulated independent errors. Real measurement errors may be
  correlated or biased, so those trials do not measure physical robustness.
- Reference HAWK key generation attempts the NTRU equation. The browser instead checks invertibility of its sampled parity basis modulo 2. That check can require retries and does not establish that the integer basis is unimodular.
- [HAWK v1.1 Algorithm 15](https://hawk-sign.info/hawk-spec.pdf#page=28) retries when the candidate exceeds the norm bound or cannot be encoded. The classroom signer models only the norm check and shows zero restarts at its loose default bound. Lower the bound in Exhibit 3 to observe the classroom retry path. These runs do not estimate the reference signer's restart rate.
- The workload comparison in Exhibit 3 times the classroom parity-basis signing and verification path, three Falcon-style sampling passes, and an ML-DSA-style loop capped at 16 iterations per run. Exhibit 2 shows the coefficient sampler separately. The timed HAWK signing path does not call it.

## Real-World Usage

HAWK was introduced in Ducas, Postlethwaite, Pulles, and van Woerden, "Hawk: Module LIP makes Lattice Signatures Fast, Compact and Simple" at ASIACRYPT 2022. The current public specification for this repo's framing is HAWK v1.1 dated February 5, 2025. NIST IR 8528 documented the first-round additional-signatures report in October 2024 and advanced HAWK to Round 2; NIST IR 8610 reported on Round 2 in 2026 and advanced HAWK to Round 3, again as the only lattice-based candidate in the field — while specifically asking for further analysis of smLIP within the structure of cyclotomic number fields. That is precisely where the July 2026 attack landed, and on 29 July 2026 the HAWK team withdrew the scheme on the NIST pqc-forum.

As of August 2026, the most practical deployment guidance is:

- Production PQ signatures now: ML-DSA in hybrid deployments
- Research and future lattice-signature tracking: HAWK, now with the caveat that its published parameters are under-strength
- Small-signature deployments today: Falcon only with serious implementation caution — and note that the HAWK attack does not transfer to it
- Signature research for FHE or MPC can study the integer arithmetic in HAWK’s reference signing and verification. Reference key generation and the original AVX2 implementation have the different arithmetic described above.

HAWK’s fixed-table sampler and compact-signature design remain useful topics for future lattice-signature research. HAWK was withdrawn from NIST consideration in July 2026. A successor would need its own security analysis.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hawk
cd crypto-lab-hawk
npm install
npm run dev
```

## References

- Halmans, Kumar and Güneysu, [*Flying, Not Floating: Precise Fixed-Point Falcon on Embedded Processors*](https://eprint.iacr.org/2026/2431), ePrint 2026/2431, released 12 October 2026 — preprint reporting fixed-point Falcon-512/1024 on Cortex-M4. This is an implementation result with precision and memory tradeoffs, not a final FN-DSA standard or independent side-channel assurance. This lab retains its illustrative float-heavy sampler.

- Ducas, Postlethwaite, Pulles, van Woerden, Hawk: Module LIP makes Lattice Signatures Fast, Compact and Simple, ASIACRYPT 2022
- HAWK v1.1 specification, February 5, 2025
- NIST IR 8528, First Round Report, October 2024
- NIST IR 8610, Status Report on the Second Round of the Additional Digital Signature Schemes, 2026 — [doi:10.6028/NIST.IR.8610](https://doi.org/10.6028/NIST.IR.8610)

### The July 2026 cryptanalysis

- Straznickas and Weis, *HAWK-n Key Recovery Reduces to SVP in Dimension n/2 + 1*, Anthropic, July 2026 — [paper](https://www.anthropic.com/document/hawk_key_recovery.pdf)
- Nasr and Carlini, *Cryptanalysis of 7-Round AES via the Algebraic Structure of its S-box*, Anthropic, July 2026 — [paper](https://www.anthropic.com/document/aes_mobius_bridge.pdf) · [chain of thought](https://www.anthropic.com/document/aes_mobius_bridge_cot.pdf)
- Anthropic, [Discovering cryptographic weaknesses with Claude](https://www.anthropic.com/research/discovering-cryptographic-weaknesses)
- The disclosure and the HAWK team's withdrawal, NIST pqc-forum, 28–29 July 2026 — [thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4)
- Attack implementation and lemma-verification scripts: [anthropics/cryptography-research-demo](https://github.com/anthropics/cryptography-research-demo)
- Ducas, *Provable lattice reduction of Zⁿ with blocksize n/2*, Des. Codes Cryptogr. 92(4), 2024 — the block reduction the attack runs
- van Gent and Pulles, [*HAWK: Having Automorphisms Weakens Key*](https://csrc.nist.gov/csrc/media/events/2025/sixth-pqc-standardization-conference/hawk%20-%20having%20automorphisms%20weakens%20key.pdf#page=2), 2025 — Theorem 1 and §6 explain the condition and the role of heuristics
- Press coverage: [Ars Technica](https://arstechnica.com/security/2026/07/mythos-uncovers-crypto-weaknesses-that-went-unknown-for-years/) · [CyberScoop](https://cyberscoop.com/anthropic-claude-mythos-encryption-flaws-hawk-aes-pqc/)

### Related: Polar-KEM (NGCC round one, 2026)

- Xiao, Chen and Zhang, [*Structural Cryptanalysis of Polar-KEM: Direct Recovery of the Secret Isometry*](https://eprint.iacr.org/2026/2211), ePrint 2026/2211 — abstract, Proposition 2.1, §5 (Theorem 5.1; Table 3) and §5.6
- NGCC candidate report for Polar-KEM, findings kem-29-1 and kem-29-2 — [ngcc.dev/reports/kem-29.html](https://ngcc.dev/reports/kem-29.html)

## Development

```bash
npm install
npm run build
npm test
```

`npm test` runs the eight-phase verification suite (`scripts/verify-phase*.ts`). Phase 4 is the comprehensive gold-standard check: full keygen → sign → verify round-trips for HAWK-512 and HAWK-1024, the coset verification identity, tamper rejection, wrong-key rejection (a valid signature must fail against a different public key, since verification depends on that key's Gram matrix and parity basis), a norm-only forgery that keeps the coset but inflates the lattice vector (caught by the Gram-matrix bound), a public-key-only forgery that is asserted to be **accepted** (this build has no signing trapdoor, and the negative claim is pinned by a test just like the positive ones), a tightened acceptance bound flipping an otherwise-valid signature to rejected, serialization determinism and sizes, and a chi-square goodness-of-fit test on the discrete Gaussian sampler. Phase 5 covers the sampler gap: that the Gaussian coset offset preserves the parity coset, that a Gaussian-coset signature verifies and that a shifted coefficient, a tightened bound and a foreign key each reject it, that the public Gram-matrix norm agrees with a secret-basis recomputation at Gaussian coordinate magnitudes, and every measurement the Exhibit 3 bench prints — including the two that must NOT change, additivity mod 2 and the forgery being accepted. Phase 6 covers the 2026 key-recovery attack at toy parameters: the cocycle lattice's rank, the exact 2(n/2 + 1) shortest-vector count, the two parity survivors being ±V_τ, the recovered basis satisfying B′\*B′ = Q at n = 4 and n = 8 across five seeds each, that at least one run recovers a distinct-but-equivalent basis, and a negative control that two different public keys never yield the same recovered basis. Phase 7 pins the lab's SHA-256 against a published NIST CAVP vector and checks the properties of its own expander. Phase 8 covers the 2 × 2 aligned-basis model behind the Polar-KEM note: the one-step formula returns the secret exactly when the published basis is aligned, returns a non-orthogonal matrix when a unimodular change of basis is hidden, and the two cases coincide when that change is the identity. CI runs the build and the suite on every push and pull request, and the GitHub Pages deploy is gated on `npm test` so a broken crypto path can never ship.

The app is static and deploys to GitHub Pages with base path `/crypto-lab-hawk/`.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original HAWK paper.** L. Ducas, E. W. Postlethwaite, L. N. Pulles, W. P. J. van Woerden. Hawk: Module LIP Makes Lattice Signatures Fast, Compact and Simple. ASIACRYPT 2022, Lecture Notes in Computer Science 13794, Springer, 2022. [doi:10.1007/978-3-031-22972-5_3](https://doi.org/10.1007/978-3-031-22972-5_3). Introduces HAWK, a lattice signature built on the module lattice isomorphism problem: the scheme whose verification identity, sampler and parameter sets Exhibits 1 to 3 model.
- **Lattice reduction of Z^n with blocksize n/2.** L. Ducas. Provable Lattice Reduction of Z^n with Blocksize n/2. Designs, Codes and Cryptography 92(4), 2024 (published online 2023). [doi:10.1007/s10623-023-01320-7](https://doi.org/10.1007/s10623-023-01320-7). Proves that the lattice isomorphism problem for Z^n can be solved with polynomially many shortest-vector calls in dimension at most n/2 + 1, the block reduction that Exhibit 1.5 says the July 2026 key-recovery attack runs.
- **Automorphism attack avenue on HAWK.** D. M. H. van Gent, L. N. Pulles. HAWK: Having Automorphisms Weakens Key. IACR Communications in Cryptology 2(2), 2025. [doi:10.62056/a3qjp2w9p](https://doi.org/10.62056/a3qjp2w9p). Shows that HAWK's key-recovery problem, search rank-2 module-LIP, reduces to a lattice isomorphism problem of at most half the rank when the adversary knows a nontrivial automorphism of the underlying lattice; Exhibit 1.5 explains how the July 2026 attack removed that condition.
- **Power-analysis attack on HAWK's sampler.** M. Guerreau, M. Rossi. A Not So Discrete Sampler: Power Analysis Attacks on HAWK signature scheme. IACR Transactions on Cryptographic Hardware and Embedded Systems 2024(4), 2024. [doi:10.46586/tches.v2024.i4.156-178](https://doi.org/10.46586/tches.v2024.i4.156-178). Recovers HAWK keys by simple power analysis of the discrete Gaussian sampler in the unprotected reference implementation on an ARM Cortex-M4, the leakage that the section “A fixed table walk can still leak power” describes.
- **Key recovery from sampler sign leakage.** B. Chi, C. Lee, I. Lee. HAWK with Hint: Algebraic Key Recovery from Side-Channel Leakage. ACM SIGSAC Conference on Computer and Communications Security (CCS), 2026. [doi:10.1145/3830454.3846757](https://doi.org/10.1145/3830454.3846757). Combines leaked signs of HAWK-1024's sampler outputs with the public Gram matrix to recover the secret key from measured signing traces and in simulated noisy-sign trials, the study the same section describes.
- **ML-DSA comparison standard.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). The defining standardized-signature construction for the separate ML-DSA comparison.
- **Ed25519 comparison standard.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The defining EdDSA specification for the separate Ed25519 comparison.
- **SHA-2 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-256 and SHA-512 function specification for the hash component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [Multivariate UOV](https://systemslibrarian.github.io/crypto-lab-multivariate/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
