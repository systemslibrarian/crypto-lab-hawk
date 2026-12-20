import './styles.css';

import {
  DISCRETE_GAUSSIAN_TABLE_T1,
  EXPECTED_SIGMA,
  analyzeSampleDistribution,
  discreteGaussianPmf,
  sampleDiscreteGaussian,
  sampleFalconStyleDiscreteGaussian,
  traceDiscreteGaussian,
  type CdtWalkTrace,
} from './gaussian';
import {
  benchmarkHAWK,
  defaultVerificationBound,
  hawkForgeFromPublicKey,
  hawkKeygen,
  hawkSign,
  hawkVerify,
  hawkVerifyDetailed,
  serializePublicKey,
  serializeSignature,
  type HAWKPrivateKey,
  type HAWKPublicKey,
  type HAWKSignature,
  type HAWKVerifyDetail,
} from './hawk';
import { HAWK_512_PARAMS, HAWK_1024_PARAMS } from './polynomial';
import { runSamplerGap, type SamplerGapReport } from './sampler-gap';
import { runLipAttack, TOY_DEGREES, type AttackRun, type ToyDegree } from './lip-attack';
import { alignedBasisModel, basisFromVectors, formatMatrix, multiply, inverse, ROTATION_3_4_5 } from './aligned-basis';

type SchemeKey = 'falcon' | 'mldsa' | 'hawk';
type ParamKey = '512' | '1024';

type GaussianState = {
  mean: number;
  variance: number;
  minObserved: number;
  maxObserved: number;
  hawkSampleMs: number;
  falconSampleMs: number;
  sampleCount: number;
  histogram: Array<[number, number]>;
  pmf: Array<[number, number]>;
} | null;

type SigningState = {
  generationAttempts: number;
  restartCount: number;
  signingTimeMs: number;
  verified: boolean;
  retainedAfterFailure: boolean;
  saltHex: string;
  s1Preview: string;
  benchmark: Awaited<ReturnType<typeof benchmarkHAWK>>;
  signatureBytes: number;
  publicKeyBytes: number;
  attempts: Array<{ attempt: number; reason: string }>;
  paramSet: ParamKey;
  bound: number;
  tampered: { verified: boolean; coefficient: number; delta: number } | null;
  forged: {
    verified: boolean;
    identityHolds: boolean;
    norm: number;
    bound: number;
    forgeTimeMs: number;
    matchesGenuineCoordinates: boolean;
  } | null;
  samplerGap: SamplerGapReport | null;
  verifyDetail: HAWKVerifyDetail;
  signature: HAWKSignature;
  publicKey: HAWKPublicKey;
  privateKey: HAWKPrivateKey;
} | null;

type SelfTestState = 'idle' | 'running' | 'pass' | 'fail';

type QuizState = {
  answers: Record<string, number>;
  score: number | null;
};

type GlossaryTerm = {
  slug: string;
  term: string;
  short: string;
  full: string;
};

const app = document.querySelector<HTMLDivElement>('#app');

if (!app) {
  throw new Error('App root not found.');
}

const appRoot = app;

const schemeCopy: Record<SchemeKey, { title: string; accent: string; summary: string; bullets: string[] }> = {
  falcon: {
    title: 'Falcon / FN-DSA',
    accent: 'amber',
    summary: 'Compact and fast, but precise Gaussian sampling and side-channel hardening remain implementation challenges.',
    bullets: [
      'Hard problem: NTRU-SIS',
      'Requires sufficiently precise Gaussian sampling over a lattice',
      'Signing restarts in two places, and SamplerZ also rejects internally',
      'Constant-time hardening is difficult',
      'Currently progressing toward FIPS 206',
    ],
  },
  mldsa: {
    title: 'ML-DSA / Dilithium',
    accent: 'magenta',
    summary: 'Integer-only and standardized. The number of signing attempts varies, and observed timing depends on the implementation.',
    bullets: [
      'Hard problems: Module-LWE and Module-SIS variants',
      'Fiat-Shamir style lattice signatures',
      'Expected attempts are 4.25 for ML-DSA-44, 5.1 for ML-DSA-65, and 3.85 for ML-DSA-87. These are averages.',
      'FIPS 204 standardized and production-ready today',
    ],
  },
  hawk: {
    title: 'HAWK',
    accent: 'cyan',
    summary: 'A fixed table walk samples Gaussian coefficients over Z. A signing attempt can still restart at the norm check. HAWK was withdrawn from NIST standardization in July 2026 after a key-recovery result lowered its estimated security.',
    bullets: [
      'Hard problem: smLIP + omSVP',
      'The reference implementation signs and verifies with integer arithmetic. Key generation emulates IEEE-754 binary64, and the optimized AVX2 implementation uses floating-point operations.',
      'No accept/reject inside the sampler; reference signing retries when the norm check or signature encoding fails',
      'Withdrawn from the NIST on-ramp, 29 July 2026',
      'July 2026: key recovery reduced to SVP in dimension n/2 + 1',
    ],
  },
};

const paramOptions: Record<ParamKey, typeof HAWK_512_PARAMS | typeof HAWK_1024_PARAMS> = {
  '512': HAWK_512_PARAMS,
  '1024': HAWK_1024_PARAMS,
};

type CrossLink = { name: string; href: string; blurb: string };

const crossLinks: CrossLink[] = [
  { name: 'crypto-lab-falcon-seal', href: 'https://github.com/systemslibrarian/crypto-lab-falcon-seal', blurb: 'Falcon trapdoor and sampler walkthrough' },
  { name: 'crypto-lab-dilithium-seal', href: 'https://github.com/systemslibrarian/crypto-lab-dilithium-seal', blurb: 'ML-DSA signing internals' },
  { name: 'crypto-lab-dilithium-reject', href: 'https://github.com/systemslibrarian/crypto-lab-dilithium-reject', blurb: 'Rejection-loop variance lab' },
  { name: 'crypto-lab-sphincs-ledger', href: 'https://github.com/systemslibrarian/crypto-lab-sphincs-ledger', blurb: 'SLH-DSA stateless hash signatures' },
  { name: 'crypto-lab-lms-xmss', href: 'https://github.com/systemslibrarian/crypto-lab-lms-xmss', blurb: 'Stateful hash signatures' },
  { name: 'crypto-lab-hybrid-sign', href: 'https://github.com/systemslibrarian/crypto-lab-hybrid-sign', blurb: 'Hybrid classical + PQ signatures' },
  { name: 'crypto-lab-lattice-fault', href: 'https://github.com/systemslibrarian/crypto-lab-lattice-fault', blurb: 'Fault attacks on lattice schemes' },
  { name: 'crypto-lab-kyberslash', href: 'https://github.com/systemslibrarian/crypto-lab-kyberslash', blurb: 'Side-channel timing case study' },
];

type LearningStep = { href: string; index: string; title: string; blurb: string };

const learningPath: LearningStep[] = [
  { href: '#exhibit-schemes', index: '01', title: 'Meet the three schemes', blurb: 'Where Falcon, ML-DSA, and HAWK each pay their cost.' },
  { href: '#exhibit-lip', index: '02', title: 'Compare two lattice bases', blurb: 'See how basis choice affects rounding. HAWK publishes a Gram matrix.' },
  { href: '#exhibit-gaussian', index: '03', title: 'Watch the sampler', blurb: 'Integer table walk versus floating-point rejection.' },
  { href: '#exhibit-signing', index: '04', title: 'Sign and verify', blurb: 'A full round-trip with the identity shown in the open.' },
  { href: '#glossary', index: '05', title: 'Check your understanding', blurb: 'Glossary of terms, then a six-question self-check.' },
];

type CompareRow = { dimension: string; falcon: string; mldsa: string; hawk: string };

const compareRows: CompareRow[] = [
  { dimension: 'Parameter set', falcon: 'Falcon-512 (Category 1 target)', mldsa: 'ML-DSA-44 (Category 2)', hawk: 'HAWK-512 (historical candidate)' },
  { dimension: 'Hard problem', falcon: 'NTRU-SIS', mldsa: 'Module-LWE and Module-SIS variants', hawk: 'module-LIP + omSVP' },
  { dimension: 'Signature size', falcon: '666 B (padded)', mldsa: '2,420 B', hawk: '555 B' },
  { dimension: 'Public key size', falcon: '897 B', mldsa: '1,312 B', hawk: '1,024 B' },
  { dimension: 'Core arithmetic', falcon: 'Floating-point reference; fixed-point alternatives', mldsa: 'Integer', hawk: 'Integer reference signing and verification' },
  { dimension: 'Signing sampler', falcon: 'Precision-sensitive lattice Gaussian', mldsa: 'Uniform + rejection', hawk: 'Integer Gaussian over Z (CDT)' },
  { dimension: 'Outer signing restart loop?', falcon: 'Yes (two: norm bound, then compression)', mldsa: 'Yes (4.25 / 5.1 / 3.85 expected attempts for 44 / 65 / 87)', hawk: 'Yes (norm check or signature encoding)' },
  { dimension: 'Rejection inside the signing draw?', falcon: 'Yes (SamplerZ accept/reject)', mldsa: 'No (the outer loop rejects candidates)', hawk: 'No (fixed table walk)' },
  { dimension: 'Timing considerations', falcon: 'Hard to achieve', mldsa: 'Variable signing attempt count', hawk: 'Fixed coefficient traversal; signing may retry' },
  { dimension: 'Standardization', falcon: 'FIPS 206 (in progress)', mldsa: 'FIPS 204 (standard)', hawk: 'Withdrawn (July 2026)' },
  { dimension: 'Best 2026 key-recovery result', falcon: 'No comparable result', mldsa: 'No comparable result', hawk: 'HAWK-512: published estimate 2¹⁵⁰, revised modeled bound ≤2¹⁰⁸ gates' },
];

const glossary: GlossaryTerm[] = [
  { slug: 'lattice', term: 'Lattice', short: 'A regular grid of points spanned by integer combinations of basis vectors.', full: 'A lattice is the set of all integer combinations of a set of basis vectors. The same lattice can be described by many different bases — some short and almost-orthogonal, some long and skewed. Lattice cryptography hides secrets in the gap between an easy (short) basis and a hard (long) one.' },
  { slug: 'module-lip', term: 'module-LIP', short: 'Lattice Isomorphism Problem over a module: given two equivalent Hermitian forms, find the unimodular matrix that relates them.', full: 'The Lattice Isomorphism Problem asks: given two lattices that are isomorphic — isometric, that is: the same lattice up to a distance-preserving map, rather than two descriptions of one point set — find the isometry between them. Relating two bases of a single lattice is not the problem; that change of basis is a linear-algebra calculation. HAWK v1.1 states its version in §6.6, Definition 7: given a Hermitian form Q and any Q′ in the same equivalence class, find a unimodular U over the ring of integers with Q′ = U*QU. HAWK\'s public key is the Gram matrix Q = B*B of a secret short basis B, so recovering B from Q is exactly an instance of that — which in practice means producing a short basis where only the public form is known. HAWK works over a module (a structured, ring-based lattice), so this direct key-recovery problem is search module-LIP. The formal strong-unforgeability reduction uses omSVP under the specification’s stated assumptions. In July 2026 Straznickas and Weis showed that HAWK’s particular module-LIP instance is easier than the designers budgeted for — see Galois automorphism.' },
  { slug: 'automorphism', term: 'Galois automorphism (τ)', short: 'A symmetry of the number field that HAWK’s public key turns out to expose — the basis of the 2026 attack.', full: 'HAWK works over the cyclotomic field Q(ζ) for a power-of-two root of unity ζ. That field has symmetries (Galois automorphisms) that permute its elements while preserving arithmetic. Every prior module-LIP attack used only one of them, complex conjugation. Straznickas and Weis used a second, τ: ζ ↦ −ζ, and showed that the public Gram matrix Q alone pins down the τ-cocycle V = B⁻¹τ(B) as the shortest vector of a publicly computable lattice of rank n. That lattice is near-hypercubic, so a known reduction finds V with shortest-vector calls in dimension n/2 + 1 instead of the full-rank search HAWK’s parameters were sized against — reducing the dimension of the underlying search. The dimension and the estimated work factor measure different things.' },
  { slug: 'omsvp', term: 'omSVP', short: 'One-more approximate shortest vector problem — the problem used in HAWK’s formal unforgeability reduction.', full: 'In the omSVP problem, the input includes a form and Gaussian samples. The goal is to find a nonzero vector that is short for that form. HAWK v1.1 gives a conditional reduction from breaking strong unforgeability to solving omSVP. Direct recovery of an equivalent secret key from the public form is a separate problem.' },
  { slug: 'ntru', term: 'NTRU', short: 'A ring-based lattice family; Falcon’s keys solve an NTRU equation.', full: 'NTRU is a family of lattice problems built over polynomial rings. Falcon’s key generation must solve the NTRU equation f·G − g·F = q, which can fail for a sampled basis and force a retry. The HAWK reference key generator also solves an NTRU-style equation, with right-hand side 1. The resulting private basis defines the public Gram matrix.' },
  { slug: 'discrete-gaussian', term: 'Discrete Gaussian', short: 'A bell-curve distribution sampled over the integers instead of the reals.', full: 'A discrete Gaussian assigns each integer k a probability proportional to exp(−k² / 2σ²). In HAWK and Falcon, the signing distribution is designed to limit what signatures reveal about the secret basis. That depends on how the scheme samples and uses the distribution. HAWK samples it over Z with fixed integer tables; Falcon samples a Gaussian over a lattice with carefully controlled numerical precision; reference implementations use floating point, and fixed-point alternatives exist.' },
  { slug: 'cdt', term: 'CDT', short: 'Cumulative Distribution Table — sample by comparing one random word to fixed thresholds.', full: 'A Cumulative Distribution Table stores the running probability thresholds of a distribution. To sample, you draw one uniform random word and count how many thresholds it falls under — that count is the magnitude. The fixed table traversal avoids timing differences from early exit. Overall timing and physical leakage still depend on the implementation.' },
  { slug: 'rejection-sampling', term: 'Rejection sampling', short: 'Draw a candidate, accept or retry — so the loop count (and timing) varies.', full: 'Rejection sampling proposes a candidate and accepts it with some probability, retrying otherwise. ML-DSA’s signing uses it as an outer loop and averages a few iterations, which makes signing time data-dependent. Falcon restarts too, in two places: its Sign (Falcon specification, Algorithm 10) wraps the sampler in a loop that retries while the candidate signature\'s norm exceeds the bound, and wraps that in a second loop that retries whenever the compressed signature does not fit the fixed signature length. Its SamplerZ rejects internally as well — the Falcon-style sampler raced in Exhibit 2 is a genuine `while (true)` accept/reject loop for exactly that reason. HAWK is the one design here whose sampler is a fixed table walk with no accept/reject at all; its signing still restarts if the resulting vector overshoots the length bound.' },
  { slug: 'constant-time', term: 'Constant-time', short: 'Keeps control flow and memory access independent of secret data.', full: 'A constant-time implementation aims to keep timing independent of secret inputs. HAWK scans fixed tables when drawing a signing coefficient. That property of a draw does not establish a timing guarantee for a whole signature or a browser implementation.' },
  { slug: 'golomb-rice', term: 'Golomb-Rice', short: 'A compact code for small integers: a few low bits plus a unary tail.', full: 'Golomb-Rice coding splits each integer into low bits stored directly and high bits stored in unary. It is efficient when values are usually small, which is exactly the case for HAWK’s signature coefficients. This demo uses a real Golomb-Rice encoder to measure signature byte sizes.' },
  { slug: 'ntt', term: 'NTT', short: 'Number Theoretic Transform: a fast integer convolution, the integer cousin of the FFT.', full: 'The Number Theoretic Transform multiplies polynomials quickly using modular arithmetic instead of floating-point roots of unity. Production HAWK uses it to make signing fast; this educational build uses slower schoolbook multiplication for clarity, which is why production HAWK is much faster than the JS here.' },
  { slug: 'fips', term: 'FIPS 204 / 206', short: 'NIST standards: 204 is ML-DSA (final); 206 will be Falcon (FN-DSA, in progress).', full: 'FIPS 204 standardized ML-DSA in 2024 and is production-ready today. FIPS 206 will standardize Falcon as FN-DSA and is still being finalized. HAWK did not become a NIST standard: NIST IR 8610 advanced it to Round 3 in 2026, and its designers withdrew it on 29 July 2026 after the key-recovery attack. NIST lists it as withdrawn.' },
];

const glossaryBySlug = new Map(glossary.map((entry) => [entry.slug, entry]));

type QuizQuestion = { id: string; prompt: string; options: string[]; correct: number; explain: string };

const quizQuestions: QuizQuestion[] = [
  {
    id: 'q-constant-time',
    prompt: 'Which property gives a HAWK signing coefficient draw a fixed amount of table work?',
    options: [
      'It scans fixed integer tables without retrying the draw.',
      'It uses a faster hash function.',
      'It produces larger signatures, which are harder to attack.',
      'It runs entirely on the GPU.',
    ],
    correct: 0,
    explain: 'The sampler makes a fixed set of comparisons for each draw. A separate norm check can cause the signer to start another signing attempt.',
  },
  {
    id: 'q-mldsa-variance',
    prompt: 'Why can ML-DSA signing time vary?',
    options: [
      'Its signatures vary in length.',
      'Its signing uses a rejection loop that takes a variable number of iterations.',
      'It re-generates the keypair on every signature.',
      'It waits for network entropy.',
    ],
    correct: 1,
    explain: 'ML-DSA accepts or rejects each candidate. FIPS 204 gives expected attempt counts of 4.25, 5.1, and 3.85 for ML-DSA-44, -65, and -87. An individual signing operation can use more or fewer attempts.',
  },
  {
    id: 'q-hardness',
    prompt: 'What are the roles of module-LIP and omSVP in HAWK?',
    options: [
      'Module-LIP describes the one-more forgery problem and omSVP describes the key structure.',
      'Both terms describe the same key-recovery problem.',
      'Module-LIP describes the key structure. The v1.1 unforgeability reduction uses omSVP.',
      'Both terms describe hashing a message to a signing target.',
    ],
    correct: 2,
    explain: 'The module lattice isomorphism problem describes the public Gram matrix and secret short basis relation. HAWK v1.1 reduces strong unforgeability to the one-more approximate shortest vector problem (omSVP), under its stated assumptions. The classroom model demonstrates the verification identity.',
  },
  {
    id: 'q-automorphism',
    prompt: 'The July 2026 key-recovery attack on HAWK works by exploiting what?',
    options: [
      'A timing side channel in HAWK’s CDT sampler.',
      'A second Galois symmetry of the underlying field, τ: ζ ↦ −ζ, which the public key exposes.',
      'A flaw in the SHAKE hash HAWK uses for its message target.',
      'A quantum algorithm that solves lattice problems in polynomial time.',
    ],
    correct: 1,
    explain:
      'Straznickas and Weis showed the public Gram matrix Q alone determines a rank-n lattice whose shortest vector is the τ-cocycle B⁻¹τ(B). That lattice is near-hypercubic, so a known reduction recovers it with shortest-vector calls in dimension n/2 + 1 — half the dimension HAWK’s parameters were sized against. The assumption itself was weaker than believed. Quantum computers already exist. Fault tolerance keeps errors in check during a calculation. Q-Day would require enough capacity and speed to break a deployed public-key system in practice. This result used ordinary computers.',
  },
  {
    id: 'q-standard',
    prompt: 'Which of these post-quantum signature schemes is standardized and production-ready today?',
    options: [
      'HAWK, under FIPS 205.',
      'Falcon, under FIPS 204.',
      'ML-DSA, under FIPS 204.',
      'None of them are standardized yet.',
    ],
    correct: 2,
    explain: 'ML-DSA was standardized as FIPS 204 in 2024. Falcon (FIPS 206) is still in progress. HAWK is out of the running entirely — its designers withdrew it in July 2026.',
  },
  {
    id: 'q-this-build',
    prompt: 'In THIS demo, why does the “Forge with only the public key” button succeed?',
    options: [
      'The verifier skips the length check when no private key is present.',
      'The public key publishes the parity basis B mod 2, which is the only part of the secret this build’s signing path actually uses.',
      'The forgery exploits a weakness in SHA-256.',
      'It does not really succeed; the result is pre-recorded.',
    ],
    correct: 1,
    explain:
      'This build ships B mod 2 inside the public key, and hawkSign reads nothing else from the private key. So the signer and the public have exactly the same information, and the forger runs the identical mod-2 solve. The verifier is not weakened at all — it runs unmodified and accepts, which is the point. Production HAWK keeps the gap by publishing only (q00, q01) and recovering the coset by rational rounding instead.',
  },
];

type CdtWalkState = {
  trace: CdtWalkTrace;
  visibleSteps: number;
  revealedSign: boolean;
  counted: boolean;
};

type LipState = {
  view: 'short' | 'bad';
  // Hash target in raw lattice-space coordinates (not integer combinations).
  // The learner drags this; Babai rounding under the active basis snaps it to a
  // lattice point. Kept in lattice units so both views share one target.
  targetU: number;
  targetV: number;
};

const state: {
  selectedScheme: SchemeKey;
  paramSet: ParamKey;
  gaussian: GaussianState;
  signing: SigningState;
  busyGaussian: boolean;
  busySigning: boolean;
  busyTamper: boolean;
  busyForge: boolean;
  busySamplerGap: boolean;
  busyLipAttack: boolean;
  lipAttackDegree: ToyDegree;
  lipAttack: AttackRun | null;
  boundOverride: number | null;
  message: string;
  theme: 'dark' | 'light';
  statusMessage: string | null;
  liveMessage: string;
  pendingFocusSelector: string | null;
  cdt: CdtWalkState | null;
  cdtSamples: number[];
  lip: LipState;
  activeGlossary: string | null;
  quiz: QuizState;
  selfTest: SelfTestState;
  copied: string | null;
} = {
  selectedScheme: 'hawk',
  paramSet: (localStorage.getItem('hawk-param') as ParamKey | null) === '1024' ? '1024' : '512',
  gaussian: null,
  signing: null,
  busyGaussian: false,
  busySigning: false,
  busyTamper: false,
  busyForge: false,
  busySamplerGap: false,
  busyLipAttack: false,
  lipAttackDegree: 4,
  lipAttack: null,
  boundOverride: null,
  message: localStorage.getItem('hawk-message') ?? 'Release firmware v2.3.1 on 2026-04-19',
  theme: (document.documentElement.getAttribute('data-theme') as 'dark' | 'light' | null) ?? 'dark',
  statusMessage: null,
  liveMessage: 'HAWK demo loaded. Educational build only. HAWK was withdrawn from NIST standardization on 29 July 2026 after a key-recovery result lowered its estimated security — see Exhibit 1.5.',
  pendingFocusSelector: null,
  cdt: null,
  cdtSamples: [],
  lip: { view: 'short', targetU: 1.3, targetV: 1.7 },
  activeGlossary: null,
  quiz: { answers: {}, score: null },
  selfTest: 'idle',
  copied: null,
};

const schemeOrder: SchemeKey[] = ['falcon', 'mldsa', 'hawk'];
let signingGeneration = 0;

function setLiveMessage(message: string): void {
  state.liveMessage = message;
}

function setStatusMessage(message: string | null): void {
  state.statusMessage = message;
  if (message) {
    setLiveMessage(message);
  }
}

function setPendingFocus(selector: string | null): void {
  state.pendingFocusSelector = selector;
}

function selectScheme(scheme: SchemeKey, focusSelector: string | null = null): void {
  state.selectedScheme = scheme;
  setLiveMessage(`${schemeCopy[scheme].title} details selected.`);
  setPendingFocus(focusSelector);
  render();
}

function setParamSet(param: ParamKey): void {
  if (state.paramSet === param) {
    return;
  }
  state.paramSet = param;
  retireSigningResult();
  // The default bound is parameter-set specific, so a slider value chosen for
  // one n is meaningless for the other.
  state.boundOverride = null;
  localStorage.setItem('hawk-param', param);
  setLiveMessage(`HAWK parameter set switched to n=${param}.`);
  setPendingFocus(`[data-param="${param}"]`);
  render();
}

function retireSigningResult(): void {
  signingGeneration += 1;
  state.signing = null;
  state.busySigning = false;
  setStatusMessage(null);
}

function checkingCurrentSignature(): boolean {
  return state.busyTamper || state.busyForge || state.busySamplerGap;
}

function formatMs(value: number): string {
  return `${value.toFixed(value >= 10 ? 1 : 3)} ms`;
}

function formatRatio(value: number): string {
  return `${value.toFixed(2)}x`;
}

function formatBytes(value: number): string {
  if (value < 1024) {
    return `${value} B`;
  }
  return `${(value / 1024).toFixed(2)} KiB`;
}

function formatHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function previewPolynomial(values: Int32Array, width: number = 12): string {
  return Array.from(values.slice(0, width)).join(', ');
}

function formatProbabilityPercent(probability: number): string {
  const percent = probability * 100;
  return `${percent > 0 && percent < 0.01 ? percent.toPrecision(3) : percent.toFixed(2)}%`;
}

function svgHistogram(
  histogram: Array<[number, number]>,
  pmf: Array<[number, number]>,
  totalSamples: number,
): string {
  if (histogram.length === 0 && pmf.length === 0) {
    return '<p class="mini-note">No samples yet.</p>';
  }
  const previewOnly = histogram.length === 0;

  const width = 720;
  const height = 220;
  const padding = { top: 24, right: 24, bottom: 36, left: 44 };
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;

  const allKeys = new Set<number>();
  histogram.forEach(([k]) => allKeys.add(k));
  pmf.forEach(([k]) => allKeys.add(k));
  const xs = Array.from(allKeys).sort((a, b) => a - b);
  const xMin = xs[0];
  const xMax = xs[xs.length - 1];
  const span = Math.max(1, xMax - xMin);

  const observedMax = histogram.reduce((acc, [, count]) => Math.max(acc, count / totalSamples), 0);
  const pmfMax = pmf.reduce((acc, [, prob]) => Math.max(acc, prob), 0);
  const yMax = Math.max(observedMax, pmfMax) * 1.1 || 1;

  const xScale = (value: number) => padding.left + ((value - xMin) / span) * plotWidth;
  const yScale = (value: number) => padding.top + plotHeight - (value / yMax) * plotHeight;
  const barWidth = Math.max(8, plotWidth / xs.length - 6);

  const bars = histogram
    .map(([k, count]) => {
      const probability = count / totalSamples;
      const x = xScale(k) - barWidth / 2;
      const y = yScale(probability);
      const h = padding.top + plotHeight - y;
      return `<rect x="${x.toFixed(2)}" y="${y.toFixed(2)}" width="${barWidth.toFixed(2)}" height="${Math.max(0, h).toFixed(2)}" rx="3" class="hist-rect"><title>k=${k}, observed=${(probability * 100).toFixed(2)}%</title></rect>`;
    })
    .join('');

  const pmfPoints = pmf
    .map(([k, prob]) => `${xScale(k).toFixed(2)},${yScale(prob).toFixed(2)}`)
    .join(' ');
  const pmfDots = pmf
    .map(([k, prob]) => `<circle cx="${xScale(k).toFixed(2)}" cy="${yScale(prob).toFixed(2)}" r="3" class="hist-pmf-dot"><title>k=${k}, expected=${formatProbabilityPercent(prob)}</title></circle>`)
    .join('');

  const xTicks = xs
    .map((k) => `<text x="${xScale(k).toFixed(2)}" y="${(height - padding.bottom + 18).toFixed(2)}" text-anchor="middle" class="hist-axis-label">${k}</text>`)
    .join('');

  const yTickCount = 4;
  const yTicks = Array.from({ length: yTickCount + 1 }, (_, index) => {
    const ratio = index / yTickCount;
    const value = ratio * yMax;
    const y = yScale(value);
    return `
      <line x1="${padding.left}" y1="${y.toFixed(2)}" x2="${(width - padding.right).toFixed(2)}" y2="${y.toFixed(2)}" class="hist-grid"/>
      <text x="${(padding.left - 8).toFixed(2)}" y="${(y + 4).toFixed(2)}" text-anchor="end" class="hist-axis-label">${(value * 100).toFixed(1)}%</text>
    `;
  }).join('');

  const observedChip = previewOnly
    ? '<span class="legend-chip legend-chip-pending"><span class="swatch swatch-observed" aria-hidden="true"></span>Observed bars appear after you sample</span>'
    : `<span class="legend-chip"><span class="swatch swatch-observed" aria-hidden="true"></span>Observed (${totalSamples.toLocaleString()} samples)</span>`;
  const figLabel = previewOnly
    ? `Preview of the theoretical discrete Gaussian PMF at sigma ${EXPECTED_SIGMA}; observed bars appear after sampling`
    : `Observed discrete Gaussian samples versus the theoretical PMF at sigma ${EXPECTED_SIGMA}`;
  const counts = new Map(histogram);
  const probabilities = new Map(pmf);
  const rows = xs.map((k) => {
    const count = counts.get(k) ?? 0;
    const reference = probabilities.get(k);
    return `<tr><th scope="row">${k}</th>
      <td>${previewOnly ? '—' : count.toLocaleString()}</td>
      <td>${previewOnly ? '—' : formatProbabilityPercent(count / totalSamples)}</td>
      <td>${reference === undefined ? '—' : formatProbabilityPercent(reference)}</td></tr>`;
  }).join('');

  return `
    <figure class="histogram-figure ${previewOnly ? 'histogram-preview' : ''}" aria-label="${figLabel}" tabindex="-1">
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="xMidYMid meet" role="img">
        <title>${previewOnly ? 'Theoretical discrete Gaussian PMF (preview)' : 'Observed sample distribution and theoretical PMF'}</title>
        <g class="hist-grid-group">${yTicks}</g>
        <g class="hist-bars">${bars}</g>
        <polyline points="${pmfPoints}" class="hist-pmf-line" fill="none"/>
        <g class="hist-pmf-dots">${pmfDots}</g>
        <g class="hist-axis-ticks">${xTicks}</g>
      </svg>
      <figcaption class="histogram-caption">
        ${observedChip}
        <span class="legend-chip"><span class="swatch swatch-theory" aria-hidden="true"></span>Gaussian reference over the shown range, σ=${EXPECTED_SIGMA}</span>
      </figcaption>
    </figure>
    <details class="histogram-data">
      <summary>Gaussian chart values</summary>
      <div class="table-scroll" tabindex="0" role="region" aria-label="Gaussian distribution values">
        <table class="compare-table">
          <caption>${previewOnly ? 'Gaussian reference. Run the samplers to add observed values.' : `Counts from ${totalSamples.toLocaleString()} classroom table draws`}</caption>
          <thead><tr><th scope="col">Integer k</th><th scope="col">Count</th>
            <th scope="col">Observed</th><th scope="col">Gaussian reference</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </details>
  `;
}

function schemeDetailMarkup(): string {
  const detail = schemeCopy[state.selectedScheme];

  return `
    <article class="detail-panel accent-${detail.accent}" id="scheme-detail-panel" tabindex="-1">
      <div class="detail-header">
        <span class="eyebrow">Deep Dive</span>
        <h3>${detail.title}</h3>
      </div>
      <p>${detail.summary}</p>
      <ul class="detail-list">
        ${detail.bullets.map((bullet) => `<li>${bullet}</li>`).join('')}
      </ul>
    </article>
  `;
}

function gaussianMarkup(): string {
  if (!state.gaussian) {
    // Static preview: the theoretical PMF alone (no observed bars yet) so a
    // skimming learner sees the bell-curve target the sampler is aiming at,
    // instead of an empty card. The real observed histogram overlays on top
    // once "Sample both distributions" is pressed.
    const previewPmf = discreteGaussianPmf(EXPECTED_SIGMA, DISCRETE_GAUSSIAN_TABLE_T1.length);
    return `
      <div class="status-card muted">
        <p>Time this lab’s integer table sampler and floating-point Box–Muller example. The plot shows the theoretical target for the lab’s table sampler. Running the comparison adds that sampler’s observed counts.</p>
      </div>
      ${svgHistogram([], previewPmf, 1)}
    `;
  }

  const ratio = state.gaussian.hawkSampleMs > 0 ? state.gaussian.falconSampleMs / state.gaussian.hawkSampleMs : null;

  return `
    <div class="stats-grid compact" role="group" aria-label="Gaussian sampler statistics">
      <article class="metric-card accent-cyan">
        <span>Lab’s integer table sampler</span>
        <strong>${formatMs(state.gaussian.hawkSampleMs)}</strong>
      </article>
      <article class="metric-card accent-amber">
        <span>Lab’s Box–Muller sampler</span>
        <strong>${formatMs(state.gaussian.falconSampleMs)}</strong>
      </article>
      <article class="metric-card accent-gold">
        <span>Sampler shape</span>
        <strong>Approximate Box–Muller with rejection vs fixed table traversal</strong>
        <span class="metric-caveat">${ratio === null
          ? 'The browser timer resolved no elapsed time for the table sampler.'
          : `Box–Muller elapsed time / table elapsed time: ${formatRatio(ratio)} for these classroom samplers.`}</span>
      </article>
      <article class="metric-card accent-green">
        <span>Table sampler’s observed variance</span>
        <strong>${state.gaussian.variance.toFixed(4)}</strong>
      </article>
    </div>
    ${svgHistogram(state.gaussian.histogram, state.gaussian.pmf, state.gaussian.sampleCount)}
    <p class="mini-note">The table sampler’s observed mean was ${state.gaussian.mean.toFixed(4)} (target 0), with values from ${state.gaussian.minObserved} to ${state.gaussian.maxObserved}. Each sampler drew ${state.gaussian.sampleCount.toLocaleString()} values. The table loop visits every threshold, but the JavaScript still branches on the comparison results. These timings do not establish constant-time behavior.</p>
  `;
}

function attemptsMarkup(attempts: SigningState extends infer T ? T extends { attempts: infer A } ? A : never : never): string {
  if (!attempts || (attempts as Array<unknown>).length === 0) {
    return '<p class="mini-note">No rejected bases. The first sampled basis had an invertible parity matrix mod 2, so the coset solve was guaranteed.</p>';
  }

  const rows = (attempts as Array<{ attempt: number; reason: string }>)
    .map((entry) => `<li><span class="attempt-index">#${entry.attempt}</span><span class="attempt-reason">${escapeHtml(entry.reason)}</span></li>`)
    .join('');

  return `
    <ol class="attempts-list" aria-label="Rejected key generation attempts">${rows}</ol>
    <p class="mini-note">In this lesson, retries discard parity bases that are singular mod 2. An invertible parity basis lets the classroom solve reach any message coset. Reference HAWK must also satisfy the NTRU equation and its other key-generation checks.</p>
  `;
}

function tamperMarkup(): string {
  if (!state.signing) {
    return '';
  }

  if (!state.signing.tampered) {
    return `
      <div class="tamper-row">
        <button class="ghost-button" type="button" data-action="tamper-signature" ${state.busyTamper ? 'disabled' : ''} aria-busy="${state.busyTamper}">${state.busyTamper ? 'Tampering...' : 'Flip one coefficient and re-verify'}</button>
        <span class="mini-note">Verify checks the signature’s lattice coset against the message target (via the public parity basis) and its length against the public Gram matrix. Any single-coefficient edit breaks the coset match.</span>
      </div>
    `;
  }

  const { coefficient, verified } = state.signing.tampered;
  const detail = verified
    ? 'Verification still passes for this perturbation, which is unexpected: please reload and try again.'
    : `Verification correctly rejects: flipping s1[${coefficient}] moves the signature to a different lattice coset, so it no longer matches the message target under the public parity basis.`;

  return `
    <div class="tamper-result ${verified ? 'tamper-soft' : 'tamper-hard'}" role="status">
      <strong>${verified ? 'PASS (unexpected)' : 'FAIL (expected)'}</strong>
      <p>${escapeHtml(detail)}</p>
      <button class="ghost-button" type="button" data-action="tamper-reset">Clear tamper result</button>
    </div>
  `;
}

function signingMarkup(): string {
  if (state.busySigning) {
    return '<p class="mini-note">Waiting for signing and verification for the current settings.</p>';
  }
  if (!state.signing) {
    return `
      <div class="status-card muted">
        <p>Generate a classroom keypair and check an ordinary signature. The results show the encoded sizes and any sampled parity bases that fail the mod-2 invertibility check.</p>
      </div>
    `;
  }

  const params = paramOptions[state.signing.paramSet];
  const benchmark = state.signing.benchmark;

  return `
    ${state.signing.retainedAfterFailure ? '<p class="mini-note"><strong>Previous result.</strong> The last signing attempt failed. The signature and its verification below belong to the previous bound, which the slider has restored.</p>' : ''}
    <div class="stats-grid" role="group" aria-label="Signing statistics">
      <article class="metric-card accent-green">
        <span>${state.signing.retainedAfterFailure ? 'Previous verification' : 'Verification'}</span>
        <strong>${state.signing.verified ? 'PASS' : 'FAIL'}</strong>
      </article>
      <article class="metric-card accent-cyan">
        <span>Signing time</span>
        <strong>${formatMs(state.signing.signingTimeMs)}</strong>
      </article>
      <article class="metric-card accent-gold">
        <span>Keygen attempts</span>
        <strong>${state.signing.generationAttempts}</strong>
      </article>
      <article class="metric-card accent-purple">
        <span>Restart count</span>
        <strong>${state.signing.restartCount}</strong>
      </article>
      <article class="metric-card accent-cyan">
        <span>Signature — this build</span>
        <strong>${formatBytes(state.signing.signatureBytes)}</strong>
      </article>
      <article class="metric-card accent-magenta">
        <span>Signature — HAWK-${params.n} spec</span>
        <strong>${formatBytes(params.signatureBytes)}</strong>
      </article>
      <article class="metric-card accent-amber">
        <span>Public key — this build</span>
        <strong>${formatBytes(state.signing.publicKeyBytes)}</strong>
      </article>
      <article class="metric-card accent-magenta">
        <span>Public key — HAWK-${params.n} spec</span>
        <strong>${formatBytes(params.publicKeyBytes)}</strong>
      </article>
      <article class="metric-card accent-green">
        <span>Historical parameter label</span>
        <strong>${params.securityLevel}</strong>
      </article>
    </div>

    <p class="mini-note"><strong>Measured vs spec:</strong> the two “this build” cards are real byte counts from this page’s serializers; the two “spec” cards are the HAWK v1.1 Table 4 figures for the same parameter set. They do not agree, and they are not supposed to. This build’s signature runs ${formatBytes(state.signing.signatureBytes)} against the spec’s ${formatBytes(params.signatureBytes)} because it bit-packs both coordinate polynomials using a Golomb–Rice-style code. Each coordinate uses a sign bit, five low bits, and a unary high part with a terminator. The default 0/1 coordinates take seven bits each, and the salt adds bytes. The historical format uses a different encoding. The public key runs ${formatBytes(state.signing.publicKeyBytes)} against ${formatBytes(params.publicKeyBytes)} because this build ships seven full polynomials — q00, q01, q11 and the four mod-2 parity polynomials — as uncompressed little-endian Int32, where the spec transmits a compressed q00/q01 pair and no parity basis at all. Sizes are the one dimension where this build is furthest from HAWK; treat the spec column as the claim and this column as the measurement.</p>

    <section class="bench-strip" aria-label="Classroom workload timings">
      <article class="bench-card accent-cyan">
        <h3>HAWK classroom model</h3>
        <p class="bench-row">Sign mean <strong>${formatMs(benchmark.hawkSignMs)}</strong></p>
        <p class="bench-row">Stdev <strong>${formatMs(benchmark.hawkSignStdev)}</strong></p>
        <p class="bench-row">Verify mean <strong>${formatMs(benchmark.hawkVerifyMs)}</strong></p>
      </article>
      <article class="bench-card accent-amber">
        <h3>Falcon-style (simulated)</h3>
        <p class="bench-row">Mean for three passes <strong>${formatMs(benchmark.falconSimulationMs)}</strong></p>
        <p class="bench-row">Stdev <strong>${formatMs(benchmark.falconSimulationStdev)}</strong></p>
        <p class="bench-row">Critical-path floats <strong>yes</strong></p>
      </article>
      <article class="bench-card accent-magenta">
        <h3>ML-DSA-style (simulated)</h3>
        <p class="bench-row">Mean per simulated run <strong>${formatMs(benchmark.mldsaSimulationMs)}</strong></p>
        <p class="bench-row">Stdev <strong>${formatMs(benchmark.mldsaSimulationStdev)}</strong></p>
        <p class="bench-row">Avg iterations <strong>${benchmark.mldsaAvgIterations.toFixed(2)}</strong></p>
      </article>
    </section>

    <p class="mini-note" id="workload-timing-scope">These are browser wall-clock measurements of three different classroom workloads. The HAWK card times signing and verification in the parity-basis model. Its timed signing path omits the Gaussian coefficient sampler shown separately in Exhibit 2. The Falcon-style workload totals three illustrative fast Fourier sampling passes. The ML-DSA-style workload times the whole simulated accept/retry loop, capped at 16 iterations per run. Use the measurements to compare how these models behave in your browser. Production speed and timing leakage require separate measurements.</p>

    <div class="signing-log" tabindex="-1">
      <div>
        <span class="eyebrow">Verification, in the open</span>
        ${verifyMathMarkup()}
      </div>
      <div>
        <div class="log-head">
          <span class="eyebrow">Salt</span>
          ${copyButton('salt', state.signing.saltHex, 'salt')}
        </div>
        <p class="mono-block">${escapeHtml(state.signing.saltHex)}</p>
      </div>
      <div>
        <div class="log-head">
          <span class="eyebrow">s1 = c1 preview (first 12 coordinates)</span>
          ${copyButton('s1 preview', state.signing.s1Preview, 's1')}
        </div>
        <p class="mono-block">${escapeHtml(state.signing.s1Preview)}</p>
      </div>
      <div>
        <span class="eyebrow">Rejected bases (parity not invertible mod 2)</span>
        ${attemptsMarkup(state.signing.attempts)}
      </div>
      <div>
        <span class="eyebrow">Acceptance bound</span>
        ${boundControlMarkup()}
      </div>
      <div>
        <span class="eyebrow">Tamper test</span>
        ${tamperMarkup()}
      </div>
      <div>
        <span class="eyebrow">Forge with only the public key</span>
        ${forgeMarkup()}
      </div>
      <div>
        <span class="eyebrow">Sampler gap: would a real Gaussian have saved it?</span>
        ${samplerGapMarkup()}
      </div>
      <div>
        <span class="eyebrow">Export</span>
        ${downloadMarkup()}
        <p class="mini-note">Signature is the ${termChip('golomb-rice', 'Golomb-Rice')}-encoded coordinate vector (c0, c1) prefixed by the salt. Public key is the Gram matrix q00 || q01 || q11 plus the mod-2 parity basis, as little-endian Int32. That last part is the giveaway: production HAWK publishes no parity basis, and shipping it is what makes the forgery above work.</p>
      </div>
    </div>
  `;
}

function statusMarkup(): string {
  if (!state.statusMessage) {
    return '';
  }

  return `
    <div class="status-banner" role="status" aria-live="polite" tabindex="-1">
      <strong>Notice:</strong> ${escapeHtml(state.statusMessage)}
    </div>
  `;
}

const TWO_POW_64 = 2n ** 64n;

/**
 * Synchronized probability chart for the CDT walk. Each bar is computed from
 * this table's integer thresholds and the fair sign draw for nonzero magnitudes.
 *
 * Each threshold T[k] is the discrete-Gaussian TAIL mass P(|X| > k) scaled to
 * 2^64 (descending). The uniform 64-bit word w picks a horizontal tail
 * fraction f = w / 2^64. "w < T[k]" means f lands inside the tail beyond
 * magnitude k, so the count of thresholds crossed IS the magnitude. We draw:
 *   - top: the classroom table's signed output probabilities, with the reached |magnitude| bar(s)
 *     highlighted and the shaded tail region the crossings correspond to;
 *   - bottom: a probability track from 0 to 1 with each visible
 *     threshold marked and the word's fraction f drawn as a moving needle.
 */
function cdtBellPanel(cdt: CdtWalkState): string {
  const width = 720;
  const height = 210;
  const pad = { top: 18, right: 20, bottom: 46, left: 36 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const table = cdt.trace.table;
  const pmf: Array<[number, number]> = [];
  for (let k = -table.length; k <= table.length; k += 1) {
    const magnitude = Math.abs(k);
    const lower = table[magnitude] ?? 0n;
    const upper = magnitude === 0 ? TWO_POW_64 : table[magnitude - 1];
    const count = upper - lower;
    const outcomes = magnitude === 0 ? TWO_POW_64 : 2n * TWO_POW_64;
    pmf.push([k, Number(count) / Number(outcomes)]);
  }
  const xs = pmf.map(([k]) => k);
  const xMin = xs[0];
  const xMax = xs[xs.length - 1];
  const span = Math.max(1, xMax - xMin);
  const pmfMax = pmf.reduce((acc, [, p]) => Math.max(acc, p), 0) * 1.12 || 1;

  const xScale = (k: number) => pad.left + ((k - xMin) / span) * plotW;
  const barW = Math.max(10, plotW / pmf.length - 8);

  // Current magnitude and (once revealed) sign so we can highlight the exact bar.
  const visible = cdt.visibleSteps;
  const magSoFar = visible === 0 ? 0 : cdt.trace.steps[visible - 1].magnitudeAfter;
  const finalMag = cdt.trace.magnitude;
  const showFinal = visible >= cdt.trace.steps.length;
  const highlightMag = showFinal ? finalMag : magSoFar;
  const signed = cdt.revealedSign && cdt.trace.magnitude !== 0;
  const signedK = cdt.trace.sample;
  const selected = (k: number): boolean =>
    visible > 0 && (signed ? k === signedK : Math.abs(k) === highlightMag);

  const bars = pmf
    .map(([k, p]) => {
      const x = xScale(k) - barW / 2;
      const h = (p / pmfMax) * plotH;
      const y = pad.top + plotH - h;
      const cls = selected(k) ? 'cdt-bell-bar cdt-bell-bar-hit' : 'cdt-bell-bar';
      return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(0, h).toFixed(1)}" rx="2" class="${cls}"><title>k=${k}, P=${formatProbabilityPercent(p)}</title></rect>`;
    })
    .join('');

  // Include both sides from the magnitude reached so far to the table endpoints.
  const tailShade = highlightMag > 0
    ? pmf
        .filter(([k]) => Math.abs(k) >= highlightMag)
        .map(([k]) => {
          const x = xScale(k) - barW / 2;
          return `<rect x="${x.toFixed(1)}" y="${(pad.top).toFixed(1)}" width="${barW.toFixed(1)}" height="${(plotH).toFixed(1)}" class="cdt-bell-tail"/>`;
        })
        .join('')
    : '';

  const xTicks = pmf
    .map(([k]) => {
      return `<text x="${xScale(k).toFixed(1)}" y="${(pad.top + plotH + 16).toFixed(1)}" text-anchor="middle" class="cdt-bell-tick${selected(k) ? ' cdt-bell-tick-selected' : ''}">${k}</text>`;
    })
    .join('');

  // Bottom probability track: word fraction vs thresholds crossed so far.
  const trackY = height - 14;
  const trackX0 = pad.left;
  const trackX1 = width - pad.right;
  const trackW = trackX1 - trackX0;
  const f = Number(cdt.trace.randomWord) / Number(TWO_POW_64);
  const pScale = (prob: number) => trackX0 + prob * trackW;

  const thresholdMarks = table
    .map((t, index) => {
      if (index >= visible) return '';
      const prob = Number(t) / Number(TWO_POW_64);
      const x = pScale(prob);
      const crossed = cdt.trace.steps[index]?.isLess;
      return `<line x1="${x.toFixed(1)}" y1="${(trackY - 10).toFixed(1)}" x2="${x.toFixed(1)}" y2="${(trackY + 10).toFixed(1)}" class="cdt-track-thresh ${crossed ? 'crossed' : 'notcrossed'}"><title>T[${index}] tail P=${formatProbabilityPercent(prob)}</title></line>`;
    })
    .join('');

  const needleX = pScale(f);
  const needle = `<line x1="${needleX.toFixed(1)}" y1="${(trackY - 14).toFixed(1)}" x2="${needleX.toFixed(1)}" y2="${(trackY + 14).toFixed(1)}" class="cdt-track-needle"/>`;
  const wordLabel = `After ${visible} of ${table.length} comparisons, the word is strictly below ${highlightMag} of the thresholds checked.`;

  return `
    <figure class="cdt-bell" aria-label="Classroom table output probabilities with the current sample magnitude highlighted">
      <figcaption class="eyebrow">Same draw, on the table’s distribution</figcaption>
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="xMidYMid meet" role="img">
        <title>Signed probabilities from the classroom table, with the reached magnitude and word position marked</title>
        <g class="cdt-bell-tails">${tailShade}</g>
        <g class="cdt-bell-bars">${bars}</g>
        <g class="cdt-bell-ticks">${xTicks}</g>
        <line x1="${trackX0}" y1="${trackY}" x2="${trackX1}" y2="${trackY}" class="cdt-track-axis"/>
        <g class="cdt-track-thresholds">${thresholdMarks}</g>
        ${needle}
      </svg>
      <p class="mini-note">${wordLabel} Each strict comparison that passes adds one to the magnitude. The lower track places the random word and table thresholds on the full 0-to-1 scale. A comparison passes with probability equal to its threshold divided by 2⁶⁴. The bars show the probabilities of signed outputs from this table. Each nonzero magnitude divides its probability equally between the two signs. The histogram above uses the ideal Gaussian as its reference.</p>
    </figure>
  `;
}

function cdtWalkMarkup(): string {
  const cdt = state.cdt;
  if (!cdt) {
    return `
      <div class="status-card muted">
        <p>Click "New random draw" to walk through a single CDT sample step by step: one 64-bit random word, seven threshold comparisons, an integer magnitude, and a sign bit for nonzero magnitudes.</p>
        <button class="primary-button" type="button" data-action="cdt-new">New random draw</button>
      </div>
    `;
  }

  const wordHex = cdt.trace.randomWord.toString(16).padStart(16, '0').toUpperCase();
  const compareValue = cdt.trace.randomWord;
  const visibleSteps = cdt.visibleSteps;
  const totalSteps = cdt.trace.steps.length;
  const complete = visibleSteps >= totalSteps && (cdt.revealedSign || cdt.trace.magnitude === 0);

  const stepCards = cdt.trace.steps
    .map((step, index) => {
      const shown = index < visibleSteps;
      if (!shown) {
        return `
          <li class="cdt-step pending" aria-hidden="true">
            <span class="cdt-step-index">${index}</span>
            <span class="cdt-step-threshold">T[${index}]</span>
            <span class="cdt-step-outcome">— pending —</span>
          </li>
        `;
      }
      const decision = step.isLess
        ? `<span class="cdt-step-outcome accepted">word &lt; T[${index}] → magnitude += 1 (now ${step.magnitudeAfter})</span>`
        : `<span class="cdt-step-outcome rejected">word ≥ T[${index}] → magnitude stays (${step.magnitudeAfter})</span>`;
      return `
        <li class="cdt-step ${step.isLess ? 'cdt-accept' : 'cdt-reject'}">
          <span class="cdt-step-index">${index}</span>
          <span class="cdt-step-threshold mono-block">
            T[${index}] = ${step.threshold.toString(16).toUpperCase().padStart(16, '0')}
            <span class="cdt-step-probability">Chance of passing: ${formatProbabilityPercent(Number(step.threshold) / Number(TWO_POW_64))}</span>
          </span>
          ${decision}
        </li>
      `;
    })
    .join('');

  const finalLine = complete
    ? `<p class="cdt-final ${cdt.trace.sample === 0 ? '' : cdt.trace.signBit === 0 ? 'positive' : 'negative'}">Magnitude ${cdt.trace.magnitude} ${cdt.trace.magnitude === 0 ? '(zero needs no sign bit)' : cdt.trace.signBit === 0 ? '× +1' : '× -1'} = <strong>${cdt.trace.sample}</strong></p>`
    : visibleSteps >= totalSteps
    ? `<p class="cdt-final pending">Magnitude ${cdt.trace.magnitude}. Reveal the sign bit to get the final sample.</p>`
    : `<p class="cdt-final pending">Magnitude so far: ${cdt.trace.steps[visibleSteps - 1]?.magnitudeAfter ?? 0}</p>`;

  return `
    <div class="cdt-shell">
      <div class="cdt-header">
        <div class="cdt-word">
          <span class="eyebrow">Random 64-bit word</span>
          <p class="mono-block">0x${wordHex}</p>
          <p class="mini-note">As a decimal: ${compareValue.toString()}. Every comparison in this walk uses this same word against a different threshold.</p>
        </div>
        <div class="cdt-controls">
          <button class="ghost-button" type="button" data-action="cdt-step" ${visibleSteps >= totalSteps ? 'disabled' : ''}>Step</button>
          <button class="ghost-button" type="button" data-action="cdt-reveal-sign" ${visibleSteps < totalSteps || cdt.revealedSign || cdt.trace.magnitude === 0 ? 'disabled' : ''}>Reveal sign bit</button>
          <button class="ghost-button" type="button" data-action="cdt-fast">Run to end</button>
          <button class="primary-button" type="button" data-action="cdt-new">New random draw</button>
        </div>
      </div>
      <ol class="cdt-steps">${stepCards}</ol>
      ${finalLine}
      ${cdtBellPanel(cdt)}
      <p class="mini-note">Every draw visits all seven thresholds. The JavaScript still branches on comparison outcomes and skips the sign draw for zero. The fixed number of comparisons alone gives no constant-time guarantee.</p>
    </div>
  `;
}

// Both bases below span the SAME lattice: every point is an integer
// combination (2i, 2j) of the short basis. The bad basis is a unimodular
// (determinant-preserving) recombination of the short one, so it generates the
// identical point set. This picture compares bases of one lattice.
//   short = [[2,0],[0,2]]           det = 4
//   bad   = [[2,0],[6,2]] = short · [[1,0],[3,1]]  (det of the transform = 1)
const LIP_SHORT_BASIS: [[number, number], [number, number]] = [[2, 0], [0, 2]];
const LIP_BAD_BASIS: [[number, number], [number, number]] = [[2, 0], [6, 2]];

const LIP_GEOMETRY = { width: 520, height: 320, scale: 30 } as const;

function lipActiveBasis(): [[number, number], [number, number]] {
  return state.lip.view === 'short' ? LIP_SHORT_BASIS : LIP_BAD_BASIS;
}

/**
 * Round the two coordinates in the selected basis and reconstruct the point.
 * This coordinate rounding is exact for the orthogonal grid basis. With the
 * skew basis it can return a point farther away than the nearest lattice point.
 */
function roundBasisCoordinates(
  basis: [[number, number], [number, number]],
  tu: number,
  tv: number,
): { coeffs: [number, number]; point: [number, number] } {
  const [b0, b1] = basis;
  // 2x2 inverse of [b0 | b1] (columns are the basis vectors).
  const det = b0[0] * b1[1] - b1[0] * b0[1];
  const c0raw = (b1[1] * tu - b1[0] * tv) / det;
  const c1raw = (-b0[1] * tu + b0[0] * tv) / det;
  const c0 = Math.round(c0raw);
  const c1 = Math.round(c1raw);
  const px = c0 * b0[0] + c1 * b1[0];
  const py = c0 * b0[1] + c1 * b1[1];
  return { coeffs: [c0, c1], point: [px, py] };
}

// Inner SVG content only, so drag can repaint without a full page re-render.
function lipSvgInner(): string {
  const { width, height, scale } = LIP_GEOMETRY;
  const cx = width / 2;
  const cy = height / 2;
  const toX = (lx: number) => cx + lx * scale;
  const toY = (ly: number) => cy - ly * scale;

  // Shared dot grid: identical under both views because both bases span it.
  const dots: string[] = [];
  for (let i = -4; i <= 4; i += 1) {
    for (let j = -3; j <= 3; j += 1) {
      dots.push(`<circle cx="${toX(i * 2)}" cy="${toY(j * 2)}" r="3" class="lip-lattice-dot"/>`);
    }
  }

  const basis = lipActiveBasis();
  const basisVectors = basis
    .map(([vx, vy], index) => {
      const color = index === 0 ? 'var(--cyan)' : 'var(--gold)';
      return `<line x1="${toX(0)}" y1="${toY(0)}" x2="${toX(vx)}" y2="${toY(vy)}" stroke="${color}" stroke-width="3" marker-end="url(#lipArrow)"/>`;
    })
    .join('');

  const tu = state.lip.targetU;
  const tv = state.lip.targetV;
  const { coeffs, point } = roundBasisCoordinates(basis, tu, tv);

  // Animated Babai walk: origin -> +coeff0·b0 -> +coeff1·b1 = rounded point.
  // We draw one arrow per NON-ZERO coefficient direction, and if a coefficient
  // has magnitude > 1 we draw it as that many unit-vector segments so the
  // "long overshooting combination" of the bad basis is visible as many hops.
  const walkArrows: string[] = [];
  let wx = 0;
  let wy = 0;
  const order: Array<0 | 1> = [0, 1];
  for (const k of order) {
    const c = coeffs[k];
    if (c === 0) continue;
    const sign = c > 0 ? 1 : -1;
    const steps = Math.abs(c);
    const [bx, by] = basis[k];
    const stepColor = k === 0 ? 'var(--cyan)' : 'var(--gold)';
    for (let s = 0; s < steps; s += 1) {
      const nx = wx + sign * bx;
      const ny = wy + sign * by;
      walkArrows.push(
        `<line x1="${toX(wx)}" y1="${toY(wy)}" x2="${toX(nx)}" y2="${toY(ny)}" stroke="${stepColor}" stroke-width="2.5" opacity="0.9" marker-end="url(#lipStepArrow)"/>`,
      );
      wx = nx;
      wy = ny;
    }
  }

  const targetX = toX(tu);
  const targetY = toY(tv);
  const nearestX = toX(point[0]);
  const nearestY = toY(point[1]);

  return `
    <defs>
      <marker id="lipArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
        <path d="M0,0 L10,5 L0,10 z" fill="currentColor"/>
      </marker>
      <marker id="lipStepArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
        <path d="M0,0 L10,5 L0,10 z" fill="currentColor"/>
      </marker>
    </defs>
    <g class="lip-grid">${dots.join('')}</g>
    <g class="lip-walk">${walkArrows.join('')}</g>
    <g class="lip-basis">${basisVectors}</g>
    <line x1="${nearestX}" y1="${nearestY}" x2="${targetX}" y2="${targetY}" stroke="var(--magenta)" stroke-width="1.5" stroke-dasharray="3 3" opacity="0.7"/>
    <circle cx="${nearestX}" cy="${nearestY}" r="7" class="lip-nearest"/>
    <circle cx="${targetX}" cy="${targetY}" r="7" class="lip-target" tabindex="0" role="slider" aria-label="Hash target position, drag or use arrow keys to move" aria-valuemin="-8" aria-valuemax="8" aria-valuenow="${tu.toFixed(1)}" aria-valuetext="target at ${tu.toFixed(1)}, ${tv.toFixed(1)} in lattice units"/>
  `;
}

function lipReadoutMarkup(): string {
  const view = state.lip.view;
  const basis = lipActiveBasis();
  const { coeffs, point } = roundBasisCoordinates(basis, state.lip.targetU, state.lip.targetV);
  const stepCount = Math.abs(coeffs[0]) + Math.abs(coeffs[1]);

  const coeffText = `${coeffs[0]}·(${basis[0][0]},${basis[0][1]}) ${coeffs[1] < 0 ? '−' : '+'} ${Math.abs(coeffs[1])}·(${basis[1][0]},${basis[1][1]})`;

  return `
    <span class="lip-steps ${view === 'short' ? 'lip-steps-easy' : 'lip-steps-hard'}"><strong>${stepCount}</strong> basis ${stepCount === 1 ? 'step' : 'steps'} to the rounded point</span>
    <span class="lip-coeffs mono-block">rounded = ${coeffText} = (${point[0]}, ${point[1]})</span>
  `;
}

function lipMarkup(): string {
  const view = state.lip.view;
  const { width, height } = LIP_GEOMETRY;
  const note = view === 'short'
    ? 'The two short basis vectors are perpendicular, so coordinate rounding reaches a closest point of this grid. HAWK signing uses a discrete Gaussian sampler.'
    : 'This is the SAME lattice (identical dots) described by long, skewed vectors. Rounding the same target now needs many long steps that overshoot, and it can miss the truly nearest point — which is why the short basis is worth keeping secret. Going between two bases of one lattice is only linear algebra, though, so that is not the hard problem. HAWK publishes the Gram matrix Q = B*B instead, and module-LIP asks for the unimodular U with Q = U*U (HAWK v1.1 §6.6, Definition 7).';

  return `
    <div class="lip-shell">
      <div class="lip-controls" role="radiogroup" aria-label="LIP basis view">
        <button type="button" role="radio" aria-checked="${view === 'short'}" data-lip="short" class="${view === 'short' ? 'active' : ''}">Short basis</button>
        <button type="button" role="radio" aria-checked="${view === 'bad'}" data-lip="bad" class="${view === 'bad' ? 'active' : ''}">Skew basis</button>
      </div>
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="xMidYMid meet" class="lip-svg" data-lip-svg role="group" aria-label="Two-dimensional lattice with ${view === 'short' ? 'short' : 'long'} basis vectors; move the target to see the point returned by coefficient rounding">
        ${lipSvgInner()}
      </svg>
      <div class="lip-readout" role="status" aria-live="polite">
        ${lipReadoutMarkup()}
      </div>
      <div class="lip-legend">
        <span><span class="swatch swatch-short" aria-hidden="true"></span>Basis vector 1</span>
        <span><span class="swatch swatch-long" aria-hidden="true"></span>Basis vector 2</span>
        <span><span class="swatch swatch-target" aria-hidden="true"></span>Hash target (drag me)</span>
        <span><span class="swatch swatch-nearest" aria-hidden="true"></span>Rounded lattice point</span>
      </div>
      <p class="mini-note">${note}</p>
      <p class="mini-note">Drag the magenta target (or focus it and use the arrow keys), then flip between the two bases: the dots never move — they are one lattice — but the number of steps the greedy walk needs jumps when the basis gets long and skewed.</p>
    </div>
  `;
}

// Total modeled AGPS20 gate counts from Straznickas & Weis §6.1.
// The paper's Table 1 reports per-call costs, including HAWK-256.
// Exponents are <sup> rather than Unicode superscript digits: at the table's
// font size the Unicode forms render too small to read comfortably.
const attackCosts: Array<{ set: string; specGates: string; attackGates: string; note: string }> = [
  { set: 'HAWK-512', specGates: '2<sup>150</sup>', attackGates: '≤2<sup>108</sup>', note: 'the NIST-I parameter set' },
  { set: 'HAWK-1024', specGates: '2<sup>288</sup>', attackGates: '≤2<sup>182</sup>', note: 'the NIST-V parameter set' },
];

function cryptanalysisMarkup(): string {
  const rows = attackCosts
    .map(
      (row) => `
        <tr>
          <th scope="row">${row.set}</th>
          <td class="mono-cell">${row.specGates}</td>
          <td class="mono-cell attack-cell">${row.attackGates}</td>
          <td>${escapeHtml(row.note)}</td>
        </tr>`,
    )
    .join('');

  return `
    <div class="cryptanalysis-panel" id="cryptanalysis-2026">
      <span class="eyebrow">July 2026 · cryptanalysis update</span>
      <h3>The assumption above is weaker than HAWK's parameters assumed — and it ended the scheme</h3>
      <p>
        Everything in this exhibit still describes what HAWK <em>is</em>. What changed is how hard the
        recovery actually turns out to be. In July 2026 Zygimantas Straznickas and Stephen A. Weis
        published an unconditional, deterministic reduction: HAWK-<em>n</em> key recovery reduces to
        polynomially many shortest-vector calls in dimension <strong>n/2 + 1</strong>, roughly half the
        dimension the scheme's parameters were sized against.
      </p>
      <p>
        The lever is a ${termChip('automorphism', 'Galois automorphism')} nobody had used before. HAWK
        lives over the cyclotomic field Q(ζ) for a power-of-two ζ, and every earlier module-LIP attack
        worked with just one of that field's symmetries — complex conjugation. Straznickas and Weis used a
        second one, τ: ζ ↦ −ζ, and showed that the public Gram matrix Q by itself cuts out a rank-<em>n</em>
        lattice whose shortest vector is the τ-cocycle V = B⁻¹τ(B). That lattice is near-hypercubic
        (isometric up to scale to Z<sup>n/2+1</sup> ⊕ √2 Z<sup>n/2−1</sup>), so Ducas's block reduction finds
        V with shortest-vector calls in dimension n/2 + 1, and the van Gent–Pulles descent turns V back into
        a basis that signs.
      </p>
      <p>
        <a href="https://csrc.nist.gov/csrc/media/events/2025/sixth-pqc-standardization-conference/hawk%20-%20having%20automorphisms%20weakens%20key.pdf#page=2">Van Gent and Pulles (Theorem 1 and §6)</a>
        gave a conditional reduction that assumed a nontrivial automorphism was supplied. Its concrete
        lattice-reduction cost relied on standard heuristics. The July reduction is unconditional and
        starts from the public key. It still depends on the cost of solving exact shortest-vector problems.
      </p>
      <div class="table-scroll" tabindex="0" role="region" aria-label="Key-recovery cost table (scroll horizontally to see all columns)">
        <table class="cryptanalysis-table">
          <caption>Modeled total key-recovery gates, HAWK v1.1 specification and the 2026 reduction.</caption>
          <thead>
            <tr><th scope="col">Parameter set</th><th scope="col">Spec claim</th><th scope="col">After the attack</th><th scope="col">Notes</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <p>
        The proof bounds the dimension of the exact shortest-vector calls. The total gate counts use
        the AGPS20 cost model for those calls. Under a separate heuristic based on the specification,
        the authors estimate 2⁸⁰·⁸ for HAWK-512 and 2¹⁴⁶·⁵ for HAWK-1024.
      </p>
      <p>
        For HAWK-256, the authors estimated 2<sup>74</sup> versus 2<sup>52</sup> modeled gates per
        solver call. The HAWK specification gives no total gate count for this challenge set.
        Their measured July result was equivalent signing keys for two HAWK-256 challenges in a few
        hours on one 96-core server. See <a href="https://assets.claude.com/e8d50c167ad47beeb03d6109a4a484be95cb38ea.pdf#page=11">Straznickas and Weis, §§6.1–6.2</a>.
      </p>
      <div class="cryptanalysis-scope">
        <div>
          <h4>What happened next</h4>
          <p>
            On <strong>29 July 2026</strong>, one day after publication, the HAWK team withdrew the scheme on
            the NIST pqc-forum. They confirmed the attack roughly halves the block size needed to recover an
            equivalent secret key, and judged that the straightforward fixes — doubling the parameters or
            moving to higher-rank modules — would make HAWK uncompetitive. NIST marked it withdrawn.
          </p>
        </div>
        <div>
          <h4>Scope of the July result</h4>
          <p>
            The July reduction concerns HAWK's choice of ring. It does not establish a break of
            Falcon or ML-DSA. NIST lists HAWK as withdrawn from its additional digital signature
            process, and no NIST HAWK standard was published. The browser runner demonstrates the
            geometry with small classroom dimensions.
          </p>
        </div>
        <div>
          <h4>How it was found</h4>
          <p>
            By Claude Mythos Preview, working semi-autonomously in a multi-agent scaffold with Python, Sage
            and a library of published cryptography — roughly 60 hours and about $100,000 of API spend, with
            a non-specialist researcher steering. Anthropic disclosed to the HAWK designers in June 2026 and
            published in coordination with the NIST PQC forum. Thomas Pornin and the HAWK team reviewed the
            work.
          </p>
        </div>
      </div>
      <h4 id="hawk-november-2026">20 November 2026 follow-up: faster recovery on the HAWK-256 challenge</h4>
      <p>
        In <a href="https://github.com/MiniMax-AI/Research/blob/main/Cryptography/HAWK/paper/main.pdf" rel="noopener" target="_blank">Improved Practical Key Recovery on HAWK</a>,
        MiniMax reports recovering an equivalent signing key from a genuine HAWK-256 public key in
        <strong>30.9 CPU minutes on one core</strong> (31.0 minutes elapsed). HAWK-256 was a 64-bit
        research challenge. The reported 690× improvement counts allocated CPU core time; the elapsed
        time improved by 7.2× compared with the July run on 96 cores.
      </p>
      <p>
        The preprint gives lower heuristic cost estimates for HAWK-512 and HAWK-1024. It reports no
        measured key recovery at either size. HAWK remains withdrawn, and the toy runner below still
        demonstrates the July reduction.
      </p>
      ${lipAttackMarkup()}
      <p class="mini-note">
        The runner above is this lab's own implementation of the reduction at toy size; it does not affect the
        signing walkthrough below, whose keys are not unimodular and so have no cocycle to recover (see the
        honesty panel in Exhibit 3). The authors' own attack code, which reaches HAWK-256, is released at
        <a href="https://github.com/anthropics/cryptography-research-demo" rel="noopener" target="_blank">anthropics/cryptography-research-demo</a>;
        the paper is
        <a href="https://www.anthropic.com/document/hawk_key_recovery.pdf" rel="noopener" target="_blank">HAWK-n Key Recovery Reduces to SVP in Dimension n/2 + 1</a>.
      </p>
    </div>
  `;
}

/**
 * "Related" note for Exhibit 1.5: Polar-KEM, an NGCC round-one KEM whose
 * specified public key is an aligned orthogonal image of a recomputable basis.
 *
 * Every matrix below is computed by src/aligned-basis.ts from this exhibit's own
 * two bases; scripts/verify-phase8.ts pins the properties the prose states.
 * The 2 x 2 example is a model. The figures about Polar-KEM itself are quoted
 * from the cited paper and nothing here runs Polar-KEM.
 */
function relatedPolarKemMarkup(): string {
  const reference = basisFromVectors(LIP_SHORT_BASIS);
  // U is the change of basis that takes this exhibit's short basis to its bad one.
  const change = multiply(inverse(reference), basisFromVectors(LIP_BAD_BASIS));
  const model = alignedBasisModel(reference, ROTATION_3_4_5, change);
  const m = (value: Parameters<typeof formatMatrix>[0], hook: string): string =>
    `<span class="mono-block related-matrix" data-related="${hook}">${escapeHtml(formatMatrix(value))}</span>`;
  const alignedVerdict = model.alignedRecoversSecret
    ? 'which is O exactly'
    : 'which is NOT O (this build does not reproduce the identity)';
  const generalVerdict = !model.generalNaiveIsOrthogonal && !model.generalNaiveRecoversSecret
    ? 'which is not orthogonal, so it is not O'
    : 'which unexpectedly passes (this build does not reproduce the contrast)';

  return `
    <aside class="related-panel" id="related-polar-kem" aria-labelledby="related-polar-kem-title">
      <span class="eyebrow">Related · NGCC round one, September 2026</span>
      <h3 id="related-polar-kem-title">Polar-KEM: a LIP-based key recovered without solving LIP</h3>
      <p>
        Polar-KEM is a first-round key-encapsulation candidate in NGCC, the open post-quantum competition
        run by China's Institute of Commercial Cryptography Standards. It claims security from a lattice
        isomorphism problem over lattices built from polar codes. Its specified key generation publishes
        B<sub>pk</sub> = O·B<sub>red</sub>, where O is the secret orthogonal matrix and B<sub>red</sub> is a
        reduced basis derived from public parameters by public algorithms, so anyone can recompute it. The
        secret then follows in one step, <strong>O = B<sub>pk</sub>·B<sub>red</sub><sup>−1</sup></strong>
        (Xiao, Chen and Zhang,
        <a href="https://eprint.iacr.org/2026/2211" rel="noopener" target="_blank">Structural Cryptanalysis of Polar-KEM: Direct Recovery of the Secret Isometry</a>,
        abstract and §5). The authors report exact recovery at PolarKEM-128, N = 512, with a 0.235 s linear
        solve (§5.5, Table 3). The public tracker records it as
        <a href="https://ngcc.dev/reports/kem-29.html" rel="noopener" target="_blank">finding kem-29-2</a>.
      </p>
      <p>
        <strong>The LIP assumption was not broken.</strong> A general LIP instance is
        B<sub>2</sub> = O·B<sub>1</sub>·U with an unknown unimodular U. Polar-KEM published the special case
        U = I, so its public key was not a random LIP instance (§5.6). This is the line the opening paragraph
        of this exhibit draws: relating two known bases is linear algebra.
      </p>
      <p data-related="worked-example">
        <strong>Modelled at 2 × 2</strong> with this exhibit's two bases and the 3-4-5 rotation the paper
        uses for its exact-arithmetic experiments (§5.5). Secret O = ${m(model.secret, 'secret')}. Public
        reference basis B<sub>red</sub> = ${m(model.reference, 'reference')}, the short basis above.
        Published B<sub>pk</sub> = O·B<sub>red</sub> = ${m(model.alignedPublic, 'aligned-public')}. Then
        B<sub>pk</sub>·B<sub>red</sub><sup>−1</sup> = ${m(model.alignedRecovered, 'aligned-recovered')},
        <span data-related="aligned-verdict">${alignedVerdict}</span>. Now hide the correspondence: publish
        O·B<sub>red</sub>·U with U = ${m(model.change, 'change')}, which turns the short basis into the bad
        basis above. The same formula returns ${m(model.generalNaive, 'general-naive')},
        <span data-related="general-verdict">${generalVerdict}</span>. Finding that U is the problem LIP
        actually poses.
      </p>
      <p class="mini-note">
        Version and scope. The result is against the construction as specified (Polar-KEM specification,
        Version 1.0 Draft, dated 30 April 2026; round-one package Polar-KEM.zip, SHA-256
        <span class="mono-block">3ae9d4f1a717fb473e76447014d585cd5d14fe38728f02b1a044cc6a2d03e16d</span>),
        under the natural executable reading of that specification, which leaves one parameter and the
        reduction's tie-breaking unspecified. The submitted reference code does not implement that
        construction and has a separate finding (kem-29-1). As of November 2026, NGCC is in its first
        round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). Polar-KEM
        is a candidate, not a standard, and candidates can be revised between rounds. HAWK is a different
        case: its public key is a Gram matrix, which does not hand over a basis, and the 2026 attack above
        needed real lattice reduction.
      </p>
    </aside>
  `;
}

function downloadMarkup(): string {
  if (!state.signing) {
    return '';
  }
  return `
    <div class="download-row">
      <button class="ghost-button" type="button" data-action="download-sig">Download signature (.bin)</button>
      <button class="ghost-button" type="button" data-action="download-pk">Download public key (.bin)</button>
    </div>
  `;
}

function heroLiveStatsMarkup(): string {
  const items: Array<{ label: string; value: string }> = [];

  if (state.signing) {
    items.push({ label: 'Last sign', value: formatMs(state.signing.signingTimeMs) });
    items.push({ label: 'Signature bytes', value: formatBytes(state.signing.signatureBytes) });
    items.push({ label: 'Keygen attempts', value: String(state.signing.generationAttempts) });
    items.push({ label: 'Verification', value: state.signing.verified ? 'PASS' : 'FAIL' });
  }

  if (state.gaussian) {
    items.push({ label: 'Gaussian samplers', value: 'Box–Muller and integer table exercises' });
  }

  if (items.length === 0) {
    return `<p class="mini-note">Run the samplers and the signing demo to populate live numbers here.</p>`;
  }

  const rows = items
    .map((item) => `<dt>${item.label}</dt><dd>${escapeHtml(item.value)}</dd>`)
    .join('');

  return `<dl class="hero-stats">${rows}</dl>`;
}

function transparencyMarkup(): string {
  return `
    <section class="exhibit transparency" aria-labelledby="transparency-title">
      <div class="section-heading">
        <span class="eyebrow">Honesty Panel</span>
        <h2 id="transparency-title">What's exact, what's simulated, what's simplified</h2>
        <p>This page is an educational demo. Different parts of it have different fidelity to the spec, and we'd rather you know.</p>
      </div>
      <div class="transparency-grid">
        <article class="advice-card accent-green">
          <h3>Exact</h3>
          <ul>
            <li>Keys are a real short lattice basis B = [[f,F],[g,G]] whose four polynomials are all drawn from a real integer discrete Gaussian through a real CDT walk — this build's table T0, which is on its real keygen path. (How that differs from HAWK's own key generation is in the <em>Simplified</em> card.) The public key is its Gram matrix Q = B*B, computed by actual polynomial multiplication and ring adjoints.</li>
            <li>A signature is a genuine short lattice vector B·c whose coset is bound to the message. Verification uses only the public key: it checks the coset with the public parity basis and measures the length as c*·Q·c via polynomial multiplication.</li>
            <li>The verifier checks parity and the public quadratic form. The test suite includes a wrong-key example and a coefficient-change example that are rejected. Those examples check the verifier’s rules in the classroom model.</li>
            <li>The discrete Gaussian CDT walk is constant-shape: same comparisons every call, no early exit. Signature byte counts come from a real Golomb-Rice encoder applied to the coordinate vector.</li>
          </ul>
        </article>
        <article class="advice-card accent-amber">
          <h3>Simulated / illustrative</h3>
          <ul>
            <li>The Falcon path is a real Box-Muller plus rejection sampler plus a float FFT tree pass. It is NOT the production Falcon sampler, but its critical path is genuinely float-heavy.</li>
            <li>The ML-DSA path is a stand-in that models the rejection-loop iteration-count distribution and reports real timing variance.</li>
            <li>The side-by-side timings are honest wall-clock numbers for THIS build only, not a HAWK-vs-Falcon speedup. This HAWK uses schoolbook multiplication with no NTT, so it is far slower here than a production HAWK would be.</li>
          </ul>
        </article>
        <article class="advice-card accent-purple">
          <h3>Simplified</h3>
          <ul>
            <li>The classroom retries until its parity basis is invertible mod 2. <a href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/hawk-spec-round2-web.pdf#page=14">HAWK v1.1 §3.1.1, equation (24)</a> requires f·G − g·F = 1 modulo X<sup>n</sup> + 1 over the integers. A constant determinant of 3 passes the parity check because 3 reduces to 1 mod 2. It fails the full equation.</li>
            <li><strong>The two tables called T0 and T1 here are this build's own, and it uses them differently from HAWK.</strong> In the HAWK v1.1 specification both are <em>signing</em> tables: §3.5.1, equations (36) and (37), define them from the tails of the two parity cosets of the signing Gaussian — 2Z for T0, 2Z+1 for T1 — and Algorithm 14 (<code>SamplerSign</code>) walks both on every draw, keeping only the one the secret centre bit selects. Key generation reaches neither: it samples f and g from a centred binomial (§3.4, Algorithm 12) and solves the NTRU equation for F and G. This build instead carries two near-identical tables for a <em>single</em> discrete Gaussian over Z at sigma ≈ 1.425, draws f, g, F and G from the one it labels T0, and never calls the one it labels T1 on its <em>default</em> signing path. T1 is still on a real path in two places: Exhibit 2 itself, and the Gaussian column of the sampler-gap bench in Exhibit 3, which draws one T1 sample per coordinate coefficient.</li>
            <li>The acceptance bound is a demo constant sitting roughly 12x above where genuine signatures land, which is why the restart counter reads 0 by default. Exhibit 3 exposes it as a slider so you can push it into the range where the loop actually fires. Production bounds are derived from the parameter set and the sampler’s tail.</li>
            <li>The classroom public key stores seven uncompressed polynomials. The signature is bit-packed, but uses a different layout and encodes both coordinate polynomials. Exhibit 3 compares the resulting byte counts with the historical specification.</li>
          </ul>
        </article>
        <article class="advice-card accent-magenta">
          <h3>Broken on purpose, and shown</h3>
          <ul>
            <li><strong>This build's signing has no trapdoor.</strong> <code>hawkSign</code> takes the private key as an argument but reads nothing from it that the public key does not already publish: the parity basis B mod 2 (shipped verbatim as <code>publicKey.basisMod2</code>) and the Gram matrix Q. Anyone holding only the public key can recompute identical signature coordinates, and the real verifier accepts them. Press <em>Forge with only the public key</em> in Exhibit 3 and watch it happen.</li>
            <li>Earlier versions of this page said a passing length check proved “the signer knew the secret short basis.” That was wrong, and it has been corrected rather than quietly dropped.</li>
            <li>Two things would be needed to fix it properly, and neither is a small edit: keygen would have to solve the NTRU equation f·G − g·F = 1 so the basis is unimodular and B<sup>-1</sup> is integral, and the public key would have to drop the parity basis, with the verifier recovering the coset by rational rounding against q00/q01 instead. This build samples f, g, F, G independently and is integer-only by design, so it does neither.</li>
            <li>Adding a Gaussian offset to the coordinate vector would not have fixed this, and that is now measured rather than asserted: the <em>sampler gap</em> bench in Exhibit 3 runs both samplers against the live key and reports that the Gaussian moves four of five structural properties and leaves forgeability untouched. The one property it does not move is additivity mod 2 — the offset is a multiple of 2, so the parity coset survives, and the parity coset is all the forger needs.</li>
            <li>What the demo still teaches honestly: HAWK's verification identity (‖B·c‖² = c*·Q·c from the public Gram matrix alone), its coset message binding, its integer-only CDT sampler, and — now — what a signature scheme looks like when the signer's advantage over the public is zero.</li>
          </ul>
        </article>
      </div>
    </section>
  `;
}

function copyButton(label: string, payload: string, key: string): string {
  const copied = state.copied === key;
  return `<button class="copy-button${copied ? ' copied' : ''}" type="button" data-copy-text="${escapeHtml(payload)}" data-copy-key="${escapeHtml(key)}" aria-label="Copy ${escapeHtml(label)}">${copied ? '✓ Copied' : 'Copy'}</button>`;
}

function termChip(slug: string, label?: string): string {
  const entry = glossaryBySlug.get(slug);
  if (!entry) {
    return escapeHtml(label ?? slug);
  }
  return `<button class="term-chip" type="button" data-term="${escapeHtml(slug)}" aria-describedby="glossary-${escapeHtml(slug)}" title="${escapeHtml(entry.short)}">${escapeHtml(label ?? entry.term)}</button>`;
}

function learningPathMarkup(): string {
  const steps = learningPath
    .map(
      (step) => `
        <li>
          <a class="path-step" href="${step.href}" data-path-step>
            <span class="path-index" aria-hidden="true">${step.index}</span>
            <span class="path-body">
              <span class="path-title">${escapeHtml(step.title)}</span>
              <span class="path-blurb">${escapeHtml(step.blurb)}</span>
            </span>
          </a>
        </li>`,
    )
    .join('');

  return `
    <nav class="learning-path" aria-label="Suggested learning path">
      <p class="eyebrow">Start here · a five-step tour</p>
      <ol class="path-list">${steps}</ol>
    </nav>
  `;
}

function comparisonTableMarkup(): string {
  const rows = compareRows
    .map(
      (row) => `
        <tr>
          <th scope="row">${escapeHtml(row.dimension)}</th>
          <td>${escapeHtml(row.falcon)}</td>
          <td>${escapeHtml(row.mldsa)}</td>
          <td class="compare-hawk">${escapeHtml(row.hawk)}</td>
        </tr>`,
    )
    .join('');

  return `
    <div class="table-scroll" tabindex="0" role="region" aria-label="Scheme comparison table (scroll horizontally to see all columns)">
      <table class="compare-table">
        <caption class="sr-only">Side-by-side comparison of Falcon, ML-DSA, and HAWK. The HAWK column is highlighted.</caption>
        <thead>
          <tr>
            <th scope="col">Dimension</th>
            <th scope="col">Falcon</th>
            <th scope="col">ML-DSA</th>
            <th scope="col" class="compare-hawk">HAWK</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <p class="mini-note">The size rows compare specific parameter sets from <a href="https://falcon-sign.info/falcon.pdf">Falcon Table 3.3</a>, <a href="https://doi.org/10.6028/NIST.FIPS.204">FIPS 204 Tables 1 and 2</a>, and <a href="https://hawk-sign.info/hawk-spec.pdf">HAWK v1.1 Table 2</a>. They use different security targets and standardization statuses. Exhibit 3 reports this lab’s larger public key and signature encodings. The public key is uncompressed. The signature is bit-packed in the classroom format. This build’s signing path omits the CDT (see Exhibit 2), and its restart loop is unreachable at the default acceptance bound.</p>
  `;
}

function verifyMathMarkup(): string {
  if (!state.signing) {
    return '';
  }
  const detail = state.signing.verifyDetail;
  if (detail.parameterMismatch) {
    return '<p class="mini-note">Parameter sets did not match, so the basis identity was not checked.</p>';
  }

  const imagePreview = previewPolynomial(detail.consistency, 8);
  const targetPreview = previewPolynomial(detail.q01, 8);

  return `
    <div class="verify-math" role="group" aria-label="Verification math">
      <ol class="verify-steps">
        <li>
          <span class="verify-label">Recompute the message target h = Hash(pk, salt, m) mod 2</span>
          <p class="mono-block">h = [ ${escapeHtml(targetPreview)} … ]</p>
        </li>
        <li>
          <span class="verify-label">Recompute the coset image (B mod 2)·c from the public parity basis</span>
          <p class="mono-block">(B mod 2)·c = [ ${escapeHtml(imagePreview)} … ]</p>
        </li>
        <li class="${detail.identityHolds ? 'verify-pass' : 'verify-fail'}">
          <span class="verify-label">Identity check: does the coset image equal the message target?</span>
          <p class="verify-verdict">${detail.identityHolds ? '✓ the signature’s lattice coset matches this message under this public key' : '✗ mismatch — this signature is not valid for this message and key'}</p>
        </li>
        <li class="${detail.normWithinBound ? 'verify-pass' : 'verify-fail'}">
          <span class="verify-label">Length bound: is ‖B·c‖² = c*·Q·c within the acceptance bound?</span>
          <p class="mono-block">${Number.isNaN(detail.totalNorm) ? '—' : detail.totalNorm.toLocaleString()} ${detail.normWithinBound ? '≤' : '>'} ${detail.bound.toLocaleString()}</p>
          <p class="verify-verdict">${detail.normWithinBound ? '✓ short enough to clear the acceptance bound' : '✗ too long — rejected'}</p>
        </li>
      </ol>
      <p class="mini-note">Verification never sees the secret short basis. It uses only the public key: it rebuilds the message’s parity target, checks the signature’s lattice coset against it with the public parity basis (via polynomial multiplication mod 2), and measures the lattice point’s length with the public Gram matrix Q = B*B (c*·Q·c). Flipping any coefficient breaks the coset match, and a foreign key has a different Q, so both checks genuinely depend on the lattice — try the tamper test below.</p>
      <div class="honesty-callout" role="note">
        <strong>Passing these two checks does not prove the signer held the secret.</strong>
        <p>An earlier version of this page said it did. It is not true of this build. Both checks above are computed from the public key — and so is the signature, because this build’s signing path uses nothing from the private key that the public key does not already publish (the parity basis B mod 2, and the Gram matrix Q). Production HAWK closes that gap by never publishing B mod 2 and by sampling the coset with a Gaussian over the real short basis; this build does neither. The “Forge with only the public key” button below is not a simulation — it runs the same verifier you just watched pass, on a signature produced without any private key in scope. Of those two missing pieces only one is load-bearing, and the <em>sampler gap</em> bench under the forgery measures which: it adds a real discrete-Gaussian coset sampler to this build and reports that the forgery survives it.</p>
      </div>
    </div>
  `;
}

function forgeMarkup(): string {
  if (!state.signing) {
    return '';
  }

  const forged = state.signing.forged;

  if (!forged) {
    return `
      <div class="tamper-row">
        <button class="ghost-button" type="button" data-action="forge-signature" ${state.busyForge ? 'disabled' : ''} aria-busy="${state.busyForge}">${state.busyForge ? 'Forging...' : 'Forge with only the public key'}</button>
        <span class="mini-note">Throws away the private key and re-derives a signature for the <em>same message</em> from <code>publicKey.basisMod2</code> and <code>publicKey.q00/q01/q11</code> alone, then hands it to the unmodified verifier. Expect it to pass.</span>
      </div>
    `;
  }

  const matchNote = forged.matchesGenuineCoordinates
    ? 'The forged coordinate vector is bit-identical to the one the signer produced for this salt: the two computations are the same computation.'
    : 'The forged coordinate vector differs from the signer’s only because it drew its own random salt; re-run with a fixed salt and the two are bit-identical.';

  return `
    <div class="forge-result" role="status">
      <strong>${forged.verified ? 'FORGERY ACCEPTED — the real verifier said PASS' : 'Forgery rejected (unexpected for this build)'}</strong>
      <p>${escapeHtml(
        forged.verified
          ? `No private key was in scope. ${matchNote} This is the honest lesson of the demo: a signature scheme is only as strong as the gap between what the signer knows and what the verifier publishes, and this build has no gap.`
          : 'This build normally accepts the forgery. If you lowered the acceptance bound below the coset norm, the forgery is being rejected by the length check — but so is every genuine signature.',
      )}</p>
      <p class="mono-block">‖B·c‖² = ${Number.isNaN(forged.norm) ? '—' : forged.norm.toLocaleString()} ${forged.verified ? '≤' : '>'} bound ${forged.bound.toLocaleString()} &nbsp;·&nbsp; coset match: ${forged.identityHolds ? 'yes' : 'no'} &nbsp;·&nbsp; forged in ${formatMs(forged.forgeTimeMs)}</p>
      <p class="mini-note">What real HAWK does differently: its public key is (q00, q01) only. The verifier recovers the signature’s coset by a rational rounding step against q00/q01 instead of applying a published parity basis, so an attacker never learns B mod 2 — and without it there is no linear solve to run. Reproducing that here would need keygen to solve the NTRU equation f·G − g·F = 1 so the basis is unimodular; this build samples f, g, F, G independently and does not.</p>
      <button class="ghost-button" type="button" data-action="forge-reset">Clear forgery result</button>
    </div>
  `;
}

/**
 * The sampler-gap bench.
 *
 * The honesty panel has always *said* that layering a Gaussian coset offset on
 * this build's mod-2 solve would not restore unforgeability. This runs both
 * samplers against the live key and prints what they measured, so the claim is
 * checkable instead of trusted. Nothing in this markup is a constant: every
 * figure comes out of `runSamplerGap`.
 */
function samplerGapMarkup(): string {
  if (!state.signing) {
    return '';
  }

  const report = state.signing.samplerGap;

  if (!report) {
    return `
      <div class="tamper-row">
        <button class="ghost-button" type="button" data-action="sampler-gap" ${state.busySamplerGap ? 'disabled' : ''} aria-busy="${state.busySamplerGap}">${state.busySamplerGap ? 'Measuring...' : 'Measure the sampler gap'}</button>
        <span class="mini-note">Runs this build's mod-2 linear solve and a real discrete-Gaussian coset sampler (drawn from this build's table T₁) against the same key and message, then measures five structural properties and forges against each. Takes a few seconds.</span>
      </div>
    `;
  }

  const [linear, gaussian] = report.columns;
  const pct = (value: number, total: number) => `${((value / total) * 100).toFixed(1)}%`;

  const rows: Array<{ label: string; linear: string; gaussian: string }> = [
    {
      label: 'Two signings of one (message, salt) differ in',
      linear: `${linear.reproducibilityDiff} of ${linear.coefficientCount} coefficients`,
      gaussian: `${gaussian.reproducibilityDiff} of ${gaussian.coefficientCount} coefficients`,
    },
    {
      label: 'c(hₐ ⊕ h_b) = c(hₐ) ⊕ c(h_b) over Z',
      linear: `${linear.linearOverZMatches} of ${linear.coefficientCount} (${pct(linear.linearOverZMatches, linear.coefficientCount)})`,
      gaussian: `${gaussian.linearOverZMatches} of ${gaussian.coefficientCount} (${pct(gaussian.linearOverZMatches, gaussian.coefficientCount)})`,
    },
    {
      label: '…the same comparison mod 2',
      linear: `${linear.linearMod2Matches} of ${linear.coefficientCount} (${pct(linear.linearMod2Matches, linear.coefficientCount)})`,
      gaussian: `${gaussian.linearMod2Matches} of ${gaussian.coefficientCount} (${pct(gaussian.linearMod2Matches, gaussian.coefficientCount)})`,
    },
    {
      label: 'Distinct coefficient values · entropy',
      linear: `${linear.distinctValues} · ${linear.entropyBitsPerCoefficient.toFixed(2)} bits/coef`,
      gaussian: `${gaussian.distinctValues} · ${gaussian.entropyBitsPerCoefficient.toFixed(2)} bits/coef`,
    },
    {
      label: `Mean ‖B·c‖² over ${report.samples} salts`,
      linear: Math.round(linear.meanNorm).toLocaleString(),
      gaussian: `${Math.round(gaussian.meanNorm).toLocaleString()} (${report.normInflation.toFixed(1)}×)`,
    },
    {
      label: 'Public-key-only forgery, judged by the unmodified verifier',
      linear: linear.forgeryAccepted ? 'ACCEPTED' : 'rejected',
      gaussian: gaussian.forgeryAccepted ? 'ACCEPTED' : 'rejected',
    },
  ];

  const body = rows
    .map(
      (row) => `
        <tr>
          <th scope="row">${row.label}</th>
          <td>${escapeHtml(row.linear)}</td>
          <td class="compare-hawk">${escapeHtml(row.gaussian)}</td>
        </tr>`,
    )
    .join('');

  const verdict = report.bothForgeable
    ? `The Gaussian offset moved ${report.changedProperties} of the ${report.comparedProperties} structural properties above — and left forgeability exactly where it was. Both columns were forged from the public key alone and accepted by the same unmodified verifier.`
    : `Measured this run: forgery accepted under the linear solve = ${linear.forgeryAccepted ? 'yes' : 'no'}, under the Gaussian sampler = ${gaussian.forgeryAccepted ? 'yes' : 'no'}. ${report.changedProperties} of ${report.comparedProperties} structural properties changed.`;

  return `
    <div class="forge-result" role="status">
      <strong>Sampler gap measured in ${formatMs(report.elapsedMs)} at n = ${report.n}</strong>
      <div class="table-scroll" tabindex="0" role="region" aria-label="Sampler gap measurements (scroll horizontally to see all columns)">
        <table class="compare-table">
          <caption class="sr-only">Five structural properties and the forgery outcome, measured for this build's mod-2 linear solve and for a discrete-Gaussian coset sampler, against the same key and message.</caption>
          <thead>
            <tr>
              <th scope="col">Measured property</th>
              <th scope="col">This build: mod-2 linear solve</th>
              <th scope="col" class="compare-hawk">+ discrete-Gaussian coset offset (T₁)</th>
            </tr>
          </thead>
          <tbody>${body}</tbody>
        </table>
      </div>
      <p>${escapeHtml(verdict)}</p>
      <p class="mono-block">forged ‖B·c‖²: linear ${Math.round(linear.forgeryNorm).toLocaleString()} ≤ ${linear.boundUsed.toLocaleString()} · Gaussian ${Math.round(gaussian.forgeryNorm).toLocaleString()} ≤ ${gaussian.boundUsed.toLocaleString()} · coset match ${linear.forgeryCosetHolds ? 'yes' : 'no'} / ${gaussian.forgeryCosetHolds ? 'yes' : 'no'}</p>
      <p class="mini-note">Read the third row first: it is the one the Gaussian offset does <em>not</em> change. The offset is a multiple of 2, so c stays in the same parity coset and the map h ↦ c stays exactly additive mod 2 — and the parity coset is the only thing a forger holding <code>publicKey.basisMod2</code> needs. That is why the fix for forgeability is not a better sampler but a smaller public key: production HAWK publishes (q00, q01) and never B mod 2. Each column is judged under a bound derived from its own measured norms (1.25× the largest observed), because a Gaussian coset representative is genuinely longer than the bare {0,1} one — sampler width and acceptance bound are coupled. The Gaussian sampler here draws real integers from table T₁ through the same CDT walk Exhibit 2 steps through; it is a discrete Gaussian over the parity coset, not production HAWK's sampler over the lattice coset with a basis-dependent covariance.</p>
      <button class="ghost-button" type="button" data-action="sampler-gap-reset">Clear sampler-gap result</button>
    </div>
  `;
}

/**
 * The interesting range for the acceptance bound is a narrow band around where
 * genuine coset norms actually land — a few percent wide, and several times
 * below the default ceiling. A linear slider spanning the whole range would put
 * that band inside one or two notches, so the scale is logarithmic and its
 * floor is anchored to the norm this key most recently produced.
 */
const BOUND_SLIDER_STEPS = 1000;

function boundScale(): { lo: number; hi: number } {
  const params = paramOptions[state.signing?.paramSet ?? state.paramSet];
  const hi = defaultVerificationBound(params.n);
  const observed = state.signing?.verifyDetail.totalNorm;
  const anchor = typeof observed === 'number' && Number.isFinite(observed) && observed > 0 ? observed : hi / 12;
  const lo = Math.max(1, Math.min(Math.round(anchor * 0.6), Math.round(hi / 2)));
  return { lo, hi };
}

function boundFromPosition(position: number): number {
  const { lo, hi } = boundScale();
  const t = Math.min(Math.max(position, 0), BOUND_SLIDER_STEPS) / BOUND_SLIDER_STEPS;
  return Math.round(lo * Math.pow(hi / lo, t));
}

function positionFromBound(bound: number): number {
  const { lo, hi } = boundScale();
  const clamped = Math.min(Math.max(bound, lo), hi);
  const t = Math.log(clamped / lo) / Math.log(hi / lo);
  return Math.round(t * BOUND_SLIDER_STEPS);
}

function boundControlMarkup(): string {
  if (!state.signing) {
    return '';
  }

  const params = paramOptions[state.signing.paramSet];
  const defaultBound = defaultVerificationBound(params.n);
  const bound = state.signing.bound;
  const observed = state.signing.verifyDetail.totalNorm;
  const observedLabel = Number.isFinite(observed) ? observed.toLocaleString() : '—';
  const ratio = Number.isFinite(observed) && observed > 0 ? (defaultBound / observed).toFixed(1) : '~12';
  const busy = checkingCurrentSignature();

  return `
    <div class="bound-control">
      <label for="bound-slider">Acceptance bound ‖B·c‖² ≤</label>
      <input id="bound-slider" type="range" data-role="bound-slider" min="0" max="${BOUND_SLIDER_STEPS}" step="1" value="${positionFromBound(bound)}" aria-describedby="bound-help" aria-valuetext="${bound.toLocaleString()}" ${busy ? 'disabled' : ''} />
      <span class="bound-value" aria-live="polite">${bound.toLocaleString()}</span>
      <button class="ghost-button" type="button" data-action="bound-reset" ${busy || state.boundOverride === null ? 'disabled' : ''}>Reset to default (${defaultBound.toLocaleString()})</button>
      <p class="mini-note" id="bound-help">The default ${defaultBound.toLocaleString()} is a demo-calibrated constant, not a derived HAWK parameter, and this signature landed at <strong>${observedLabel}</strong> — about ${ratio}x below it. That gap is why <strong>Restart count</strong> reads 0 and never moves at the default: the length check is too slack to reject anything the signer produces, so the rejection loop, which is real code, is unreachable. Drag this down toward the observed norm and the loop wakes up: fresh salts get thrown away, Restart count climbs off 0, and a little further down signing gives up altogether with an error instead of emitting an over-length signature. That last part is why dragging alone will not make a <em>genuine</em> signature fail the length check — the signer enforces the same bound the verifier does, so it refuses to ship one it knows will be rejected. To see the length check actually reject something, tamper with a signature. The slider is logarithmic and its floor tracks this key’s own norms: coset norms for a single key vary by only about 4%, so the whole interesting band sits inside the leftmost fifth of the track. Each change re-signs under the same keypair.</p>
    </div>
  `;
}

function cdtAggregateMarkup(): string {
  const samples = state.cdtSamples;
  if (samples.length === 0) {
    return '';
  }

  const counts = new Map<number, number>();
  for (const value of samples) {
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  const keys = Array.from(counts.keys()).sort((a, b) => a - b);
  const maxCount = Math.max(...counts.values());

  const bars = keys
    .map((k) => {
      const count = counts.get(k) ?? 0;
      const pct = (count / maxCount) * 100;
      return `
        <div class="cdt-tally-row">
          <span class="cdt-tally-key">${k > 0 ? `+${k}` : k}</span>
          <span class="cdt-tally-bar"><span style="width:${pct.toFixed(1)}%"></span></span>
          <span class="cdt-tally-count">${count}</span>
        </div>`;
    })
    .join('');

  const last = samples[samples.length - 1];
  return `
    <div class="cdt-aggregate" aria-live="polite">
      <p class="mini-note">Your hand-drawn samples so far: <strong>${samples.length}</strong>. Latest landed at k = ${last > 0 ? `+${last}` : last}. Each bar counts draws with that value. Over many independent draws, the proportions approach the probabilities encoded in this finite table.</p>
      <div class="cdt-tally" role="img" aria-label="Tally of ${samples.length} hand-drawn CDT samples by value">${bars}</div>
    </div>
  `;
}

function glossaryMarkup(): string {
  const items = glossary
    .map((entry) => {
      const open = state.activeGlossary === entry.slug;
      return `
        <div class="glossary-entry${open ? ' open' : ''}" id="glossary-${entry.slug}">
          <button class="glossary-term" type="button" data-glossary="${entry.slug}" aria-expanded="${open}" aria-controls="glossary-body-${entry.slug}">
            <span>${escapeHtml(entry.term)}</span>
            <span class="glossary-toggle" aria-hidden="true">${open ? '−' : '+'}</span>
          </button>
          <div class="glossary-body" id="glossary-body-${entry.slug}" ${open ? '' : 'hidden'}>
            <p class="glossary-short">${escapeHtml(entry.short)}</p>
            <p class="glossary-full">${escapeHtml(entry.full)}</p>
          </div>
        </div>`;
    })
    .join('');

  return `<div class="glossary-grid">${items}</div>`;
}

function quizMarkup(): string {
  const answered = Object.keys(state.quiz.answers).length;
  const total = quizQuestions.length;

  const questions = quizQuestions
    .map((question, qIndex) => {
      const chosen = state.quiz.answers[question.id];
      const hasAnswer = chosen !== undefined;
      const options = question.options
        .map((option, oIndex) => {
          const selected = chosen === oIndex;
          const isCorrect = oIndex === question.correct;
          let cls = 'quiz-option';
          if (hasAnswer && selected) {
            cls += isCorrect ? ' quiz-correct' : ' quiz-wrong';
          }
          if (hasAnswer && isCorrect) {
            cls += ' quiz-answer';
          }
          return `
            <button class="${cls}" type="button" data-quiz="${question.id}" data-quiz-option="${oIndex}" ${hasAnswer ? 'disabled' : ''}>
              <span class="quiz-marker" aria-hidden="true"></span>
              <span>${escapeHtml(option)}</span>
            </button>`;
        })
        .join('');

      const feedback = hasAnswer
        ? `<p tabindex="-1" data-quiz-feedback="${question.id}" class="quiz-feedback ${chosen === question.correct ? 'good' : 'bad'}">${chosen === question.correct ? 'Correct. ' : 'Not quite. '}${escapeHtml(question.explain)}</p>`
        : '';

      return `
        <fieldset class="quiz-question">
          <legend><span class="quiz-q-index">Q${qIndex + 1}.</span> ${escapeHtml(question.prompt)}</legend>
          <div class="quiz-options">${options}</div>
          ${feedback}
        </fieldset>`;
    })
    .join('');

  const scoreLine =
    answered === total
      ? `<p class="quiz-score" role="status">You answered all ${total} — score ${state.quiz.score}/${total}. <button class="ghost-button" type="button" data-action="quiz-reset">Reset quiz</button></p>`
      : `<p class="mini-note">${answered} of ${total} answered. Pick an option to lock in each answer and see why.</p>`;

  return `
    <div class="quiz">
      ${questions}
      ${scoreLine}
    </div>
  `;
}

const selfTestBadgeCopy: Record<SelfTestState, { cls: string; text: string }> = {
  idle: { cls: 'pending', text: 'Self-test queued' },
  running: { cls: 'pending', text: 'Self-test running…' },
  pass: { cls: 'pass', text: '✓ Self-test passed in your browser' },
  fail: { cls: 'fail', text: '✗ Self-test failed — see console' },
};

function selfTestBadgeMarkup(): string {
  const badge = selfTestBadgeCopy[state.selfTest];
  return `<span class="self-test-badge ${badge.cls}" id="self-test-badge" role="status" title="Live round-trip run on page load: keygen → sign → verify (must pass) → tamper (must fail) → forge from the public key alone (must, in this build, pass)">${badge.text}</span>`;
}

/**
 * Update only the badge element in place. The self-test runs on load and must
 * not rebuild the whole view, or it could steal focus from a visitor who
 * started interacting in the first moments after load.
 */
function paintSelfTestBadge(): void {
  const el = document.getElementById('self-test-badge');
  if (!el) {
    return;
  }
  const badge = selfTestBadgeCopy[state.selfTest];
  el.className = `self-test-badge ${badge.cls}`;
  el.textContent = badge.text;
}

function render(): void {
  const checkingSignature = checkingCurrentSignature();
  appRoot.innerHTML = `
    <a class="skip-link" href="#main-content">Skip to main content</a>
    <div class="sr-only" aria-live="polite" aria-atomic="true">${escapeHtml(state.liveMessage)}</div>
    <main class="shell" id="main-content">
      ${statusMarkup()}
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title" id="hero-title">HAWK</h1>
          <p class="cl-hero-sub">Lattice-signature design case study · withdrawn from NIST PQ, July 2026</p>
          <p class="cl-hero-desc">Explore HAWK’s verification identity in a classroom model and compare its sampler design with Falcon and ML-DSA. Reference HAWK signing and verification use integer arithmetic. Reference key generation emulates binary64, and the original optimized AVX2 implementation uses floating point.</p>
        </div>
        <div class="cl-hero-side">
          <aside class="cl-hero-withdrawn" role="note" aria-label="Standardization status">
            <span class="withdrawn-flag">WITHDRAWN</span>
            <p>
              The HAWK team withdrew HAWK from NIST's post-quantum signature process on
              <strong>29 July 2026</strong>, one day after a key-recovery result lowered its estimated security.
              NIST lists it as withdrawn. <a href="#cryptanalysis-2026">What happened →</a>
            </p>
          </aside>
          <aside class="cl-hero-why" aria-label="Why it matters">
            <span class="cl-hero-why-label">WHY IT MATTERS</span>
            <p class="cl-hero-why-text">HAWK draws each signing coefficient with a fixed table scan. A whole signature can require another attempt if the norm check fails. The implementation choices and the mathematical assumption behind the scheme answer different security questions.</p>
          </aside>
        </div>
      </header>
      <div class="hero-meta">
        <div class="hero-actions">
          <span class="status-badge round-status">Withdrawn from NIST PQC, July 2026</span>
          <span class="status-badge caution">Educational build only</span>
          <a class="status-badge cryptanalysis" href="#cryptanalysis-2026">Why it was withdrawn</a>
          ${selfTestBadgeMarkup()}
        </div>
        <!-- role="status" so the aria-label is not discarded: ARIA prohibits a
             name on a role-less div, and browsers drop it silently. status also
             carries the implicit aria-live="polite" already declared here. -->
        <div class="hero-live" role="status" aria-live="polite" aria-label="Live stats from this session">
          <p class="eyebrow">Live from this session</p>
          ${heroLiveStatsMarkup()}
        </div>
      </div>

      ${learningPathMarkup()}

      <section class="exhibit" id="exhibit-schemes" aria-labelledby="exhibit-one-title">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 1</span>
          <h2 id="exhibit-one-title">The Three Lattice Signatures</h2>
          <p>Click a scheme to inspect the engineering tradeoff that dominates its deployment story.</p>
        </div>
        <div class="scheme-grid" role="radiogroup" aria-label="Signature scheme comparison cards">
          <button class="scheme-card accent-amber ${state.selectedScheme === 'falcon' ? 'active' : ''}" type="button" role="radio" tabindex="${state.selectedScheme === 'falcon' ? '0' : '-1'}" data-scheme="falcon" aria-checked="${state.selectedScheme === 'falcon'}" aria-describedby="scheme-detail-panel">
            <h3>Falcon</h3>
            <p>Small signatures, demanding sampler hardening.</p>
            <ul>
              <li>NTRU-SIS</li>
              <li>Precision-sensitive lattice Gaussian</li>
              <li>FIPS 206 in progress</li>
            </ul>
          </button>
          <button class="scheme-card accent-magenta ${state.selectedScheme === 'mldsa' ? 'active' : ''}" type="button" role="radio" tabindex="${state.selectedScheme === 'mldsa' ? '0' : '-1'}" data-scheme="mldsa" aria-checked="${state.selectedScheme === 'mldsa'}" aria-describedby="scheme-detail-panel">
            <h3>ML-DSA</h3>
            <p>Standardized and integer-only, but rejection loops complicate timing.</p>
            <ul>
              <li>Module-LWE and Module-SIS variants</li>
              <li>Variable number of signing attempts</li>
              <li>FIPS 204 today</li>
            </ul>
          </button>
          <button class="scheme-card accent-cyan ${state.selectedScheme === 'hawk' ? 'active' : ''}" type="button" role="radio" tabindex="${state.selectedScheme === 'hawk' ? '0' : '-1'}" data-scheme="hawk" aria-checked="${state.selectedScheme === 'hawk'}" aria-describedby="scheme-detail-panel">
            <h3>HAWK</h3>
            <p>Fixed table walk for each integer sample. A whole signing attempt can restart at the norm check.</p>
            <ul>
              <li>smLIP + omSVP</li>
              <li>Withdrawn from NIST, July 2026</li>
              <li>Historical design comparison</li>
            </ul>
          </button>
        </div>
        <div class="comparison-strip">
          <article>
            <span>Published signature sizes</span>
            <strong>Falcon-512 666 B (padded) | ML-DSA-44 2,420 B | HAWK-512 555 B</strong>
          </article>
          <article>
            <span>Signing posture</span>
            <strong>Falcon: precision-sensitive sampling | ML-DSA: rejection loop | HAWK: fixed coefficient draws, possible signing restart</strong>
          </article>
          <article>
            <span>Timing considerations</span>
            <strong>Falcon: demanding sampler hardening | ML-DSA: variable attempt count | HAWK: fixed coefficient table traversal, possible signing restart</strong>
          </article>
        </div>
        ${schemeDetailMarkup()}
        <p>Research update, 12 October 2026: <a href="https://eprint.iacr.org/2026/2431" target="_blank" rel="noreferrer">Halmans, Kumar and Güneysu, <em>Flying, Not Floating</em></a>, report fixed-point Falcon-512/1024 signing on Cortex-M4. This preprint demonstrates an alternative to floating-point arithmetic, with precision and memory tradeoffs. It does not certify side-channel resistance or finalize FN-DSA. The float-heavy sampler below remains an educational comparison, not that implementation.</p>
        <h3 class="compare-heading">Full comparison, at a glance</h3>
        ${comparisonTableMarkup()}
      </section>

      <section class="exhibit" id="exhibit-lip" aria-labelledby="exhibit-lip-title">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 1.5</span>
          <h2 id="exhibit-lip-title">What module-LIP actually means</h2>
          <p>Direct key recovery for HAWK is a search instance of the ${termChip('module-lip', 'Lattice Isomorphism Problem')}: given two <em>isometric</em> ${termChip('lattice', 'lattices')} — for HAWK, the public Gram matrix Q and the identity form it is equivalent to — find the isometry relating them (<a href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/hawk-spec-round2-web.pdf#page=64">HAWK v1.1 §6.6, Definition 7</a>). The HAWK v1.1 proof separately reduces strong unforgeability to omSVP under its stated assumptions. Relating two bases of one lattice is <em>not</em> that problem: the change of basis between those is linear algebra. Both bases below span the same classroom grid. Changing the basis can change the point returned by coordinate rounding. This picture illustrates rounding in two dimensions.</p>
        </div>
        ${lipMarkup()}
        ${cryptanalysisMarkup()}
        ${relatedPolarKemMarkup()}
      </section>

      <section class="exhibit" id="exhibit-gaussian" aria-labelledby="exhibit-two-title" aria-busy="${state.busyGaussian}">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 2</span>
          <h2 id="exhibit-two-title">The Gaussian Sampling Difference</h2>
          <p>HAWK signing uses fixed integer tables (a ${termChip('cdt')}) to approximate a ${termChip('discrete-gaussian')} on the required even or odd integers for each coefficient. Falcon's reference signing path uses ${termChip('rejection-sampling', 'rejection sampling')} within its Gaussian sampler. The histogram compares this lab’s table draws with a Gaussian reference over the displayed integers.</p>
        </div>
        <div class="two-column">
          <article class="flow-card accent-amber">
            <h3>Falcon reference path (floating point)</h3>
            <pre>hash salt and message to a target
sample a nearby lattice point using Gaussian draws
use a floating-point FFT representation
constant-time audit burden stays high</pre>
          </article>
          <article class="flow-card accent-gold">
            <h3>HAWK reference signing path</h3>
            <pre>derive a parity target from the message and secret basis
walk both parity tables and select the required coset
use integer polynomial arithmetic
restart the signature if its norm check fails</pre>
          </article>
        </div>
        <div class="honesty-callout" role="note">
          <strong>This is a CDT sampler, shown standalone.</strong>
          <p>Everything below is a real CDT: real draws from this build's table T1, a fixed number of threshold comparisons per draw, no early exit, no floating point. What it is <em>not</em> is HAWK's own table, or a trace of this build's default signing path. In the HAWK v1.1 specification T0 and T1 are both signing tables, one per parity coset (§3.5.1, equations (36) and (37); Algorithm 14 walks both every draw), and key generation uses neither — it draws f and g from a centred binomial and solves the NTRU equation for F and G (§3.4, Algorithm 12). This build carries two near-identical tables for one Gaussian over Z instead, draws f, g, F and G from the one it labels T0 during key generation, and substitutes a mod-2 linear solve for HAWK's Gaussian coset sampler when signing — so pressing "sign" in Exhibit 3 never calls this code. T1 runs here and in the Gaussian column of Exhibit 3's sampler-gap bench, which layers a real T1 draw onto every coordinate coefficient and then measures what that does and does not fix.</p>
        </div>
        <div class="panel-actions">
          <button class="primary-button" type="button" data-action="sample-gaussian" ${state.busyGaussian ? 'disabled' : ''} aria-busy="${state.busyGaussian}">${state.busyGaussian ? 'Sampling...' : 'Sample both distributions (4,096 draws each)'}</button>
          <p class="mini-note">Table sampler target σ: ${EXPECTED_SIGMA}. The classroom Box–Muller example rounds continuous samples and applies a rejection step. It gives an approximate integer distribution. Falcon’s <a href="https://falcon-sign.info/falcon.pdf">specification, §3.9.3 Algorithm 15</a>, uses a discrete proposal. The timer measures each full classroom loop together with its arithmetic and random draws.</p>
        </div>
        ${gaussianMarkup()}

        <div class="cdt-section">
          <h3>Inside one CDT sample</h3>
          <p class="mini-note">Aggregate stats are useful but the algorithm is best understood at the level of one draw. Walk through it.</p>
          ${cdtWalkMarkup()}
          ${cdtAggregateMarkup()}
        </div>
      </section>

      <section class="exhibit" id="exhibit-signing" aria-labelledby="exhibit-three-title" aria-busy="${state.busySigning}">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 3</span>
          <h2 id="exhibit-three-title">HAWK Signing In Action</h2>
          <p>This educational implementation runs a real lattice round-trip: sign produces a short vector B·c in the message’s coset, and verify checks it against the public Gram matrix and parity basis. Tampering or a foreign key is genuinely rejected. What is <em>not</em> rejected is a forgery built from the public key alone — this build has no trapdoor, and rather than hide that, the panel below hands you the button to prove it.</p>
        </div>

        <div class="param-toggle" role="radiogroup" aria-label="HAWK parameter set">
          <button type="button" role="radio" aria-checked="${state.paramSet === '512'}" data-param="512" class="${state.paramSet === '512' ? 'active' : ''}" ${checkingSignature ? 'disabled' : ''}>HAWK-512 (NIST-I)</button>
          <button type="button" role="radio" aria-checked="${state.paramSet === '1024'}" data-param="1024" class="${state.paramSet === '1024' ? 'active' : ''}" ${checkingSignature ? 'disabled' : ''}>HAWK-1024 (NIST-V)</button>
        </div>

        <div class="sign-form">
          <label for="message-input">Message</label>
          <textarea id="message-input" data-role="message-input" rows="3" aria-describedby="message-help" ${checkingSignature ? 'readonly' : ''}>${escapeHtml(state.message)}</textarea>
          <div class="panel-actions">
            <button class="primary-button" type="button" data-action="run-signing" ${state.busySigning || checkingSignature ? 'disabled' : ''} aria-busy="${state.busySigning}">${state.busySigning ? 'Signing...' : `Generate HAWK-${state.paramSet} keypair and sign`}</button>
            <span class="mini-note" id="message-help">Signing hits the message coset in a single mod-2 solve. It can restart with a fresh salt when the resulting vector exceeds the length bound. Key generation checks parity-basis invertibility. This check does not solve the reference HAWK NTRU equation or establish an integer-unimodular basis.</span>
          </div>
        </div>
        ${signingMarkup()}
      </section>

      ${transparencyMarkup()}

      <section class="exhibit" id="sampler-leakage-limits" aria-labelledby="sampler-leakage-title">
        <div class="section-heading">
          <h2 id="sampler-leakage-title">A fixed table walk can still leak power</h2>
          <p>Traversing every table entry avoids timing differences from early exit. Intermediate values can still affect power consumption or electromagnetic emissions. <a href="https://opencryptology.org/2024/1248">An analysis of HAWK’s sampler</a> found exploitable power leakage on an unprotected device under favorable laboratory conditions. Their implementation-specific changes reduced measured leakage on that device, with residual leakage still detectable. The changes did not provide a proved countermeasure. Physical resistance requires a validated countermeasure and testing on the target device.</p>
          <p id="sampler-study-scope"><a href="https://doi.org/10.1145/3830454.3846757">Chi, Lee and Lee’s HAWK-1024 preprint</a>
          reports measurements on one fixed key. The authors separately tested many generated keys using supplied sampler information
          and simulated independent sign errors. The simulated error rates describe their test model. Real measurement errors
          may be correlated or biased, so physical resistance still needs target-device evidence.</p>
        </div>
      </section>

      <section class="exhibit roadmap" id="exhibit-roadmap" aria-labelledby="exhibit-four-title">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 4</span>
          <h2 id="exhibit-four-title">Standardization Roadmap</h2>
          <p>Before withdrawal, the concrete parameter estimates relied on heuristic analysis and lattice experiments. The formal reductions addressed different security questions.</p>
          <p>Four years from proposal to withdrawal. The point of this lab is to understand the design and why it did not survive, not to imply deployment approval.</p>
        </div>
        <div class="timeline">
          <article>
            <span>2022</span>
            <p>NIST selects ML-DSA, Falcon, ML-KEM, and SLH-DSA, then opens the additional-signatures on-ramp.</p>
          </article>
          <article>
            <span>October 2024</span>
            <p>NIST IR 8528 advances 14 schemes to Round 2. HAWK is the only lattice survivor.</p>
          </article>
          <article>
            <span>February 2025</span>
            <p>HAWK v1.1 lands with the current public specification used by this demo.</p>
          </article>
          <article>
            <span>2026</span>
            <p>NIST IR 8610 reports on Round 2 and advances HAWK to Round 3 — again the only lattice candidate — while asking for more analysis of smLIP over cyclotomic fields.</p>
          </article>
          <article class="timeline-alert">
            <span>28 July 2026</span>
            <p>Straznickas and Weis reduce HAWK-<em>n</em> key recovery to SVP in dimension n/2 + 1, The authors revise HAWK-512’s modeled bound from the specification’s 2¹⁵⁰ to ≤2¹⁰⁸ gates under the AGPS20 cost model. The July paper reports measured recoveries only at HAWK-256. Disclosed to the designers in June, published in July. <a href="#cryptanalysis-2026">See Exhibit 1.5</a>.</p>
          </article>
          <article class="timeline-alert">
            <span>29 July 2026</span>
            <p>One day later, the HAWK team withdraws the scheme on the NIST pqc-forum: doubling parameters or moving to higher-rank modules would, in their words, make HAWK uncompetitive. NIST marks it withdrawn.</p>
          </article>
          <article>
            <span>20 November 2026</span>
            <p>MiniMax reports faster key recovery on the HAWK-256 research challenge. <a href="#hawk-november-2026">Read the follow-up in Exhibit 1.5</a>.</p>
          </article>
        </div>
      </section>

      <section class="exhibit deployment" id="exhibit-deploy" aria-labelledby="exhibit-five-title">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 5</span>
          <h2 id="exhibit-five-title">Why This Matters For Deployment</h2>
          <p>HAWK is a roadmap item, not a production recommendation. Design for crypto agility now so you can adopt new signatures later.</p>
        </div>
        <div class="deployment-grid">
          <article class="advice-card accent-green">
            <h3>If you need PQ signatures now</h3>
            <p>Use ML-DSA-65 in hybrid mode with a classical signature for current production work.</p>
          </article>
          <article class="advice-card accent-cyan">
            <h3>If you care about constrained devices</h3>
            <p>Stop tracking HAWK as a candidate — it is withdrawn. Its designers judged that restoring the margin, by doubling parameters or moving to higher-rank modules, would leave it uncompetitive. Falcon remains a compact option, with precision and side-channel caveats for both floating-point and fixed-point implementations.</p>
          </article>
          <article class="advice-card accent-purple">
            <h3>If you care about FHE or MPC</h3>
            <p>HAWK’s reference signing arithmetic and its ring choice are separate design decisions. For conductors <code>p<sup>k</sup></code> or <code>2p<sup>k</sup></code> with <code>p</code> an odd prime, the Galois involution required by this reduction is absent. A design over another ring still needs its own security analysis. See <a href="https://assets.claude.com/e8d50c167ad47beeb03d6109a4a484be95cb38ea.pdf#page=13">Theorem 7.1</a>.</p>
          </article>
        </div>
        <h3 class="cross-links-heading">Related crypto-lab notebooks</h3>
        <ul class="cross-links">
          ${crossLinks.map((link) => `<li><a href="${link.href}" rel="noopener" target="_blank"><span class="cross-name">${link.name}</span><span class="cross-blurb">${link.blurb}</span></a></li>`).join('')}
        </ul>
      </section>

      <section class="exhibit" id="glossary" aria-labelledby="exhibit-glossary-title">
        <div class="section-heading">
          <span class="eyebrow">Exhibit 6</span>
          <h2 id="exhibit-glossary-title">Glossary &amp; self-check</h2>
          <p>Every underlined term elsewhere on this page jumps here. Expand a card for the full explanation, then test yourself below.</p>
        </div>
        ${glossaryMarkup()}

        <div class="quiz-section" id="quiz">
          <h3>Six-question self-check</h3>
          <p class="mini-note">No grading server, no tracking — this runs entirely in your browser. Pick an answer to see why it is right or wrong.</p>
          ${quizMarkup()}
        </div>
      </section>
    </main>

    <footer class="site-footer" aria-label="Site footer">
      <blockquote>
        Whether therefore ye eat, or drink, or whatsoever ye do, do all to the glory of God.
        <footer>1 Corinthians 10:31</footer>
      </blockquote>
      <p class="footer-meta">Related demos: <a href="https://systemslibrarian.github.io/crypto-lab-falcon-seal/" rel="noopener" target="_blank">crypto-lab-falcon-seal</a> &middot; <a href="https://systemslibrarian.github.io/crypto-lab-dilithium-seal/" rel="noopener" target="_blank">crypto-lab-dilithium-seal</a> &middot; <a href="https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/" rel="noopener" target="_blank">crypto-lab-sphincs-ledger</a> &middot; <a href="https://systemslibrarian.github.io/crypto-lab-multivariate/" rel="noopener" target="_blank">crypto-lab-multivariate</a> &middot; <a href="https://systemslibrarian.github.io/crypto-lab-hybrid-sign/" rel="noopener" target="_blank">crypto-lab-hybrid-sign</a></p>
      <p class="footer-meta">crypto-lab-hawk &middot; Educational build &middot; HAWK v1.1 framing &middot; <a href="https://github.com/systemslibrarian/crypto-lab-hawk" rel="noopener" target="_blank">Source on GitHub</a></p>
    </footer>
  `;

  bindEvents();
  restorePendingFocus();
}

function restorePendingFocus(): void {
  if (!state.pendingFocusSelector) {
    return;
  }

  const selector = state.pendingFocusSelector;
  state.pendingFocusSelector = null;

  requestAnimationFrame(() => {
    const target = document.querySelector<HTMLElement>(selector);
    target?.focus();
  });
}

async function runGaussianDemo(): Promise<void> {
  state.busyGaussian = true;
  state.gaussian = null;
  setStatusMessage(null);
  setLiveMessage('Running the two classroom samplers.');
  setPendingFocus('[data-action="sample-gaussian"]');
  render();

  try {
    const sampleCount = 4096;
    const samples: number[] = [];
    const hawkStart = performance.now();
    for (let index = 0; index < sampleCount; index += 1) {
      samples.push(sampleDiscreteGaussian(DISCRETE_GAUSSIAN_TABLE_T1));
    }
    const hawkSampleMs = performance.now() - hawkStart;

    const falconStart = performance.now();
    for (let index = 0; index < sampleCount; index += 1) {
      sampleFalconStyleDiscreteGaussian();
    }
    const falconSampleMs = performance.now() - falconStart;

    const stats = analyzeSampleDistribution(samples);
    const histogram = Array.from(stats.histogram.entries()).sort((left, right) => left[0] - right[0]);
    const pmf = discreteGaussianPmf(EXPECTED_SIGMA, DISCRETE_GAUSSIAN_TABLE_T1.length);

    state.gaussian = {
      mean: stats.mean,
      variance: stats.variance,
      minObserved: stats.minObserved,
      maxObserved: stats.maxObserved,
      hawkSampleMs,
      falconSampleMs,
      sampleCount,
      histogram,
      pmf,
    };
    setLiveMessage(`Gaussian sampling complete. The lab’s table sampler took ${hawkSampleMs.toFixed(2)} ms. Its Box–Muller example took ${falconSampleMs.toFixed(2)} ms.`);
    setPendingFocus('.histogram-figure');
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Gaussian sampling failed.';
    setStatusMessage(message);
    setPendingFocus('.status-banner');
  } finally {
    state.busyGaussian = false;
    render();
  }
}

/**
 * Run the signing round-trip.
 *
 * `reuseKeys` re-signs under the existing keypair instead of generating a fresh
 * one, and skips the benchmark. The acceptance-bound slider uses it: the whole
 * point of that control is to watch one key's norms cross a moving threshold,
 * which is impossible if every nudge draws a different key, and re-benchmarking
 * on each nudge would make the slider unusably slow.
 */
async function runSigningDemo(reuseKeys = false): Promise<void> {
  const generation = ++signingGeneration;
  const paramSet = state.paramSet;
  const existing = state.signing;
  const reuse = reuseKeys && existing !== null && existing.paramSet === paramSet;

  state.busySigning = true;
  setStatusMessage(null);
  setLiveMessage(
    reuse
      ? `Re-signing under the existing HAWK-${state.paramSet} keypair with the new acceptance bound.`
      : `Generating a HAWK-${state.paramSet} keypair and signing the current message.`,
  );
  setPendingFocus(reuse ? null : '[data-action="run-signing"]');
  render();

  const attempts: Array<{ attempt: number; reason: string }> = [];

  try {
    const params = paramOptions[paramSet];
    const message = new TextEncoder().encode(state.message);
    const bound = state.boundOverride ?? defaultVerificationBound(params.n);

    let privateKey: HAWKPrivateKey;
    let publicKey: HAWKPublicKey;
    let generationAttempts: number;

    if (reuse && existing) {
      privateKey = existing.privateKey;
      publicKey = existing.publicKey;
      generationAttempts = existing.generationAttempts;
      attempts.push(...existing.attempts);
    } else {
      const generated = await hawkKeygen(params, (attempt, reason) => {
        attempts.push({ attempt, reason });
      });
      privateKey = generated.privateKey;
      publicKey = generated.publicKey;
      generationAttempts = generated.generationAttempts;
    }

    if (generation !== signingGeneration) return;
    const { signature, signingTimeMs, restartCount } = await hawkSign(message, privateKey, bound);
    if (generation !== signingGeneration) return;
    const verifyDetail = await hawkVerifyDetailed(message, signature, publicKey, bound);
    if (generation !== signingGeneration) return;
    const verified = verifyDetail.ok;
    const serializedSig = serializeSignature(signature);
    const serializedPk = serializePublicKey(publicKey);
    const benchmark =
      reuse && existing ? existing.benchmark : await benchmarkHAWK(paramSet === '1024' ? 4 : 8, params);
    if (generation !== signingGeneration) return;

    state.signing = {
      generationAttempts,
      restartCount,
      signingTimeMs,
      verified,
      retainedAfterFailure: false,
      saltHex: formatHex(signature.salt),
      s1Preview: previewPolynomial(signature.s1),
      benchmark,
      signatureBytes: serializedSig.length,
      publicKeyBytes: serializedPk.length,
      attempts,
      paramSet,
      bound,
      tampered: null,
      forged: null,
      samplerGap: null,
      verifyDetail,
      signature,
      publicKey,
      privateKey,
    };
    setLiveMessage(`Signing complete. Verification ${verified ? 'passed' : 'failed'}. Signature is ${serializedSig.length} bytes. Restarts: ${restartCount}.`);
    setPendingFocus(reuse ? '[data-role="bound-slider"]' : '.signing-log');
  } catch (error) {
    if (generation !== signingGeneration) return;
    const message = error instanceof Error ? error.message : 'Signing failed.';
    if (existing) {
      const defaultBound = defaultVerificationBound(paramOptions[paramSet].n);
      state.boundOverride = existing.bound === defaultBound ? null : existing.bound;
      state.signing = { ...existing, retainedAfterFailure: true };
    }
    setStatusMessage(existing ? `${message} The previous result and its acceptance bound were restored.` : message);
    setPendingFocus('.status-banner');
  } finally {
    if (generation === signingGeneration) {
      state.busySigning = false;
      render();
    }
  }
}

async function runTamperDemo(): Promise<void> {
  if (!state.signing) {
    return;
  }

  state.busyTamper = true;
  setStatusMessage(null);
  setLiveMessage('Tampering with the signature and re-running verification.');
  render();

  try {
    const original = state.signing.signature;
    const coefficient = Math.floor(Math.random() * original.s1.length);
    const delta = Math.random() < 0.5 ? 1 : -1;
    const s1Copy = Int32Array.from(original.s1);
    s1Copy[coefficient] += delta;
    const tampered: HAWKSignature = {
      salt: original.salt,
      c0: Int32Array.from(original.c0),
      s1: s1Copy,
      n: original.n,
    };

    const message = new TextEncoder().encode(state.message);
    const verified = await hawkVerify(message, tampered, state.signing.publicKey, state.signing.bound);

    state.signing.tampered = { verified, coefficient, delta };
    setLiveMessage(`Tampered verification ${verified ? 'unexpectedly passed' : 'correctly failed'}.`);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Tamper test failed.';
    setStatusMessage(message);
  } finally {
    state.busyTamper = false;
    render();
  }
}

/**
 * Forge a signature for the current message from the public key alone, then
 * run the real verifier on it.
 *
 * Deliberately scoped so that no private key is reachable: only
 * `state.signing.publicKey` is passed in, and `hawkForgeFromPublicKey` takes no
 * private key parameter at all. Whatever this prints, it is not a simulation.
 */
async function runForgeDemo(): Promise<void> {
  if (!state.signing) {
    return;
  }

  state.busyForge = true;
  setStatusMessage(null);
  setLiveMessage('Forging a signature from the public key alone, then verifying it.');
  render();

  try {
    const message = new TextEncoder().encode(state.message);
    const publicKey = state.signing.publicKey;
    const bound = state.signing.bound;

    const { signature: forgedSignature, forgeTimeMs } = await hawkForgeFromPublicKey(message, publicKey, bound);
    const detail = await hawkVerifyDetailed(message, forgedSignature, publicKey, bound);

    // Same salt would give bit-identical coordinates; the forger draws its own,
    // so compare against a re-derivation under the genuine signature's salt.
    const genuine = state.signing.signature;
    const matchesGenuineCoordinates =
      forgedSignature.c0.length === genuine.c0.length &&
      forgedSignature.c0.every((value, index) => value === genuine.c0[index]) &&
      forgedSignature.s1.every((value, index) => value === genuine.s1[index]);

    state.signing.forged = {
      verified: detail.ok,
      identityHolds: detail.identityHolds,
      norm: detail.totalNorm,
      bound: detail.bound,
      forgeTimeMs,
      matchesGenuineCoordinates,
    };
    setLiveMessage(
      detail.ok
        ? 'The forged signature was accepted by the real verifier. No private key was used.'
        : 'The forged signature was rejected under the current acceptance bound.',
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Forgery failed.';
    setStatusMessage(message);
  } finally {
    state.busyForge = false;
    render();
  }
}

/**
 * Run the sampler-gap bench against the live key.
 *
 * This is the one control on the page whose result the honesty panel had
 * previously only asserted. It answers the obvious follow-up to the forgery
 * demo — "so add a Gaussian and it would be fine, right?" — by running both
 * samplers and measuring. It reads the private key only to sign under each
 * sampler; the forgeries inside it never see one.
 */
async function runSamplerGapDemo(): Promise<void> {
  if (!state.signing) {
    return;
  }

  state.busySamplerGap = true;
  setStatusMessage(null);
  setLiveMessage('Measuring the gap between this build’s linear coset solve and a real discrete-Gaussian coset sampler.');
  render();

  try {
    const report = await runSamplerGap(
      state.signing.privateKey,
      state.signing.publicKey,
      state.message,
    );
    state.signing.samplerGap = report;
    setLiveMessage(
      report.bothForgeable
        ? `Sampler gap measured: ${report.changedProperties} of ${report.comparedProperties} structural properties changed, and both samplers were still forged from the public key alone.`
        : `Sampler gap measured: ${report.changedProperties} of ${report.comparedProperties} structural properties changed.`,
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Sampler-gap measurement failed.';
    setStatusMessage(message);
  } finally {
    state.busySamplerGap = false;
    render();
  }
}

/**
 * Run the 2026 module-LIP key-recovery attack at toy parameters.
 *
 * Unlike every other control on this page, this one attacks a key of its own —
 * a genuinely unimodular toy basis — because the demo's own HAWK-512/1024 keys
 * are not unimodular and so have no cocycle to recover. See src/lip-attack.ts.
 */
async function runLipAttackDemo(): Promise<void> {
  state.busyLipAttack = true;
  setStatusMessage(null);
  setLiveMessage(
    `Running the 2026 key-recovery reduction against a toy HAWK-${state.lipAttackDegree} public key.`,
  );
  render();

  // Yield so the busy state paints before the (synchronous, ~1-2s at n=8) run.
  await new Promise((resolve) => setTimeout(resolve, 0));

  try {
    const run = runLipAttack(state.lipAttackDegree, () => Math.random());
    state.lipAttack = run;
    setLiveMessage(
      run.gramMatches
        ? `Key recovered from the public key alone in ${run.elapsedMs.toFixed(0)} milliseconds. The recovered basis satisfies B′*B′ = Q.`
        : 'The attack did not recover a basis on this run.',
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Attack run failed.';
    setStatusMessage(message);
  } finally {
    state.busyLipAttack = false;
    render();
  }
}

function lipAttackMarkup(): string {
  const run = state.lipAttack;
  const degreeButtons = TOY_DEGREES.map(
    (d) => `
      <button type="button" role="radio" aria-checked="${state.lipAttackDegree === d}"
        data-lip-degree="${d}" class="${state.lipAttackDegree === d ? 'active' : ''}"
        ${state.busyLipAttack ? 'disabled' : ''}>n = ${d}</button>`,
  ).join('');

  const stages = run
    ? `
      <ol class="attack-stages">
        ${run.stages
          .map(
            (stage) => `
          <li class="${stage.ok ? 'stage-ok' : 'stage-bad'}">
            <span class="stage-mark" aria-hidden="true">${stage.ok ? '✓' : '✗'}</span>
            <div>
              <strong>${escapeHtml(stage.title)}</strong>
              <span class="stage-detail">${escapeHtml(stage.detail)}</span>
              <span class="stage-result">${escapeHtml(stage.result)}</span>
            </div>
          </li>`,
          )
          .join('')}
      </ol>
      <div class="attack-verdict ${run.gramMatches ? 'recovered' : 'failed'}" role="status">
        <strong>${run.gramMatches ? 'Secret key recovered from the public key alone.' : 'No key recovered.'}</strong>
        <p>
          ${
            run.gramMatches
              ? `Took ${run.elapsedMs.toFixed(0)} ms. The attacker saw only Q. ${
                  run.identicalToSecret
                    ? 'This run happened to land on the original basis.'
                    : 'The recovered basis is <em>not</em> the original one — it is a different basis with the same Gram matrix, which signs just as well. Key recovery asks for any B′ with B′*B′ = Q, and the paper reports the same thing: "distinct but unitarily-equivalent secret keys."'
                }`
              : 'Re-run to try another key.'
          }
        </p>
      </div>
      <div class="attack-keys">
        <div>
          <h5>Public key Q — the only input</h5>
          <pre class="mono-block">${escapeHtml(run.publicKey)}</pre>
        </div>
        <div>
          <h5>Recovered basis B′ — never saw the secret</h5>
          <pre class="mono-block">${escapeHtml(run.recoveredBasis ?? '—')}</pre>
        </div>
        <div>
          <h5>Secret basis B — for comparison only</h5>
          <pre class="mono-block">${escapeHtml(run.secretBasis)}</pre>
        </div>
      </div>`
    : '<p class="mini-note">Nothing run yet. The attack generates its own toy key, publishes only Q, and then works from Q alone.</p>';

  return `
    <div class="attack-runner">
      <h4>Run it yourself</h4>
      <p>
        The reduction below is the paper's, at a size that finishes in a browser tick. At n = ${state.lipAttackDegree}
        the shortest-vector step runs in dimension n/2 + 1 = ${state.lipAttackDegree / 2 + 1}, so plain LLL stands in for
        the sieve a real attack needs. At HAWK-512 that dimension is 257, which is why this is a demonstration of the
        mechanism and not a break of anything.
      </p>
      <div class="attack-controls">
        <div class="lip-controls" role="radiogroup" aria-label="Toy ring degree">${degreeButtons}</div>
        <button class="primary-button" type="button" data-action="run-lip-attack"
          ${state.busyLipAttack ? 'disabled' : ''} aria-busy="${state.busyLipAttack}">
          ${state.busyLipAttack ? 'Recovering…' : 'Recover the key from the public key'}
        </button>
        ${run ? '<button class="ghost-button" type="button" data-action="lip-attack-reset">Clear</button>' : ''}
      </div>
      <div class="attack-output" aria-live="polite">${stages}</div>
    </div>
  `;
}

function bindEvents(): void {
  document.querySelectorAll<HTMLButtonElement>('[data-scheme]').forEach((button) => {
    button.addEventListener('click', () => {
      selectScheme(button.dataset.scheme as SchemeKey, '[data-scheme][aria-checked="true"]');
    });

    button.addEventListener('keydown', (event) => {
      const currentScheme = button.dataset.scheme as SchemeKey;
      const currentIndex = schemeOrder.indexOf(currentScheme);

      if (currentIndex === -1) {
        return;
      }

      let nextIndex: number | null = null;

      switch (event.key) {
        case 'ArrowRight':
        case 'ArrowDown':
          nextIndex = (currentIndex + 1) % schemeOrder.length;
          break;
        case 'ArrowLeft':
        case 'ArrowUp':
          nextIndex = (currentIndex - 1 + schemeOrder.length) % schemeOrder.length;
          break;
        case 'Home':
          nextIndex = 0;
          break;
        case 'End':
          nextIndex = schemeOrder.length - 1;
          break;
        default:
          return;
      }

      event.preventDefault();
      selectScheme(schemeOrder[nextIndex], '[data-scheme][aria-checked="true"]');
    });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-param]').forEach((button) => {
    button.addEventListener('click', () => {
      setParamSet(button.dataset.param as ParamKey);
    });
  });

  const messageInput = document.querySelector<HTMLTextAreaElement>('[data-role="message-input"]');
  messageInput?.addEventListener('input', () => {
    state.message = messageInput.value;
    localStorage.setItem('hawk-message', messageInput.value);
    if (state.signing || state.busySigning) {
      const { selectionStart, selectionEnd, selectionDirection } = messageInput;
      retireSigningResult();
      setLiveMessage('Message changed. Sign again to check the new message.');
      render();
      const nextInput = document.querySelector<HTMLTextAreaElement>('[data-role="message-input"]');
      nextInput?.focus({ preventScroll: true });
      nextInput?.setSelectionRange(selectionStart, selectionEnd, selectionDirection);
    }
  });

  const gaussianButton = document.querySelector<HTMLButtonElement>('[data-action="sample-gaussian"]');
  gaussianButton?.addEventListener('click', () => {
    void runGaussianDemo();
  });

  const signingButton = document.querySelector<HTMLButtonElement>('[data-action="run-signing"]');
  signingButton?.addEventListener('click', () => {
    void runSigningDemo();
  });

  const tamperButton = document.querySelector<HTMLButtonElement>('[data-action="tamper-signature"]');
  tamperButton?.addEventListener('click', () => {
    void runTamperDemo();
  });

  const tamperReset = document.querySelector<HTMLButtonElement>('[data-action="tamper-reset"]');
  tamperReset?.addEventListener('click', () => {
    if (state.signing) {
      state.signing.tampered = null;
      render();
    }
  });

  const forgeButton = document.querySelector<HTMLButtonElement>('[data-action="forge-signature"]');
  forgeButton?.addEventListener('click', () => {
    void runForgeDemo();
  });

  const forgeReset = document.querySelector<HTMLButtonElement>('[data-action="forge-reset"]');
  forgeReset?.addEventListener('click', () => {
    if (state.signing) {
      state.signing.forged = null;
      setPendingFocus('[data-action="forge-signature"]');
      render();
    }
  });

  const samplerGapButton = document.querySelector<HTMLButtonElement>('[data-action="sampler-gap"]');
  samplerGapButton?.addEventListener('click', () => {
    void runSamplerGapDemo();
  });

  const samplerGapReset = document.querySelector<HTMLButtonElement>('[data-action="sampler-gap-reset"]');
  samplerGapReset?.addEventListener('click', () => {
    if (state.signing) {
      state.signing.samplerGap = null;
      setPendingFocus('[data-action="sampler-gap"]');
      render();
    }
  });

  const lipAttackButton = document.querySelector<HTMLButtonElement>('[data-action="run-lip-attack"]');
  lipAttackButton?.addEventListener('click', () => {
    void runLipAttackDemo();
  });

  const lipAttackReset = document.querySelector<HTMLButtonElement>('[data-action="lip-attack-reset"]');
  lipAttackReset?.addEventListener('click', () => {
    state.lipAttack = null;
    setPendingFocus('[data-action="run-lip-attack"]');
    render();
  });

  document.querySelectorAll<HTMLButtonElement>('[data-lip-degree]').forEach((button) => {
    button.addEventListener('click', () => {
      const degree = Number(button.dataset.lipDegree) as ToyDegree;
      if (degree === state.lipAttackDegree) {
        return;
      }
      state.lipAttackDegree = degree;
      state.lipAttack = null;
      setPendingFocus(`[data-lip-degree="${degree}"]`);
      render();
    });
  });

  const boundSlider = document.querySelector<HTMLInputElement>('[data-role="bound-slider"]');
  boundSlider?.addEventListener('input', () => {
    const bound = boundFromPosition(Number(boundSlider.value));
    boundSlider.setAttribute('aria-valuetext', bound.toLocaleString());
    const readout = boundSlider.parentElement?.querySelector<HTMLElement>('.bound-value');
    if (readout) {
      readout.textContent = bound.toLocaleString();
    }
  });
  // Re-running keygen/sign/verify is expensive, so commit on change (pointer
  // release / keyboard commit) rather than on every drag frame.
  boundSlider?.addEventListener('change', () => {
    const bound = boundFromPosition(Number(boundSlider.value));
    state.boundOverride = bound >= defaultVerificationBound(paramOptions[state.paramSet].n) ? null : bound;
    setPendingFocus('[data-role="bound-slider"]');
    if (state.signing) {
      void runSigningDemo(true);
    } else {
      render();
    }
  });

  const boundReset = document.querySelector<HTMLButtonElement>('[data-action="bound-reset"]');
  boundReset?.addEventListener('click', () => {
    state.boundOverride = null;
    setPendingFocus('[data-role="bound-slider"]');
    if (state.signing) {
      void runSigningDemo(true);
    } else {
      render();
    }
  });

  document.querySelector<HTMLButtonElement>('[data-action="cdt-new"]')?.addEventListener('click', () => {
    state.cdt = { trace: traceDiscreteGaussian(DISCRETE_GAUSSIAN_TABLE_T1), visibleSteps: 0, revealedSign: false, counted: false };
    setPendingFocus('[data-action="cdt-step"]');
    setLiveMessage('New CDT draw ready. Step through the seven threshold comparisons.');
    render();
  });

  document.querySelector<HTMLButtonElement>('[data-action="cdt-step"]')?.addEventListener('click', () => {
    if (!state.cdt) {
      return;
    }
    if (state.cdt.visibleSteps < state.cdt.trace.steps.length) {
      state.cdt.visibleSteps += 1;
      const step = state.cdt.trace.steps[state.cdt.visibleSteps - 1];
      const lastStep = state.cdt.visibleSteps === state.cdt.trace.steps.length;
      if (lastStep && state.cdt.trace.magnitude === 0) {
        recordCdtSample();
        setPendingFocus('[data-action="cdt-new"]');
        setLiveMessage('Walk complete. Sample value 0 needs no sign bit.');
      } else {
        setPendingFocus(lastStep ? '[data-action="cdt-reveal-sign"]' : '[data-action="cdt-step"]');
        setLiveMessage(`Threshold ${step.thresholdIndex}: word ${step.isLess ? 'is less than' : 'is at least'} T[${step.thresholdIndex}], magnitude ${step.magnitudeAfter}.`);
      }
      render();
    }
  });

  document.querySelector<HTMLButtonElement>('[data-action="cdt-fast"]')?.addEventListener('click', () => {
    if (!state.cdt) {
      state.cdt = { trace: traceDiscreteGaussian(DISCRETE_GAUSSIAN_TABLE_T1), visibleSteps: 0, revealedSign: false, counted: false };
    }
    state.cdt.visibleSteps = state.cdt.trace.steps.length;
    state.cdt.revealedSign = true;
    recordCdtSample();
    setPendingFocus('[data-action="cdt-new"]');
    setLiveMessage(`Walk complete. Sample value ${state.cdt.trace.sample}.`);
    render();
  });

  document.querySelector<HTMLButtonElement>('[data-action="cdt-reveal-sign"]')?.addEventListener('click', () => {
    if (!state.cdt) {
      return;
    }
    state.cdt.revealedSign = true;
    recordCdtSample();
    setPendingFocus('[data-action="cdt-new"]');
    setLiveMessage(`Sign bit revealed. Sample value ${state.cdt.trace.sample}.`);
    render();
  });

  document.querySelectorAll<HTMLButtonElement>('[data-lip]').forEach((button) => {
    button.addEventListener('click', () => {
      const view = button.dataset.lip as 'short' | 'bad';
      state.lip.view = view;
      const basis = lipActiveBasis();
      const { coeffs } = roundBasisCoordinates(basis, state.lip.targetU, state.lip.targetV);
      const steps = Math.abs(coeffs[0]) + Math.abs(coeffs[1]);
      setLiveMessage(
        view === 'short'
          ? `Short basis view. Coordinate rounding reaches a closest grid point in ${steps} steps.`
          : `Skew basis view. Coordinate rounding reaches its result in ${steps} steps.`,
      );
      render();
    });
  });

  bindLipInteractions();

  document.querySelector<HTMLButtonElement>('[data-action="download-sig"]')?.addEventListener('click', () => {
    if (!state.signing) {
      return;
    }
    const data = serializeSignature(state.signing.signature);
    downloadBlob(`hawk-${state.signing.paramSet}-signature.bin`, data);
  });

  document.querySelector<HTMLButtonElement>('[data-action="download-pk"]')?.addEventListener('click', () => {
    if (!state.signing) {
      return;
    }
    const data = serializePublicKey(state.signing.publicKey);
    downloadBlob(`hawk-${state.signing.paramSet}-publickey.bin`, data);
  });

  document.querySelectorAll<HTMLButtonElement>('[data-glossary]').forEach((button) => {
    button.addEventListener('click', () => {
      const slug = button.dataset.glossary ?? null;
      state.activeGlossary = state.activeGlossary === slug ? null : slug;
      const entry = slug ? glossaryBySlug.get(slug) : undefined;
      if (entry && state.activeGlossary === slug) {
        setLiveMessage(`${entry.term}: ${entry.short}`);
      }
      setPendingFocus(`[data-glossary="${slug}"]`);
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-term]').forEach((button) => {
    button.addEventListener('click', () => {
      const slug = button.dataset.term ?? null;
      if (!slug) {
        return;
      }
      state.activeGlossary = slug;
      const entry = glossaryBySlug.get(slug);
      setLiveMessage(entry ? `Jumped to glossary: ${entry.term}.` : 'Jumped to glossary.');
      render();
      requestAnimationFrame(() => {
        const target = document.querySelector<HTMLElement>(`#glossary-${slug}`);
        target?.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'center' });
        document.querySelector<HTMLButtonElement>(`[data-glossary="${slug}"]`)?.focus();
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-quiz]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.dataset.quiz;
      const option = Number(button.dataset.quizOption);
      if (!id || Number.isNaN(option) || state.quiz.answers[id] !== undefined) {
        return;
      }
      state.quiz.answers[id] = option;
      if (Object.keys(state.quiz.answers).length === quizQuestions.length) {
        state.quiz.score = quizQuestions.reduce(
          (sum, entry) => sum + (state.quiz.answers[entry.id] === entry.correct ? 1 : 0),
          0,
        );
      }
      setPendingFocus(`[data-quiz-feedback="${id}"]`);
      render();
    });
  });

  document.querySelector<HTMLButtonElement>('[data-action="quiz-reset"]')?.addEventListener('click', () => {
    state.quiz = { answers: {}, score: null };
    setLiveMessage('Quiz reset.');
    render();
  });

  document.querySelectorAll<HTMLButtonElement>('[data-copy-text]').forEach((button) => {
    button.addEventListener('click', () => {
      const text = button.dataset.copyText ?? '';
      const key = button.dataset.copyKey ?? null;
      void copyToClipboard(text, key);
    });
  });
}

function recordCdtSample(): void {
  if (!state.cdt || state.cdt.counted) {
    return;
  }
  state.cdt.counted = true;
  state.cdtSamples.push(state.cdt.trace.sample);
}

/** Repaint only the LIP SVG interior + step readout (used during a live drag). */
function refreshLipSvg(): void {
  const svg = document.querySelector<SVGSVGElement>('[data-lip-svg]');
  if (svg) {
    svg.innerHTML = lipSvgInner();
  }
  const readout = document.querySelector<HTMLElement>('.lip-readout');
  if (readout) {
    readout.innerHTML = lipReadoutMarkup();
  }
}

/** Clamp the raw target to the drawn window so it never leaves the plot. */
function clampLipTarget(u: number, v: number): [number, number] {
  return [Math.max(-8, Math.min(8, u)), Math.max(-6, Math.min(6, v))];
}

function bindLipInteractions(): void {
  const svg = document.querySelector<SVGSVGElement>('[data-lip-svg]');
  if (!svg) {
    return;
  }
  const { width, height, scale } = LIP_GEOMETRY;
  const cx = width / 2;
  const cy = height / 2;

  // Map a client pointer position to raw lattice-space (u, v) coordinates.
  const toLattice = (clientX: number, clientY: number): [number, number] => {
    const rect = svg.getBoundingClientRect();
    const svgX = ((clientX - rect.left) / rect.width) * width;
    const svgY = ((clientY - rect.top) / rect.height) * height;
    const u = (svgX - cx) / scale;
    const v = (cy - svgY) / scale;
    return clampLipTarget(u, v);
  };

  let dragging = false;

  const startDrag = (event: PointerEvent) => {
    // Only start when grabbing near the target handle or anywhere on the plot.
    dragging = true;
    const [u, v] = toLattice(event.clientX, event.clientY);
    state.lip.targetU = u;
    state.lip.targetV = v;
    refreshLipSvg();
    svg.setPointerCapture?.(event.pointerId);
    event.preventDefault();
  };

  svg.addEventListener('pointerdown', startDrag);
  svg.addEventListener('pointermove', (event) => {
    if (!dragging) return;
    const [u, v] = toLattice(event.clientX, event.clientY);
    state.lip.targetU = u;
    state.lip.targetV = v;
    refreshLipSvg();
  });
  const endDrag = () => {
    if (!dragging) return;
    dragging = false;
    // Sync the live-region note + accessible name via a full render.
    const basis = lipActiveBasis();
    const { coeffs } = roundBasisCoordinates(basis, state.lip.targetU, state.lip.targetV);
    const steps = Math.abs(coeffs[0]) + Math.abs(coeffs[1]);
    setLiveMessage(`Hash target moved. Rounded point reached in ${steps} basis ${steps === 1 ? 'step' : 'steps'} under the ${state.lip.view} basis.`);
    render();
  };
  svg.addEventListener('pointerup', endDrag);
  svg.addEventListener('pointercancel', endDrag);

  // Keyboard control on the target handle (WCAG: draggable must have a keyboard
  // equivalent). Arrow keys nudge by half a lattice unit.
  const handle = svg.querySelector<SVGCircleElement>('.lip-target');
  handle?.addEventListener('keydown', (event) => {
    const key = (event as KeyboardEvent).key;
    let du = 0;
    let dv = 0;
    if (key === 'ArrowLeft') du = -0.5;
    else if (key === 'ArrowRight') du = 0.5;
    else if (key === 'ArrowUp') dv = 0.5;
    else if (key === 'ArrowDown') dv = -0.5;
    else return;
    event.preventDefault();
    const [u, v] = clampLipTarget(state.lip.targetU + du, state.lip.targetV + dv);
    state.lip.targetU = u;
    state.lip.targetV = v;
    const basis = lipActiveBasis();
    const { coeffs } = roundBasisCoordinates(basis, u, v);
    const steps = Math.abs(coeffs[0]) + Math.abs(coeffs[1]);
    setLiveMessage(`Target at ${u.toFixed(1)}, ${v.toFixed(1)}. Rounded point in ${steps} basis ${steps === 1 ? 'step' : 'steps'}.`);
    setPendingFocus('.lip-target');
    render();
  });
}

function prefersReducedMotion(): boolean {
  return globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
}

async function copyToClipboard(text: string, key: string | null): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    state.copied = key;
    setLiveMessage('Copied to clipboard.');
    render();
    if (key) {
      globalThis.setTimeout(() => {
        if (state.copied === key) {
          state.copied = null;
          render();
        }
      }, 1600);
    }
  } catch {
    setLiveMessage('Clipboard copy was blocked by the browser.');
  }
}

/**
 * Run the core HAWK round-trip live in the visitor's browser so the honesty
 * claims on this page are machine-checked, not just asserted: generate a
 * keypair, sign, verify (must pass), then flip one coefficient and verify
 * again (must fail). The badge in the hero reflects the outcome.
 */
async function runSelfTest(): Promise<void> {
  state.selfTest = 'running';
  paintSelfTestBadge();

  try {
    const message = new TextEncoder().encode('crypto-lab-hawk self-test');
    const { privateKey, publicKey } = await hawkKeygen(HAWK_512_PARAMS);
    const { signature } = await hawkSign(message, privateKey);

    const genuine = await hawkVerify(message, signature, publicKey);

    const tampered: HAWKSignature = {
      salt: signature.salt,
      c0: Int32Array.from(signature.c0),
      s1: Int32Array.from(signature.s1),
      n: signature.n,
    };
    tampered.s1[0] ^= 1;
    const tamperRejected = !(await hawkVerify(message, tampered, publicKey));

    // The honesty claim cuts both ways, so check the negative too: this build
    // is forgeable from the public key alone. If a future change ever made the
    // forgery fail, the page's copy would be wrong and this badge should say so.
    const { signature: forged } = await hawkForgeFromPublicKey(message, publicKey);
    const forgeryAccepted = await hawkVerify(message, forged, publicKey);

    const passed = genuine && tamperRejected && forgeryAccepted;
    state.selfTest = passed ? 'pass' : 'fail';
    if (!passed) {
      console.error('HAWK self-test failed', { genuine, tamperRejected, forgeryAccepted });
    }
  } catch (error) {
    state.selfTest = 'fail';
    console.error('HAWK self-test threw', error);
  } finally {
    paintSelfTestBadge();
  }
}

function downloadBlob(filename: string, data: Uint8Array): void {
  const blob = new Blob([data as BlobPart], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

// Pre-seed a real, fully-walked CDT draw so the exhibit shows a worked example
// on load instead of an empty status card. This is a genuine in-browser draw
// from the real CDT (not hardcoded); the learner can replace it with "New
// random draw" at any time. We do NOT count it as a sample until the learner
// interacts, to keep the aggregate histogram honest.
state.cdt = {
  trace: traceDiscreteGaussian(DISCRETE_GAUSSIAN_TABLE_T1),
  visibleSteps: DISCRETE_GAUSSIAN_TABLE_T1.length,
  revealedSign: true,
  counted: true,
};

render();
void runSelfTest();
