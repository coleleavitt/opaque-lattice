# Research notes from the Rust crate

These files come from the Rust implementation that this repository
replaced. The code they cite (`src/oprf/*.rs`, `src/cryptanalysis/`,
`tests/docs_match_reality.rs` and so on) is **not** in this repository.

| File | What |
|---|---|
| `RESEARCH.md` | The Blinding Dichotomy (Theorem 1): why cheap two-message lattice OPRFs fail, with the measured breaks of the Rust crate's attempts (A1-A8). Its Theorem 2, on a classical OPRF inside a KEM tunnel, is superseded here by the garbled-circuit OPRF. |
| `proofs/` | Prolog proofs. `blinding_dichotomy.pl` mechanises Theorem 1 at a 100% mutation kill rate; the others are the older files that `RESEARCH.md` criticises. |
| `PLAN.md`, `SECURITY_PROOF.md`, `docs/*.typ` | Historical design records, with correction headers. They do not describe working constructions. |

Two findings came after these notes and are not in them. Both are described
in the top-level README:

- **A9.** The Rust crate's login accepted anyone without a password, because
  its keys came only from the ephemeral KEM exchange.
- Pool (CCS 2025), an OT-based LWR OPRF, falls outside Theorem 1's
  two-message model. It is only semi-honest: a malicious client extracts its
  key in four queries.
