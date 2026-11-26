# fedimint-mpc

Experimental, unreviewed honest-majority MPC with abort. A committee of
`parties >= 2 * degree + 1` parties (up to `MAX_PARTIES = 32`, supporting
federations up to `N = 46`) jointly picks random 32-byte preimages `r`,
publishes `SHA256(r)`, and hands each member one Shamir share of `r` with
threshold `degree + 1`. Up to `degree` members may be actively malicious.

Originally developed for Fedimint's federated BOLT12 offline receive pool,
extracted into a standalone zero-Fedimint-dependency crate for independent
review, property testing, and fuzzing.

## Architecture

- **`field`**: Constant-time `GF(2^8)` arithmetic (`gf256` with `no-tables`,
  polynomial `0x11d`) and its degree-16 extension `Gf128 = GF((2^8)^16)`
  modulo `Y^16 + Y^3 + Y + 0x06`, with base- and extension-field Lagrange
  interpolation.
- **`engine`**: Shamir sharing over `GF(2^8)`, seed-expanded double-random
  sharings with Vandermonde extraction, load-balanced parallel-king DN07
  online multiplication (`O(1)` per-party egress and CPU per gate), and
  active security with abort via a 4-way recursive BBCGI19 inner-product check
  over `GF((2^8)^16)`. Because the check power-batches `M` multiplication
  triples with a single `GF(2^128)` challenge `r` and folds across `k`
  recursion rounds (remapping the 4 excluded fold points shifts challenge
  uniformity by at most `4 / 2^128` per fold round), the composed
  Schwartz–Zippel soundness error is at most `(M + 10k + 2) / 2^128`
  (~110-bit soundness at `batch = 4`, ~108-bit at `batch = 32`, ~103-bit at
  `MAX_TRIPLES = 30_000_000`).
- **`sha256` & `circuit`**: Pure-Rust low-depth SHA-256 circuit (CSA +
  Sklansky + carry-skip, multiplicative depth 456, 46,220 AND gates per
  preimage) evaluated in SIMD lanes with live-wire slot recycling.
- **`direct`**: Batched preimage generator (`direct::circuit`,
  `direct::generate`) and polynomial-time Berlekamp–Welch share reconstruction
  (`direct::reconstruct`, with subset fallback `reconstruct_with_subset`).
- **`replay`**: Deterministic blame attribution (`replay::replay`,
  `replay::judge`). Every message a party sends is a deterministic function
  of its seed and received messages, so an aborted run can be replayed to
  convict deviators and resolve silence via relay witnesses.
- **`memory`**: In-process `Transport` implementation for tests.

> **Security notice:** Experimental and unreviewed — not yet audited for
> mainnet funds.

## Running Tests, Property Tests, Benchmarks & Fuzzing

```bash
# Unit, integration, and proptest suite
cargo test

# Scaling & worst-case Berlekamp-Welch reconstruction benchmark
cargo test --release --test measure -- --ignored --nocapture

# Clippy & formatting
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Fuzzing (requires nightly + cargo-fuzz)
cargo +nightly fuzz list
cargo +nightly fuzz run reconstruct -- -max_total_time=30
cargo +nightly fuzz run replay_judge -- -max_total_time=30
cargo +nightly fuzz run transport_fuzz -- -max_total_time=30
```
