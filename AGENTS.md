# blockseed

Rust crate that derives a daily 64-bit seed from the first Bitcoin block of the UTC day. Every header is verified locally (proof of work, linkage, difficulty floor, median time past) before use, and everyone running the same code on the same day gets the same seed. Needs: Rust 1.71+. The default build needs no network, account, money or Nostr; the optional `fetch` feature makes HTTPS requests to two public Bitcoin block explorers. The default build depends only on `sha2`; keep it that way.

## Build & Test

| Command | Purpose |
|---------|---------|
| `cargo test --all-features` | Run the test suite with the `fetch` feature (recorded headers and mock explorers) |
| `cargo test` | Run the test suite with default features |
| `cargo build --all-features --examples` | Build the `today` example (requires `fetch`) |
| `cargo test --all-features -- --ignored` | Live network test; only run on request, it contacts public explorers |

CI (`.github/workflows/ci.yml`) runs the first three. No lint or typecheck command is configured.

## Structure

```
src/        lib.rs (rule, header verification, seed derivation), resolve.rs (resolution and cross-check), http.rs (fetch feature)
tests/      blockseed.rs and recorded mainnet data in tests/data
examples/   today.rs
docs/       RULE.md (the derivation rule, for second implementations)
```

## Conventions

- British English in prose and comments.
- `fetch` stays off by default. Without it the crate depends only on `sha2`.
- The seed is `u64::from_be_bytes(SHA-256(domain || block_hash)[0..8])`. Each application passes its own non-empty, versioned domain string.
- Keep `docs/RULE.md` and the README in step with any change to the rule or the trust model.

## Key Files

| File | Purpose |
|------|---------|
| `docs/RULE.md` | Exact definitions of anchor, daily block, verification and fetch procedure |
| `src/resolve.rs` | `Source` trait, `resolve`, `CrossCheck` outcomes |
| `src/http.rs` | `fetch_today`, `fetch_today_with` (blocking, behind `fetch`) |
| `tests/blockseed.rs` | Vectors that pin seeds bit for bit |

## Common Pitfalls

- Changing the rule, the confirmation count (3), the difficulty floor or the hashing changes every seed. Existing test vectors are frozen; do not edit expected values to make a change pass.
- `outcome.cross_check` other than `Agreed` means the result rests on one explorer plus proof of work. Do not weaken the cross-check or present such a result as cross-checked.
- Header timestamps are not in height order. Do not simplify the rule to "first block after midnight".
- The fetcher is blocking. Do not call it on an async executor or UI thread.
- `daily.height` is the explorer's claim and the seed does not depend on it. Do not key logic on it.
