# Manufacturing & Wholesale OS — Rust Backend

Multi-crate Cargo workspace implementing a **modular monolith** backend for small manufacturing and wholesale distribution businesses.

## Workspace Layout

- `crates/domain` — Pure business rules, typed IDs, exact `rust_decimal` math, and invariants (zero HTTP/DB/Tokio dependencies).
- `crates/app` — Application use cases and transaction boundaries (depends on `domain`).
- `crates/infra` — Database (PostgreSQL/SQLx), outbox workers, and storage adapters (depends on `domain`, `app`).
- `crates/api` — HTTP/SSE server and composition root binary (depends on `domain`, `app`, `infra`).
- `migrations/` — Reserved for PostgreSQL SQL migrations.
- `config/` — Reserved for environment/config templates.

## Non-Negotiable Invariants

1. **Exact decimals:** `rust_decimal::Decimal` for money, tax, and quantities — never `f32`/`f64`.
2. **Immutable movements:** Stock and cash entries are append-only; corrections link to originals.
3. **Atomic reservation & credit checks:** Separate `physical`, `reserved`, `in_transit`, and `blocked` quantities.
4. **Strict business & location scoping:** Every record belongs to a `BusinessId` and authorized `LocationId` (`Vehicle` is a stock location).
5. **Idempotent writes:** Payments and mobile actions carry a unique `RequestId`.
6. **Separate custody:** Payment collection, driver handover, and bank deposit are distinct events.

## Verification Commands

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p api
```
