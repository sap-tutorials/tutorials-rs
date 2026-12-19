# CLAUDE.md

This workspace contains SAP Developers domain Rust crates and standalone BTP Cloud Foundry binaries for `sap-tutorials/tutorials-ims`.

## Conventions (Mirrors `sap-btp-rs`)
- Rust 2024 edition, resolver 3, MSRV 1.88.
- `#![forbid(unsafe_code)]` via `[workspace.lints.rust]`.
- Pure-Rust TLS/crypto (`rustls` + `ring`, `flate2` `miniz_oxide`) — zero OpenSSL/C/CMake dependencies so `x86_64-unknown-linux-musl` static builds work seamlessly on `cflinuxfs5`.
- Never log secrets; use `SecretString` from `sap-btp-env` / `sap-btp-credstore`.
- All workspace dependencies are declared in root `Cargo.toml` and inherited via `*.workspace = true`.
- Keep HTML/SEO/SQL outputs byte-compatible with `tutorials-ims` canonical fixtures; every crate must pass offline deterministic unit tests (`cargo test --workspace`) and `cargo clippy --workspace --all-targets -- -D warnings`.

## Sibling Dependency
This workspace references `../sap-btp-rs/crates/*` for local development.
