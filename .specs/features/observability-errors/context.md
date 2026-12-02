# Observability and Errors — Decisions (2026-12-02)

- **D1 snafu scope:** OS-side crates only (tpm, uv, uvd, agent, cli, tray, transport-uhid). `core`
  and `wire` keep their verified, portable error enums; they become `source`s where they cross into
  OS code.
- **D2 log sink:** both, auto-detected: journald layer when stderr is the journal stream, stderr fmt
  otherwise.
- **D3 filter:** `tracing-subscriber` `env-filter`; `PASSKEY_TPM_LOG`, then `RUST_LOG`, default `info`.
- **D4:** the TPM-replacement fix landed first (`6197866`, branch `fix/tpm-replaced`); this feature
  builds on it.
