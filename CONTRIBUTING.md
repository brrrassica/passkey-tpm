# Contributing to passkey-tpm

Design documents: [`.specs/`](.specs/) (project, roadmap, decisions in `STATE.md`), the
[ADRs](docs/adr/) and the [threat model](docs/threat-model.md).

## Architecture

```
browser / libfido2 / pam_u2f ──▶ passkey-tpm-agent (per user: uhid, prompts)
                                       │ system D-Bus
                                       ▼
                                passkey-tpm-uvd (broker: verified core, TPM, fprintd)
```

| Crate | Role |
|---|---|
| `passkey-tpm-core` | CTAP 2.1 state machine, Verus-verified |
| `passkey-tpm-wire` | CTAPHID framing and CBOR, Kani-checked |
| `passkey-tpm-tpm` | TPM policy model (ADR 0003) on tpm2-tss |
| `passkey-tpm-uv` | fprintd user verification |
| `passkey-tpm-transport-uhid` | virtual HID device |
| `passkey-tpm-provider-dbus` | broker D-Bus interface |
| `passkey-tpm-uvd` / `-agent` / `-cli` | broker, session agent, admin CLI |
| `passkey-tpm-testkit` | swtpm and fake-fprintd fixtures |
| `passkey-tpm-log` | logging and error-report setup shared by the binaries |

### Logging and errors

- Log with `tracing` macros and fields (`tracing::warn!(uid, error = %e, "…")`), never
  `eprintln!` (`clippy::print_stderr` is denied). Binaries call `passkey_tpm_log::init` first.
  `PASSKEY_TPM_LOG` (then `RUST_LOG`) sets the filter; under systemd, events go to journald
  with `F_`-prefixed fields.
- Errors in OS-side crates are `snafu` enums with context: the file, uid or D-Bus step the
  operation was acting on, and the cause as `source`. No `Result<_, String>`; render a chain
  with `snafu::Report` (libraries) or return `color_eyre::Result` from `main`.
- `passkey-tpm-core` and `passkey-tpm-wire` keep their own error enums: they are verified and
  OS-independent, and CTAP status bytes are protocol, not errors to wrap.
- At the `TpmOps` boundary, map with `passkey_tpm_tpm::tpm_error`, which logs the cause chain
  before it becomes a CTAP status.
- The broker's `request uid=N command=0x.. len=N` audit message is matched by the VM suite;
  keep its text.

## Checks

Everything runs through `cargo xtask`; CI runs the same steps, one job each.

| Command | What it does |
|---|---|
| `cargo xtask fmt [--check]` | rustfmt |
| `cargo xtask clippy` | clippy with `-D warnings` |
| `cargo xtask deny` | licenses, advisories, bans, sources |
| `cargo xtask test` | test suite with pass count |
| `cargo xtask verus` | Verus proofs (downloads the pinned release) |
| `cargo xtask portability` | non-Linux build check |
| `cargo xtask ci [--full]` | the fast gate above; `--full` adds Kani and fuzzing |
| `cargo xtask kani` | Kani proofs (installs the pinned version) |
| `cargo xtask fuzz [--time N] [TARGET]` | cargo-fuzz targets |
| `cargo xtask vm` | Ubuntu 24.04 VM end-to-end suite (mkosi, swtpm, virtual fprintd) |
| `cargo xtask dist [--destdir DIR]` | install tree / source tarball used by every package |
| `cargo xtask changelog [--latest] [--output FILE]` | `CHANGELOG.md` with git-cliff |
| `cargo xtask release [--publish]` | GoReleaser packages (snapshot unless `--publish`) |
| `cargo xtask version [<new> --summary TEXT] [--render\|--check]` | print or bump the version; render `packaging/templates/` |

Requirements: rustup, `curl`, `unzip`, `sha256sum`, `libtss2-dev`, `pkg-config`; `swtpm` for
the TPM tests; `mkosi` and `qemu` for `cargo xtask vm`. All external tools are pinned in
[`tools/`](tools/) and checksum-verified on download. Testing tiers are described in
[`.specs/codebase/TESTING.md`](.specs/codebase/TESTING.md).

## Commits and releases

Commits follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`,
`perf:`, `security:`, `docs:`, ...); git-cliff groups them into the changelog and the GitHub
release notes. To prepare a release, run `cargo xtask version X.Y.Z --summary "..."`: it
sets the workspace version in `Cargo.toml` (the only place to change it), adds the entry to
`packaging/releases.toml`, refreshes the lockfiles, renders the distribution recipes from
`packaging/templates/` and writes a `.github/release-notes/vX.Y.Z.md` stub for the
hand-written part of the notes. Commit that as `chore(release): X.Y.Z`. To release, push a
signed `vX.Y.Z` tag: the `release` workflow runs the gate,
writes the notes and publishes a draft release with `.deb`, `.rpm` and Arch packages. See
[`packaging/README.md`](packaging/README.md) for distribution recipes.

Contributions are dual-licensed under MIT and Apache-2.0, as below.
