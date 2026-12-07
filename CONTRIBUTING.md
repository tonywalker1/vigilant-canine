# Contributing to Vigilant Canine

Thank you for your interest. The project is being rewritten in Rust and has no product code to contribute to yet; this
file will grow with the workspace.

## Before you start

Read [docs/architecture.md](docs/architecture.md). It records each design decision with what was rejected and why.
Arguments against a decided choice are welcome when they bring something new, in an issue rather than a pull request.

## Getting the source

The coding principles live in a submodule, so clone with it:

    git clone --recurse-submodules https://github.com/tonywalker1/vigilant-canine.git

In an existing clone, `git submodule update --init` fetches it.

## Building

On Debian 13, the system side of a build and of the VM tests:

    sudo apt install rustup build-essential pkg-config libsqlite3-dev virtme-ng

`rustup` then installs the toolchain `rust-toolchain.toml` names on the first `cargo` command. The broker links the
system SQLite rather than bundling its own, so SQLite's security fixes reach it through the distribution.

## Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Changes

- **Follow the coding principles** in `external/better-ai-code/CODING_PRINCIPLES.md`: every constrained value gets a
  type that enforces its invariant once, at construction, so that an invalid value cannot be represented.
- **Kernel-facing code comes with a test against the real kernel**, run in a throwaway VM with `virtme-ng`, not against
  a mock of the interface. `scripts/vm-test.sh` runs every `#[ignore]` test that way; it needs `/dev/kvm` and no root.
- **A bug fix comes with a test** that fails without the fix and passes with it, whenever one can be written.
- **Toolchains are pinned.** Use the versions the repository names; changing one is its own commit.
- **Dependencies must be compatible with GPL-3.0-or-later**; `cargo-deny` will check this.

Commit messages use the imperative mood ("Add feature", not "Added feature"), keep the first line under 72
characters, and explain why in the body when the change is not obvious. Reference issues as `Fixes #123`.

## Security issues

Do not report a vulnerability in a public issue. Use GitHub's private vulnerability reporting: the repository's
**Security** tab, then **Report a vulnerability**.

## Licence

Contributions are accepted under GPL-3.0-or-later, except in the eBPF crate, which is GPL-2.0-only OR MIT.
