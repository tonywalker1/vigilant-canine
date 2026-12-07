# Contributing to Vigilant Canine

Thank you for your interest. The project is being rewritten in Rust and has no code to contribute to yet; this file
will grow with the workspace.

## Before you start

Read [docs/architecture.md](docs/architecture.md). It records each design decision with what was rejected and why.
Arguments against a decided choice are welcome when they bring something new, in an issue rather than a pull request.

## Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Changes

- **Kernel-facing code comes with a test against the real kernel**, run in a throwaway VM with `virtme-ng`, not
  against a mock of the interface.
- **Toolchains are pinned.** Use the versions the repository names; changing one is its own commit.
- **Dependencies must be compatible with GPL-3.0-or-later**; `cargo-deny` will check this.

Commit messages use the imperative mood ("Add feature", not "Added feature"), keep the first line under 72
characters, and explain why in the body when the change is not obvious. Reference issues as `Fixes #123`.

## Security issues

Do not report a vulnerability in a public issue. Use GitHub's private vulnerability reporting: the repository's
**Security** tab, then **Report a vulnerability**.

## Licence

Contributions are accepted under GPL-3.0-or-later, except in the eBPF crate, which is GPL-2.0-only OR MIT.
