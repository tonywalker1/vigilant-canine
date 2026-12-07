# Vigilant Canine

Intrusion detection for a household's Linux machines, simple enough that the people living with it actually use it.

> **Status: being rewritten in Rust, and nothing works yet.** The C++ implementation that came before it was never
> run against a real system, and several of its sensors could not have worked; it is kept at the tag `cpp-final`.
> Do not install anything from this repository yet.

## Introduction

The name is a respectful reference to the dutiful, loyal and protective family dog. This software, like the family
dog, should alert you to danger without being intimidating or imposing. Dogs do love attention, but this software
should not need as much play, care and feeding.

Enterprise intrusion detection systems exist (OSSEC and Wazuh are well known), and this project does not compete with
them or target their users. It is for a household: a few desktops and laptops, perhaps a home server, looked after by
one person who knows Linux and used by others who do not.

## Goals

- **Simple to install, understand and live with.** An alert says what happened, on which machine, and what to do.
- **The household, not just the host.** Machines report to one always-on machine in the house, which notices when one
  of them goes quiet and keeps a record that a compromised machine cannot rewrite.
- **Pragmatic security.** Root on a machine can always silence what runs on it; the design makes that silence visible
  rather than pretending to prevent it.
- **Low resources**, and fit to ship enabled by a distribution.

## Design

[docs/architecture.md](docs/architecture.md) is the design and the record of every decision taken: a root sensor that
only collects from the kernel (fanotify and eBPF), an unprivileged broker that owns the rules, the store and a D-Bus
API, a per-session notifier, a GTK 4 app, and a household hub that the machines push to over mutual TLS.

## Licence

GPL-3.0-or-later; the eBPF programs are GPL-2.0-only OR MIT, as the kernel requires. See [LICENSE](LICENSE).
