# External security review: the engagement

English | [简体中文](engagement.zh-CN.md)

Who could review akio, how to choose and engage them, and where the engagement stands. What they
are to review is in [the package](README.md). Task M14-T01 (akit's request A225, threat model L15).

## Status

| | |
|---|---|
| Package | ready ([README.md](README.md)), prepared at commit `d1565ea0` (`1.0.0-rc.1`) |
| Reviewer | not chosen |
| Commit under review | not fixed yet: the commit on `main` when the engagement starts |
| Report | not filed |
| Task | M14-T01 open until the report is filed and its findings fixed or recorded in [SECURITY.md](../../SECURITY.md) |

Update this table at each step, in both languages.

## Candidate reviewers

A list to start from, not a recommendation of one firm; availability, price and the people
assigned decide. What matters: published audits of Rust code, of TLS implementations and of
cryptographic implementations (constant time, lattice KEMs), and of HTTP parsers.

| Who | Fits | Notes |
|---|---|---|
| NCC Group (Cryptography Services) | phase 1: TLS, X.509, primitives, constant time, post-quantum | many public reports on TLS libraries and Rust cryptography |
| Trail of Bits | phases 1 and 2, Rust | public Rust and cryptography audits; their own fuzzing and constant-time tooling |
| Cure53 | phase 2 (HTTP), broad application review | many public reports for open-source projects, often funded through OSTIF |
| X41 D-Sec | phases 1 and 2: TLS, parsers, fuzzing | public reports on TLS and parsing libraries |
| Quarkslab | phase 1 (cryptography), phase 3 (WASM runtime) | cryptography and low-level reviews |
| Radically Open Security | any phase, for a project funded by NLnet / NGI | does the security audits of NLnet-funded projects |
| Least Authority, Kudelski Security | phase 1 (cryptography) | cryptographic implementation reviews |
| Independent researchers | narrower pieces (HTTP smuggling, HPACK, ML-KEM) | e.g. through a bounty for the scope, or a contract with a researcher known for the area |

Funding and brokers that pay for or arrange reviews of open-source projects, and may take akio:

- **OSTIF** (Open Source Technology Improvement Fund): scopes and arranges audits with the firms
  above and finds funding for them.
- **Sovereign Tech Agency** (Germany): funds work on open digital infrastructure, security reviews
  included.
- **NLnet / NGI Zero**: grants that come with an audit by Radically Open Security.
- **Alpha-Omega** (OpenSSF): funds security work in critical open-source projects.

## Questions to ask a candidate

Before choosing:

1. Who would do the work, and which of their public reports cover TLS, X.509, cryptographic
   implementations in Rust, constant-time code, ML-KEM, HTTP/1 smuggling or HTTP/2?
2. How would they split the three phases, and how many person-weeks for each? Can phase 1 start
   alone?
3. Will they review the x86_64 and aarch64 assembly and the run-time CPU dispatch, or only the
   Rust? What do they use for constant-time analysis (dudect-style measurement, binary analysis,
   formal tools)?
4. Do they fuzz as part of the review, and will the harnesses and corpora they write be handed
   over (to go into `fuzz/`)?
5. Can the report be published, and when (after the fixes, under coordinated disclosure)? Under
   what license, and may akit link it?
6. Do they include a retest of the fixes, and how long after the report?
7. How do they deliver findings during the review (privately, as they are found, so fixes can
   start)? We ask for GitHub private vulnerability reporting (see SECURITY.md).
8. What do they need from us: a call to walk through the code, the internal review notes, access
   to someone during the review, a fixed commit?

## What to agree before starting

- The commit under review (written in the status table above), and that fixes during the review
  go on `main` with the findings' identifiers.
- The phases and their order (crypto and TLS first, then the HTTP parsers, then akio-wasm), and
  what is dropped if time runs short.
- Findings delivered privately as they are found; severities by a scale both sides name (e.g. the
  firm's, mapped to SECURITY.md's high/critical vs the rest for the fix targets).
- The report published once the fixes are released, filed in this directory and linked from
  SECURITY.md and from akit's threat model (L15) and review scope.
- A retest of the fixes.

## After the report

1. File it as `docs/security-review/report-<firm>-<date>.pdf` (or `.md`), with a short summary in
   both languages in this directory.
2. Fix each finding with a regression test; record a finding that is accepted instead of fixed in
   SECURITY.md's "Accepted findings" with the reason.
3. Publish advisories for the findings that warrant one, as SECURITY.md says.
4. Tell akit (request A225): it pins the commit with the fixes and closes L15.
5. Close task M14-T01 (`wd2law done`).
