# Why we will not do it

This file records what advisory-radar deliberately does not do.
An agent proposes an entry and the maintainer decides.
An entry is never rewritten; a new entry supersedes it.

## WONT-001: No agent or scanner on your hosts

- **Status:** active, 2026-11-13
- **Decision:** advisory-radar runs no per-host agent and no scanner. It imports SBOM or scan results that are
  produced where the code or image is.
- **Why:** It needs fewer privileges, and there is nothing to maintain on each host.
- **Rejected:** A per-host agent. A scanner that runs on your hosts.
- **Evidence:** [Roadmap](../roadmap.md#not-planned), [Inventory](../inventory.md), [AGENTS.md](../../AGENTS.md).
- **Revisit when:** not recorded

## WONT-002: No hosted service

- **Status:** active, 2026-11-13
- **Decision:** The product is self-hosted only. The project does not offer it as a hosted service.
- **Why:** The software inventory of other people is sensitive data that the project does not want to
  store.
- **Rejected:** A hosted service.
- **Evidence:** [Roadmap](../roadmap.md#not-planned), [README](../../README.md#status),
  [AGENTS.md](../../AGENTS.md).
- **Revisit when:** not recorded

## WONT-003: A missing score never hides an advisory

- **Status:** active, 2026-11-13
- **Decision:** An unmeasured severity is a warning. No rule suppresses an advisory because a score is
  missing. Every in-scope advisory that was not sent is in the panel, with the reason.
- **Why:** No important flaw may be lost.
- **Rejected:** Suppressing advisories that have no score.
- **Evidence:** [AGENTS.md](../../AGENTS.md), [Roadmap](../roadmap.md#rules-that-do-not-change),
  [Level rule](../configuration.md#level-rule).
- **Revisit when:** not recorded

## WONT-004: A model never lowers or delays an alert

- **Status:** active, 2026-12-31
- **Decision:** An optional decision model may add information. It never hides, lowers or delays an alert. A
  model is measured before it may raise one.
- **Why:** No important flaw may be lost.
- **Rejected:** Suppression or downgrading that a model drives.
- **Evidence:** [Roadmap](../roadmap.md#rules-that-do-not-change), commit f6b32c8 (#287).
- **Revisit when:** not recorded

## WONT-005: No single blended risk number

- **Status:** active, 2026-12-31
- **Decision:** advisory-radar does not combine severity, forecast and exposure into one risk score.
- **Why:** One number hides whether the point is the severity of the flaw, the chance of an attack or the
  exposure.
- **Rejected:** One risk number that mixes severity, forecast and exposure.
- **Evidence:** [Roadmap](../roadmap.md#not-planned), commit f6b32c8 (#287).
- **Revisit when:** not recorded
