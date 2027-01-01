# Why we will not do it

This file records what advisory-radar deliberately does not do.
An agent proposes an entry and the maintainer decides.
An entry is never rewritten; a new entry supersedes it.
An entry records a decision. The linked issue says whether a release contains it.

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

## WONT-006: No backlog after an installation, an upgrade or a changed setting

- **Status:** active, 2026-12-31
- **Decision:** A first run, an upgrade and a changed rule do not send old advisories. Only new evidence sends a message,
  such as a KEV addition or a first score that makes a CVE critical.
- **Why:** Few messages are one of the two goals of the product. A new setting is not news about a flaw.
- **Rejected:** Sending again everything that the new rule would send.
- **Evidence:** [Level rule](../configuration.md#level-rule), [#268](https://github.com/mikomiel/advisory-radar/issues/268), [#269](https://github.com/mikomiel/advisory-radar/issues/269).
- **Revisit when:** not recorded

## WONT-007: The inventory and the product list stay on your installation

- **Status:** active, 2026-12-31
- **Decision:** The inventory, host names and the product list are not sent to a third party. An optional decision model
  gets only the public description of a CVE, and its address is set in YAML, not in the panel.
- **Why:** An inventory is sensitive data. A setting that decides where data goes belongs in the configuration file.
  A remote model can still learn roughly which products are watched, from the CVEs that it is asked about.
- **Rejected:** Sending the product list or the text of a feed to a model.
- **Evidence:** [Roadmap](../roadmap.md#rules-that-do-not-change), [#282](https://github.com/mikomiel/advisory-radar/issues/282).
- **Revisit when:** not recorded

## WONT-008: No patch management and no ticket workflow

- **Status:** active, 2026-12-30
- **Decision:** advisory-radar does not install updates and does not manage tickets. Decisions with an owner and an
  expiry ([#102](https://github.com/mikomiel/advisory-radar/issues/102)) and a full timeline ([#101](https://github.com/mikomiel/advisory-radar/issues/101)) are deferred, not rejected.
- **Why:** The goal is that one person gets few, correct messages. Decisions with an owner are a workflow for teams.
- **Rejected:** Patch management. Ticket workflows.
- **Evidence:** [Roadmap](../roadmap.md#not-planned), [#101](https://github.com/mikomiel/advisory-radar/issues/101), [#102](https://github.com/mikomiel/advisory-radar/issues/102).
- **Revisit when:** Repeated messages about handled advisories turn out to be a problem.

## WONT-009: An upgrade does not repeat KEV alerts that the old release may have sent

- **Status:** active, 2027-01-01
- **Decision:** A critical message of a release that did not record what it said about KEV counts as the report of an
  addition dated on the same day or earlier. We accept that one "now exploited" message can be missing after the
  upgrade, when that release sent the CVE as critical for another reason. The
  [configuration page](../configuration.md#after-the-window-late-kev-additions) lists the cases.
- **Why:** The stored message does not say which of the two it was. In that case the reader already got a critical
  message about the CVE, and its page shows the KEV entry. The other choice repeats every addition of the last 30 days
  on each upgrade: up to 72 messages in a test, with real news waiting behind them.
- **Rejected:** One repeat of each such addition, with a warning in the update notes.
- **Evidence:** [#336](https://github.com/mikomiel/advisory-radar/pull/336), WONT-006, [Late KEV additions](../configuration.md#after-the-window-late-kev-additions).
- **Revisit when:** No supported upgrade starts from 0.8.0 or older.
