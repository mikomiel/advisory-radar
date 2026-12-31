# Why we do it

This file records the advisory-radar choices that we keep.
An agent proposes an entry and the maintainer decides.
An entry is never rewritten; a new entry supersedes it.
An entry records a decision. The linked issue says whether a release contains it.

## WHY-001: One modular process with a server-rendered UI

- **Status:** active, 2026-11-05
- **Decision:** The product is a modular monolith in one container: scheduler, pipeline, web UI and API.
  Pages are rendered on the server, with no Node build step.
- **Why:** Simple self-deployment matters more than microservices. Server-rendered pages give a proper
  UI without frontend overhead.
- **Rejected:** Microservices. A frontend with a Node build step.
- **Evidence:** [Entry point](../../src/advisory_radar/cli.py), [Dockerfile](../../Dockerfile),
  [Compose file](../../docker-compose.yml), [UI without a build step](../screenshots.md). The maintainer
  recorded the reason and the rejected options on 2026-11-05. That record is not published.
- **Revisit when:** not recorded

## WHY-002: Remote takeover decides what is critical

- **Status:** active, 2026-12-31
- **Decision:** `level_rule: takeover` is the default, for existing installations too. A flaw is critical when it is
  exploited, or when an attacker can take over the system over the network without a login or a user action and its
  score is 8.0 or more. The level rule lists every condition. A flaw that only stops a service is recorded and not
  sent.
- **Why:** The product answers one question: can somebody remotely take over something that I run? The old rule needed
  a score of 9.0, so takeovers with 8.x were not urgent. It also sent many warnings about denial of service only: 36 of
  the 65 warnings in the replay in #269.
- **Rejected:** The CVSS rule as the default. It stays available as `level_rule: cvss`. Flaws that need a login as
  critical by default. `include_login_required` turns that on, for servers with open registration.
- **Evidence:** [#269](https://github.com/mikomiel/advisory-radar/issues/269), [Level rule](../configuration.md#level-rule), [Roadmap](../roadmap.md#goal).
- **Revisit when:** not recorded

## WHY-003: Warnings stay in the panel by default

- **Status:** active, 2026-12-31
- **Decision:** Only a critical advisory interrupts the reader. A warning is recorded in the panel with its reason and
  is sent once if it becomes critical. This is the default for existing installations too, and a setting can send every
  warning at once.
- **Why:** Few messages matter as much as no lost flaw. About half of the CVEs that KEV gained in 2026 do not match the
  level rule from their score alone. The maintainer accepts that such a flaw is first only in the panel, until its
  exploitation is confirmed.
- **Rejected:** Every warning as a message by default. A daily summary that is on by default; it is an option, [#271](https://github.com/mikomiel/advisory-radar/issues/271).
- **Evidence:** [#269](https://github.com/mikomiel/advisory-radar/issues/269), [Level rule](../configuration.md#level-rule), [Roadmap](../roadmap.md#goal).
- **Revisit when:** not recorded

## WHY-004: A short message that claims only what the evidence says

- **Status:** active, 2026-12-31
- **Decision:** A message has at most five lines: what, how bad, whether it is exploited, what fixes it, and one link.
  "Remote code execution" needs a CWE id of the CVE or the name of its KEV row. Without it, a flaw that the
  takeover rule makes critical is called a "remote takeover risk". The full evidence is on the advisory page.
- **Why:** On a phone the important part of a long message is cut. The text of a feed can be about another flaw, so a
  claim taken from it can be false.
- **Rejected:** The earlier message of 11 to 12 lines, also as an option. Impact claims from the text of a feed.
- **Evidence:** [#270](https://github.com/mikomiel/advisory-radar/issues/270), [What a message says](../configuration.md#what-a-message-says).
- **Revisit when:** not recorded

## WHY-005: The KEV catalogue is a source, however old the CVE is

- **Status:** active, 2026-12-31
- **Decision:** A new KEV row for a product on the list gives an alert, also when no feed names the CVE. A CVE that is
  already on record is reported when it enters KEV, also months after the CVE was published.
- **Why:** A flaw is often exploited long after it was published. Of the 397 checked CVEs that KEV gained in 2026, 180
  (45%) were added more than 14 days after publication. A product without its own feed gave no alert at all.
- **Rejected:** KEV only as extra information about advisories from a feed. A match on the KEV description, because it
  gave false matches.
- **Evidence:** [#267](https://github.com/mikomiel/advisory-radar/issues/267), [#268](https://github.com/mikomiel/advisory-radar/issues/268), [Late KEV additions](../configuration.md#after-the-window-late-kev-additions).
- **Revisit when:** not recorded

## WHY-006: Credentials can be entered in the panel

- **Status:** active, 2026-12-31
- **Decision:** A user can type the credential of a notifier in the panel. It is write-only, bound to its destination and
  accepted only over HTTPS or on localhost. The feature is on by default, and the administrator can turn it off.
- **Why:** Without it a user must edit the environment and restart the container to add a channel. That stops many people
  before their first alert.
- **Rejected:** Credentials only as environment references; they stay available and are the stronger option. Encryption
  of the stored file, because a key on the same volume adds almost nothing.
- **Evidence:** [#276](https://github.com/mikomiel/advisory-radar/issues/276), [Roadmap](../roadmap.md#3-channels-and-setup-in-the-panel).
- **Revisit when:** not recorded
