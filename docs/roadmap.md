# Product direction and roadmap

This page describes the plan. Nothing here is a promise or a release date, and
an item is available only when its issue is closed and a release contains it.
[Features](features.md) lists what works today.

## Goal

advisory-radar answers one question: **can somebody remotely take over something
that I run?** It says so early, in a short message, on the channel you already
use, and stays quiet about the rest.

"Remote takeover" means remote code execution, a bypassed login, administrator
access without an account, and every flaw that attackers already use.

Two results matter equally:

- **No important flaw is lost.** A flaw that starts to be exploited is reported,
  even months after it was published.
- **Few messages.** A denial-of-service flaw or a flaw that needs a local account
  is visible in the panel with its reason. It does not wake anybody up.

## Who it is for

| Group | What they need |
| --- | --- |
| Self-hosters | Choose the apps they run from a list, without YAML |
| AI developers | npm, PyPI and AI servers such as model gateways and notebooks |
| Magento developers | Adobe bulletins, PHP, web server and search engine in one place |
| DevOps teams | Registries, CI, clusters and distributions, with routing for each product |
| Shop owners | Plain words, and the questions to ask the agency |

## Plan

### 1. Nothing important is lost

- A full parked list must not stop new alerts ([#261](https://github.com/mikomiel/advisory-radar/issues/261)).
- A rejected NVD key is an error, not "no score" ([#262](https://github.com/mikomiel/advisory-radar/issues/262)).
- A FreshRSS source can continue after a long outage ([#263](https://github.com/mikomiel/advisory-radar/issues/263)).
- A late KEV addition is reported for every CVE already seen ([#267](https://github.com/mikomiel/advisory-radar/issues/267)).
- CISA KEV is also a source, for products without a feed ([#268](https://github.com/mikomiel/advisory-radar/issues/268)).
- Old inventory data must not clear an advisory ([#265](https://github.com/mikomiel/advisory-radar/issues/265)).

### 2. Fewer and shorter messages

- Store the evidence for each CVE and show it ([#96](https://github.com/mikomiel/advisory-radar/issues/96)).
- Send takeovers and exploited flaws at once, keep the rest in the panel ([#269](https://github.com/mikomiel/advisory-radar/issues/269)).
- Messages of at most five lines ([#270](https://github.com/mikomiel/advisory-radar/issues/270)).
- An optional daily summary ([#271](https://github.com/mikomiel/advisory-radar/issues/271)).
- Use a clear statement of the vendor when no score exists ([#272](https://github.com/mikomiel/advisory-radar/issues/272)).

### 3. Channels and setup in the panel

- Readable text on ntfy and in e-mail ([#273](https://github.com/mikomiel/advisory-radar/issues/273)).
- Pushover and Slack ([#274](https://github.com/mikomiel/advisory-radar/issues/274)), native Matrix ([#275](https://github.com/mikomiel/advisory-radar/issues/275)).
- Credentials entered in the panel, write-only ([#276](https://github.com/mikomiel/advisory-radar/issues/276)).
- The rule, its preview and uncovered products in the panel ([#277](https://github.com/mikomiel/advisory-radar/issues/277)).

### 4. Useful for each group

- Repair the presets and the vendor parsing ([#278](https://github.com/mikomiel/advisory-radar/issues/278)).
- Choose products from a catalogue ([#279](https://github.com/mikomiel/advisory-radar/issues/279)).
- New CVEs from NVD for products without a feed ([#280](https://github.com/mikomiel/advisory-radar/issues/280)).
- Wording for shop owners ([#281](https://github.com/mikomiel/advisory-radar/issues/281)).

### 5. Optional decision models

- One interface for local and remote models ([#282](https://github.com/mikomiel/advisory-radar/issues/282)).
- Measure a model before it may raise an alert ([#283](https://github.com/mikomiel/advisory-radar/issues/283)).

### Platform

- Support the Python versions that still get bug fixes ([#284](https://github.com/mikomiel/advisory-radar/issues/284)).

## Rules that do not change

- A missing score is never a reason to hide an advisory.
- Every advisory in scope that was not sent is in the panel, with the reason.
- A model may add information. It never hides, lowers or delays an alert.
- The inventory, host names and the product list are not sent to a third party.
- A user who can use the panel should not need YAML. The exception is a setting
  that decides where data goes.

## How we check it

- A fixed set of dangerous CVEs from 2026 is replayed. Every one that is in KEV
  and belongs to a listed product must give an alert. One that was already sent as
  critical gives one more when KEV lists it, and no CVE gives a third.
- The names that CISA, NVD and Red Hat give to the products of the catalogue are
  a fixed test.
- A CVE that was published 200 days ago and enters KEV today gives one message.
- After each pass, every advisory in scope is sent, waiting, in the panel with a
  reason, or parked.

## Not planned

- A scanner that runs on your hosts, or a hosted service.
- Patch management and ticket workflows. Decisions with an owner and an expiry
  ([#102](https://github.com/mikomiel/advisory-radar/issues/102)) and a full
  timeline ([#101](https://github.com/mikomiel/advisory-radar/issues/101)) are
  deferred.
- One risk number that mixes severity, forecast and exposure.
