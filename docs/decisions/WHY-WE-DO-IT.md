# Why we do it

This file records the advisory-radar choices that we keep.
An agent proposes an entry and the maintainer decides.
An entry is never rewritten; a new entry supersedes it.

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
