---
name: Feature
about: Propose a user-visible feature or journey change
title: ''
labels: ''
assignees: ''
---

## Goal

## Scope

## E2E acceptance

- [ ] Listed every user journey this change touches (happy path, validation, negative, landing/next page).
- [ ] Each journey has an acceptance criterion that names the harness (`e2e/linux` and/or `scripts/smoke-e2e.sh`; Windows `-tags=e2e` for agent/enforcement).
- [ ] Each AC asserts where the user lands next (final Location, landing HTML, link hrefs, meta-refresh targets)—not status-code or substring alone.
- [ ] If the harness cannot run a journey yet, extending it is in scope of this ticket (not a follow-up).

## Out of scope

Rate limiting and similar hardening belong in separate tickets only.
