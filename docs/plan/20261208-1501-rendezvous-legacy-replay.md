# Rendezvous legacy replay

- **status**: completed
- **createdAt**: 2026-12-08 15:01
- **approvedAt**: 2026-12-08 15:01
- **relatedTask**: 20261208-1501-rendezvous-legacy-replay

## Context

The live reply budget rejects some legal retained inputs before later acknowledgements can drain the queue.

## Proposal

Replay original inputs inside a dedicated state type with the historical field and queue limits. Bind the restored mailbox to the configured budget. A receive whose complete view still exceeds the budget after its proposed acknowledgement returns an immediate refusal. The opposite direction remains independently usable.

## Risks

Historical transitions must preserve sequencing, lifetime and cumulative counters. Lookup and receive must enforce the budget for every restored view, including after a stage change.

## Scope

The shared mailbox state machine, regression and property tests, and the replay contract.

## Alternatives

A general state import would expose derived bookkeeping and duplicate historical transition validation.
