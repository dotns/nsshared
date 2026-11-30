# Publication issue-time clock skew

- **status**: completed
- **priority**: P1
- **owner**: quick3
- **createdAt**: 2026-11-30 19:15

## Description

Signed publication events refused any `issued_seconds` later than the
consumer's `now_seconds`. NSD re-signs a subscriber's publications with its own
current time on each session, so a consumer clock running even one second
behind NSD refused every fresh event. In a source-bound snapshot each refused
entry is reported as `PublicationError::Field`, so the consumer dropped the
Account Network membership and failed again on every reconnect. Devices 0.75 to
2 seconds behind showed the failure.

Acceptance: an issue time up to 60 seconds (inclusive) ahead of `now_seconds`
is accepted; 61 seconds ahead is refused with `Validity`; expiry stays exact and
exclusive with no allowance; snapshots containing a slightly future entry are
accepted.

## ActiveForm

Allowing a bounded future issue time on signed publications.

## Dependencies

None.

## Notes

`PublicationEvent` authentication now accepts
`issued_seconds <= now_seconds.saturating_add(PUBLICATION_CLOCK_SKEW_SECONDS)`
with `PUBLICATION_CLOCK_SKEW_SECONDS = 60`, matching the control envelope skew.
Envelope and source-selection vectors cover issue times 2, 60 and 61 seconds
ahead, alone and in snapshots.

Left unchanged: the relay directory binding, roster and participant roster
`issued_at_unix_ms` checks, which are separately signed relay records verified by
relays and gateways, not the publication envelope; NSD-side admission rules in
`interface.md`; and expiry-only checks in family payloads, which compare no issue
time.
