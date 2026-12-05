# 20261205-1031-relay-data-rate Raise the relay per-Node DATA budget

- **status**: completed
- **priority**: P2
- **owner**: 20261205-1031-relay-data-rate
- **createdAt**: 2026-12-05 10:31

## Description

Raise the relay byte budget to 13.5 MiB/s with a 27 MiB burst. Keep at least
5% headroom in the packet budget at 1481 bytes per DATA datagram. Pin the
defaults and verify the byte burst and refill in the mock relay.

## ActiveForm

Updating and verifying the relay per-Node DATA defaults.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- Scope approved on 2026-12-05.

- complete: The byte and packet defaults and mock forwarding test passed after failing on the prior defaults.
