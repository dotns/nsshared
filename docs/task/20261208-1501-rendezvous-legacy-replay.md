# Rendezvous legacy replay

- **status**: completed
- **priority**: P1
- **owner**: rendezvous-replay
- **createdAt**: 2026-12-08 15:01

## Description

Restore durable v1 mailbox histories and enforce current reply budgets on visible replies.

## ActiveForm

Restoring legacy mailbox histories and verifying live reply bounds.

## Dependencies

Reply budget admission.

## Notes

The live admission rule can reject a retained send before replay reaches its acknowledgement.

- complete: Restored historical input replay and verified the seven focused regressions.
