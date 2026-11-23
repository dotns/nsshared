# 20261123-1545-registration-receipt-exchange Shared registration receipt exchange

- **status**: completed
- **priority**: P1
- **owner**: receipt-exchange/25h5fqte
- **createdAt**: 2026-11-23 15:45

## Description

Implement the shared signed historical receipt exchange for option B, step one. Preserve original proof, Account continuity, and current-authority timing. Prepare the additive 0.25.0 release.

## ActiveForm

Implementing and verifying the shared registration receipt exchange.

## Dependencies

The NSD producer and gateway switch follow the shared contract release.

## Notes

See the matching plan for the protocol and acceptance scope.

- complete: The signed vector regressions reproduced the missing exchange on 0.24.0 and passed with the new codec on pdev. Release metadata is prepared for 0.25.0.

- Contract review: Preserve the registered kind and public machine ID, expose
  current conditions only through authenticated fresh evidence, and validate
  lost-response recovery with staged inputs and retained predecessor floors.
