# Carried Service successor head

- **status**: completed
- **priority**: P1
- **owner**: service-successor-head
- **createdAt**: 2026-11-22 12:55

## Description

Carry the signed waiting successor head in the `publisher-not-ready` acquire
refusal and define its negotiation, signature coverage, correlation and
consumer ordering rules.

## ActiveForm

Implementing and verifying the carried Service successor head.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD successor production and ns atomic refusal handling

## Notes

The shared contract, vectors, tests and 0.22.0 preparation are in scope.

- RED: the new independent vectors were refused by the existing decoder.
- GREEN: the targeted control and facade suites pass.
