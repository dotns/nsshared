# 20261115-0338-public-ingress-usage-contract Public ingress usage contract

- **status**: completed
- **createdAt**: 2026-11-15 03:38
- **approvedAt**: 2026-11-15 03:38
- **relatedTask**: 20261115-0338-public-ingress-usage-contract

## Context

Main 053476c has two usage profiles (kinds 0/1), private-client rows and an
unchanged 13-field public route. SourceBinding already identifies exact source
lifetimes; publication delivery and validity are separate. No public billing
binding exists. The open Snapshot v2 change is independent.

## Proposal

Add kind 2 and l8-public-ingress-v1, a ten-field clientless row and six-field
quantity, exact retained binding joins and a canonical immutable aggregation key.
Add family-7 public-ingress-billing complete sets with source/resource/route,
Network/Organization payer and nonzero billing incarnation; reuse source-signed
publication validation. Hash complete canonical route facts and source lifetime
under ns.usage.public-ingress-route.v1. Add explicit capability and catalogue
qualification. Keep all existing fixtures byte-identical.

## Risks

New exhaustive enum variants require a coordinated source update and a 0.x minor.
Old peers must reject new messages; neither a build observation nor a missing
binding permits unbilled fallback. History authentication, persistence, activation,
terminal fencing and receipt transactions remain consumer responsibilities.

## Scope

Pure shared Rust contracts, Python producers, vectors, executable tests and
specification/tracking/version metadata. No production emission or rollout.

## Alternatives

Appending fields to public-edge or manufacturing a private client/grant would
change old encodings or payer meaning and is excluded.

## Annotations

Owner-approved implementation request supplies approval for this Full-tier task.

## Compatibility review

The independent open Snapshot v2 branch at 1a8349ef10a207303e5ae6f5ad908b19b20b7a36
prepares 0.15.0-rc.0. Actual shared changed files are Cargo.toml, Cargo.lock and
docs/changelog.md. Reconcile release metadata/order when combining them. Snapshot
codecs and their existing fixture files are untouched by public billing; full
ServiceRef and source/route facts keep the features independent.

RetentionSeal uses kind 2 in its separate confidential-session eight-field
contract; public UsageReport kind 2 uses the twelve-field report contract. Exact
arity and separate operations prevent reinterpretation, proven by cross-decoder
rejection tests. The unchanged baseline refuses new report/answer/catalogue/seal
profiles and returns UnknownKind for the signed billing publication.
