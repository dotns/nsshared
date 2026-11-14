# nsshared - task runner
# https://github.com/casey/just

set dotenv-load := false

# Show available recipes
default:
    @just --list

# Fast static checks for daily development (fmt + clippy)
dev-check: fmt-check lint

# Compare against a git ref (default main); global inputs select full QA.
# Scoped checks retain every static check, including vectors and semver.
self-check base="main":
    python3 -B scripts/self_check.py {{quote(base)}}

# Script tests; selection tests use temporary Git repositories and Cargo workspaces.
self-check-tests:
    python3 -B -m unittest discover -s scripts/tests -p 'test_*.py' -v

# Full quality gate
qa: qa-checks qa-tests

# Static checks: formatting, lints, supply chain, spelling, vectors and API compatibility
qa-checks: fmt-check lint deny shear typos vectors-check semver

# Tests: nextest plus the doctests nextest does not run
qa-tests: self-check-tests test doc

check:
    cargo check --workspace --all-targets --locked

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

# The deny-warnings policy lives in [workspace.lints]
lint:
    cargo clippy --workspace --all-targets --locked

test:
    cargo nextest run --workspace --locked

doc:
    cargo test --workspace --doc --locked
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

deny:
    cargo deny --locked check

shear:
    cargo shear --locked --deny-warnings

typos:
    typos --config typos.toml

# Regenerate the spec-derived test vector fixtures
vectors:
    python3 tools/vectors/generate.py

# Check that the committed test vector fixtures match the generator
vectors-check:
    python3 tools/vectors/generate.py --check

# Check that the account migration map matches the code at its base and at HEAD
account-migration-check:
    python3 -B scripts/account_migration.py check

# Compare library APIs with the previous reachable stable release (not an RC).
# Defining crates use cargo-semver-checks; facades follow workspace re-exports.
semver:
    python3 -B scripts/semver.py
