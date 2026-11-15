#!/usr/bin/env python3
"""Check library APIs against the previous reachable stable release."""

import dataclasses
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]


@dataclasses.dataclass(frozen=True)
class Version:
    text: str
    core: tuple[int, int, int]
    prerelease: bool

    @classmethod
    def parse(cls, text, source):
        number = r"(0|[1-9][0-9]*)"
        match = re.fullmatch(
            rf"{number}\.{number}\.{number}(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
            r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", text or "") if isinstance(text, str) else None
        if not match:
            raise ValueError(f"{source}: missing or invalid version {text!r}")
        pre = match[4]
        if pre and any(p.isdigit() and len(p) > 1 and p.startswith("0") for p in pre.split(".")):
            raise ValueError(f"{source}: invalid prerelease version {text!r}")
        return cls(text, tuple(int(match[i]) for i in (1, 2, 3)), bool(pre))

    def allows_breaking_from(self, baseline):
        major, minor, _ = self.core
        old_major, old_minor, _ = baseline.core
        return major > old_major or (major == old_major == 0 and minor > old_minor)

    def next_breaking(self):
        major, minor, _ = self.core
        return f"{major + 1}.0.0" if major else f"0.{minor + 1}.0"


def workspace_version(root):
    manifest = pathlib.Path(root) / "Cargo.toml"
    data = tomllib.loads(manifest.read_text())
    return Version.parse(data.get("workspace", {}).get("package", {}).get("version"), manifest)


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()


def select_baseline(root, candidate):
    """Highest stable ancestor before this release; never compare RCs to RCs.

    A stable tag on HEAD itself is the release under test. An equal-version tag
    on an older commit remains a baseline, so forgetting a bump cannot hide a
    breaking change. Pre-release candidates exclude their own stable line.
    """
    if git(root, "rev-parse", "--is-shallow-repository") == "true":
        raise ValueError("semver requires full history and release tags; fetch them before checking")
    head = git(root, "rev-parse", "HEAD")
    releases = []
    for tag in git(root, "tag", "--merged", "HEAD", "--list", "v*").splitlines():
        if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag):
            continue
        version = Version.parse(tag[1:], f"tag {tag}")
        if version.core > candidate.core:
            raise ValueError(f"candidate {candidate.text} is older than reachable stable release {tag}")
        if version.core == candidate.core:
            if candidate.prerelease or git(root, "rev-parse", f"{tag}^{{commit}}") == head:
                continue
        releases.append((version.core, tag))
    return max(releases)[1] if releases else None


def main():
    candidate = workspace_version(ROOT)
    baseline = select_baseline(ROOT, candidate)
    if baseline is None:
        print("warning: semver: no previous stable release tag; skipped", file=sys.stderr)
        return 0
    print(f"semver: candidate {candidate.text}; stable baseline {baseline}", file=sys.stderr, flush=True)
    for manifest in sorted(ROOT.glob("crates/*/Cargo.toml")):
        package = tomllib.loads(manifest.read_text())["package"]["name"]
        if package in ("nsshared-proto", "nsshared-service-control"):
            command = [sys.executable, "-B", str(ROOT / "scripts/api_surface.py"),
                       "check", package, "--baseline", baseline]
        else:
            exists = subprocess.run(["git", "cat-file", "-e", f"{baseline}:{manifest.relative_to(ROOT)}"],
                                    cwd=ROOT, capture_output=True)
            if exists.returncode:
                # Resolve errors are fatal; only a genuinely absent crate is new.
                tree = git(ROOT, "ls-tree", "--name-only", baseline, str(manifest.relative_to(ROOT)))
                if tree:
                    raise ValueError(f"cannot read {manifest} at {baseline}")
                print(f"semver: {package} has no release at {baseline}; skipped", file=sys.stderr)
                continue
            command = ["cargo", "semver-checks", "--package", package,
                       "--baseline-rev", baseline, "--default-features"]
        subprocess.run(command, cwd=ROOT, check=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"error: semver: {error}", file=sys.stderr)
        sys.exit(1)
