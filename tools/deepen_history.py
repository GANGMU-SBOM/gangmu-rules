#!/usr/bin/env python3
"""Rebuild the function signature of rules that record only a few releases.

Most generated rules were built from their three newest releases. Firmware ships
older ones: Tasmota carries RF24 1.3.3 and RadioLib 6.4.2, which rules recording
only RF24 1.6.x and RadioLib 7.7-7.8 could not identify. This rebuilds each chosen
rule's ``.fnsig`` from up to ``--limit`` releases, none newer than the release the
rule pins (its anchors and sketch are that release's), and rewrites the rule's
``functions`` block (sha256, count, versions) to match. Nothing else in the rule
changes.

    python3 tools/deepen_history.py --max-versions 4 --limit 32 --jobs 4
    python3 tools/deepen_history.py --rule generic/rf24 --rule generic/radiolib

Needs gangmu (for ``gangmu.importers.versions``) and network access to the
upstream repositories. Run ``gangmu rules lint`` afterwards.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

from gangmu.dirprint import DEFAULT_EXCLUDE, DEFAULT_INCLUDE
from gangmu.importers.versions import (build_function_signature, list_tags,
                                       pick_releases, tag_to_version, version_key)

RULES = Path(__file__).resolve().parent.parent / "rules"


def candidates(rules: Path, wanted, max_versions: int):
    for path in sorted(rules.rglob("*.yaml")):
        if path.name == "rulebase.json":
            continue
        data = yaml.safe_load(path.read_text())
        if not isinstance(data, dict) or "id" not in data:
            continue
        functions = (data.get("identity") or {}).get("functions")
        source = (data.get("upstream") or {}).get("source") or {}
        if not functions or source.get("kind") != "git" or not source.get("ref"):
            continue
        if wanted and data["id"] not in wanted:
            continue
        if not wanted and len(functions.get("versions") or []) > max_versions:
            continue
        yield path, data


def releases(url: str, ref: str, limit: int):
    """Up to *limit* releases shaped like *ref*, the newest of them *ref* itself."""
    tags = list_tags(url)
    chosen = pick_releases(tags, limit=10 ** 6, like=ref)
    if ref not in chosen:
        return []
    upto = [t for t in chosen if version_key(t) <= version_key(ref)]
    return upto[-limit:]


def rewrite(path: Path, digest: str, count: int, versions) -> None:
    """Replace the functions block's sha256, count and versions, keeping the rest of
    the file as written."""
    text = path.read_text()
    block = re.search(r"(?m)^  functions:\n((?:    .*\n|    -.*\n)+)", text)
    if not block:
        raise ValueError(f"{path}: no functions block")
    body = block.group(1)
    body = re.sub(r"(?m)^    sha256: .*$", f"    sha256: {digest}", body, count=1)
    body = re.sub(r"(?m)^    count: .*$", f"    count: {count}", body, count=1)
    listed = "    versions:\n" + "".join(f"    - {_quoted(v)}\n" for v in versions)
    body, n = re.subn(r"(?m)^    versions:(?: \[.*\])?\n(?:    - .*\n)*", listed, body, count=1)
    if n != 1:
        raise ValueError(f"{path}: no versions list")
    path.write_text(text[:block.start(1)] + body + text[block.end(1):])


def _quoted(version: str) -> str:
    return f"'{version}'" if re.fullmatch(r"\d+(\.\d+)?", version) else version


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", type=Path, default=RULES)
    ap.add_argument("--rule", action="append", default=[], help="rule id; repeatable")
    ap.add_argument("--max-versions", type=int, default=4,
                    help="without --rule: rebuild rules recording at most this many")
    ap.add_argument("--limit", type=int, default=32, help="releases to cover")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--shard", default="0/1", help="i/n: only every n-th rule, from the i-th")
    args = ap.parse_args()

    shard, shards = (int(x) for x in args.shard.split("/"))
    done = failed = 0
    for n, (path, data) in enumerate(candidates(args.rules, set(args.rule), args.max_versions)):
        if n % shards != shard:
            continue
        rule_id = data["id"]
        identity = data["identity"]
        functions = identity["functions"]
        source = data["upstream"]["source"]
        have = [str(v) for v in functions.get("versions") or []]
        try:
            tags = releases(source["url"], str(source["ref"]), args.limit)
        except Exception as exc:                      # noqa: BLE001
            print(f"FAIL {rule_id}: cannot list tags: {exc}")
            failed += 1
            continue
        if len(tags) <= len(have):
            print(f"skip {rule_id}: {len(tags)} release(s) upstream, {len(have)} recorded")
            continue
        print(f"{rule_id}: {len(have)} -> {len(tags)} releases "
              f"({tag_to_version(tags[0])} .. {tag_to_version(tags[-1])})", flush=True)
        if args.dry_run:
            continue
        sidecar = path.parent / functions["file"]
        subdir = source.get("subdir")
        try:
            report = build_function_signature(
                source["url"], tags,
                include=identity.get("include") or list(DEFAULT_INCLUDE),
                exclude=identity.get("exclude") or list(DEFAULT_EXCLUDE),
                subdir=subdir, label=tag_to_version, jobs=args.jobs)
        except Exception as exc:                      # noqa: BLE001
            print(f"FAIL {rule_id}: {exc}")
            failed += 1
            continue
        if not report.tags or tag_to_version(report.tags[-1]) not in [str(v) for v in have]:
            print(f"FAIL {rule_id}: the pinned release did not build "
                  f"({'; '.join(f'{t}: {w}' for t, w in report.skipped[:3])})")
            failed += 1
            continue
        digest = report.signature.write(sidecar)
        sig = report.signature
        rewrite(path, digest, len(sig.hashes), sig.versions)
        done += 1
    print(f"\n{done} rebuilt, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
