#!/usr/bin/env python3
"""Publish this package to GitHub as a single commit via the REST API.

Uses the local custom.github-classic connector helper for authentication;
the credential itself never appears in this script, its arguments, or logs.

Usage:
  python3 scripts/publish_github.py OWNER REPO "commit message"
"""

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HELPER = (
    Path.home()
    / "workspace/custom-connectors/custom.github-classic/bin/github.py"
)
ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"node_modules", "__pycache__", ".pytest_cache", ".venv", ".git"}
SKIP_SUFFIXES = {".pyc"}


def call(method, path, body=None):
    args = ["python3", str(HELPER), "call", method, path]
    tmp = None
    if body is not None:
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(body, tmp)
        tmp.close()
        args.append(tmp.name)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    finally:
        if tmp is not None:
            Path(tmp.name).unlink(missing_ok=True)
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise SystemExit(f"GitHub helper returned non-JSON for {method} {path}")
    return result["status"], result.get("data")


def package_files():
    files = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix in SKIP_SUFFIXES:
            continue
        files.append(rel)
    return files


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    owner, repo, message = argv[1], argv[2], argv[3]
    base = f"/repos/{owner}/{repo}"

    status, ref = call("GET", f"{base}/git/ref/heads/main")
    parent_sha = None
    base_tree = None
    if status == 200:
        parent_sha = ref["object"]["sha"]
        status, commit = call("GET", f"{base}/git/commits/{parent_sha}")
        if status != 200:
            raise SystemExit(f"could not read parent commit: {status}")
        base_tree = commit["tree"]["sha"]
    elif status != 404 and status != 409:
        raise SystemExit(f"could not read main ref: {status} {ref}")

    if parent_sha is None:
        # The Git data API refuses blob creation in an empty repository, so
        # initialize main through the contents API first.
        readme = (ROOT / "README.md").read_bytes()
        status, result = call(
            "PUT",
            f"{base}/contents/README.md",
            {
                "message": message,
                "content": base64.b64encode(readme).decode("ascii"),
                "branch": "main",
            },
        )
        if status not in (200, 201):
            raise SystemExit(f"repository init failed: {status} {result}")
        parent_sha = result["commit"]["sha"]
        status, commit = call("GET", f"{base}/git/commits/{parent_sha}")
        if status != 200:
            raise SystemExit(f"could not read init commit: {status}")
        base_tree = commit["tree"]["sha"]
        print("initialized empty repository with README.md")

    tree_entries = []
    for rel in package_files():
        content = (ROOT / rel).read_bytes()
        status, blob = call(
            "POST",
            f"{base}/git/blobs",
            {
                "content": base64.b64encode(content).decode("ascii"),
                "encoding": "base64",
            },
        )
        if status != 201:
            raise SystemExit(f"blob failed for {rel}: {status} {blob}")
        tree_entries.append(
            {
                "path": rel.as_posix(),
                "mode": "100644",
                "type": "blob",
                "sha": blob["sha"],
            }
        )
        print(f"blob {rel}")

    tree_body = {"tree": tree_entries}
    if base_tree:
        tree_body["base_tree"] = base_tree
    status, tree = call("POST", f"{base}/git/trees", tree_body)
    if status != 201:
        raise SystemExit(f"tree failed: {status} {tree}")

    commit_body = {"message": message, "tree": tree["sha"]}
    if parent_sha:
        commit_body["parents"] = [parent_sha]
    status, commit = call("POST", f"{base}/git/commits", commit_body)
    if status != 201:
        raise SystemExit(f"commit failed: {status} {commit}")

    if parent_sha:
        status, result = call(
            "PATCH",
            f"{base}/git/refs/heads/main",
            {"sha": commit["sha"], "force": False},
        )
    else:
        status, result = call(
            "POST",
            f"{base}/git/refs",
            {"ref": "refs/heads/main", "sha": commit["sha"]},
        )
    if status not in (200, 201):
        raise SystemExit(f"ref update failed: {status} {result}")

    print(
        json.dumps(
            {
                "repo": f"https://github.com/{owner}/{repo}",
                "commit": commit["sha"],
                "files": len(tree_entries),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
