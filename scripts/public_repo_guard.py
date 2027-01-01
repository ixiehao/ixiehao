#!/usr/bin/env python3
"""Inspect Git objects, never unstaged files. Report categories, not matched values."""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

ROOT_MARKDOWN = {"README.md", "AGENTS.md", "LICENSE.md"}
TEXT_LIMIT = 16 * 1024 * 1024
PRIVATE_HOME = re.compile(r"(?i)(?:(?<![\w/])|(?<=file://))(?:/Users/|/home/|[A-Z]:[\\/]Users[\\/])([\w.-]+)")
SYNTHETIC_USERS = {"user", "username", "yourname", "yourusername", "example", "someone", "shared", "test", "tester", "name", "<user>", "web_user"}
TOKENS = {
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "openai-token": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b"),
}
MARKDOWN_LINK = re.compile(r"!?\[[^\]\n]+\]\((?:<([^>\n]+)>|([^\s)]+))(?:\s+['\"][^\n]*?['\"])?\)")
HTML_LINK = re.compile(r"\b(?:href|src)\s*=\s*['\"]([^'\"]+)['\"]", re.I)
FENCED = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".tiff", ".heic", ".ico", ".icns"}


def git(repo, *args, data=None):
    result = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, check=True)
    return result.stdout


def decode(data):
    return data.decode("utf-8", errors="replace")


def entries(repo, ref):
    raw = git(repo, "ls-files", "--stage", "-z") if ref == "index" else git(repo, "ls-tree", "-rz", ref)
    files = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        fields = meta.split()
        if ref == "index":
            mode, oid, stage = fields
            if stage != b"0":
                raise ValueError("unmerged Git index; resolve conflicts first")
        else:
            mode, kind, oid = fields
            if kind != b"blob":
                continue
        if mode != b"160000":
            files[decode(name)] = decode(oid)
    return files


def read_blobs(repo, ids):
    """Read each object exactly once, keeping binary payloads out of memory."""
    with subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc:
        assert proc.stdin is not None and proc.stdout is not None
        for oid in ids:
            proc.stdin.write((oid + "\n").encode()); proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3 or header[1] != b"blob":
                raise ValueError("Git blob unavailable")
            size = int(header[2]); data = proc.stdout.read(min(size, TEXT_LIMIT))
            remaining = size - len(data)
            while remaining:
                chunk = proc.stdout.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("incomplete Git blob")
                remaining -= len(chunk)
            if proc.stdout.read(1) != b"\n":
                raise ValueError("invalid Git blob boundary")
            yield oid, data, size
        proc.stdin.close()
        if proc.wait() != 0:
            raise ValueError("Git object read failed")


def safe_email(value):
    email = value.strip().casefold()
    return email.endswith("@users.noreply.github.com") or email == "noreply@github.com"


def owner_names(owner):
    normalized = re.sub(r"[^a-z0-9]", "", owner.casefold())
    return {normalized, normalized.removeprefix("i")} - {""}


def private_path(path):
    parts = PurePosixPath(path).parts
    lower = [p.casefold() for p in parts]
    name = lower[-1]
    if "__pycache__" in lower or name.endswith((".pyc", ".pyo")):
        return "generated-python-cache"
    if any(p in {".ssh", ".aws", ".gnupg", "xcuserdata", "维护记录", ".local"} for p in lower):
        return "private-directory"
    if name in {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json", ".ds_store"} or name.endswith((".p12", ".pfx", ".keychain", ".keychain-db")):
        return "private-or-generated-file"
    return None


def scan_content(data, owner):
    text = decode(data)
    findings = set()
    for m in PRIVATE_HOME.finditer(text):
        if m[1].casefold() not in SYNTHETIC_USERS and not m[1].casefold().startswith("synthetic-"):
            findings.add("absolute-home-path")
    # A path to the local development workspace is sensitive even if the username is absent.
    if "Codex" + "开发项目" in text:
        findings.add("local-workspace-path")
    for category, pattern in TOKENS.items():
        if pattern.search(text):
            findings.add(category)
    aliases = owner_names(owner)
    for match in re.finditer(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", text):
        email = match[0]
        local = re.sub(r"[^a-z0-9]", "", email.split("@", 1)[0].casefold())
        if any(alias in local for alias in aliases) and not safe_email(email):
            # Public project-domain contact addresses and historical third-party notices
            # can be assessed separately; never print the address itself.
            findings.add("developer-email")
    return findings


def links(text, markdown):
    fence = None
    for line in text.splitlines():
        if markdown:
            marker = FENCED.match(line)
            if marker:
                run = marker[1]
                if fence is None:
                    fence = run
                elif run[0] == fence[0] and len(run) >= len(fence):
                    fence = None
                continue
            if fence:
                continue
            line = re.sub(r"(`+).*?\1", "", line)
            for match in MARKDOWN_LINK.finditer(line):
                yield match[1] or match[2]
        for match in HTML_LINK.finditer(line):
            yield match[1]


def linked_path(link, path, repository, markdown):
    try:
        url = urlsplit(link)
    except ValueError:
        return None
    if url.netloc.casefold() in ("github.com", "www.github.com"):
        prefix = "/" + repository + "/"
        if url.path.casefold().startswith(prefix.casefold()):
            rel = url.path[len(prefix):]
            for start in ("blob/main/", "raw/main/", "tree/main/"):
                if rel.startswith(start):
                    return unquote(rel[len(start):]).rstrip("/")
        return None
    if url.netloc.casefold() == "raw.githubusercontent.com":
        prefix = "/" + repository + "/main/"
        if url.path.casefold().startswith(prefix.casefold()):
            return unquote(url.path[len(prefix):])
    if not markdown or url.scheme or url.netloc or not url.path or url.path.startswith(("/", "~")):
        return None
    dest = unquote(url.path)
    if dest == "url" or any(x in dest for x in ("{", "}", "<", ">", "…")):
        return None
    return posixpath.normpath(posixpath.join(posixpath.dirname(path), dest)).rstrip("/")


def is_doc(path):
    return path.lower().endswith(".md") and ("/" not in path or path.startswith("docs/"))


def inspect(repo, ref, repository, profile=False):
    files = entries(repo, ref)
    issues = set()
    known = set(files)
    for path in files:
        known.update(str(parent) for parent in PurePosixPath(path).parents)
        if "/" not in path and path.lower().endswith(".md") and path not in ROOT_MARKDOWN:
            issues.add(("root-markdown", path))
        issue = private_path(path)
        if issue:
            issues.add((issue, path))
    for required in ("README.md",) if profile else ("README.md", "docs/README.md"):
        if required not in files:
            issues.add(("missing-required-doc", required))
    by_id = {}
    for path, oid in files.items():
        by_id.setdefault(oid, []).append(path)
    text_count = 0
    image_count = 0
    owner = repository.split("/", 1)[0]
    for oid, data, size in read_blobs(repo, by_id):
        paths = by_id[oid]
        binary = b"\0" in data[:8192]
        suffixes = {PurePosixPath(path).suffix.casefold() for path in paths}
        image = bool(suffixes & IMAGE_SUFFIXES)
        if image:
            image_count += 1
        if binary and not image:
            continue
        if not binary:
            text_count += 1
            if size > TEXT_LIMIT:
                issues.update(("oversize-text-review", path) for path in paths)
        # For images, inspect embedded textual metadata; OCR is a separate visual review.
        for category in scan_content(data, owner):
            issues.update((category, path) for path in paths)
        if binary:
            continue
        text = decode(data)
        for path in paths:
            markdown = is_doc(path)
            if not markdown and not (path.startswith("website/") and path.endswith((".html", ".md", ".txt"))):
                continue
            for link in links(text, markdown or path.endswith((".md", ".txt"))):
                target = linked_path(link, path, repository, markdown)
                if target is not None and target not in known:
                    # Do not print URLs/path arguments that could contain private data.
                    issues.add(("missing-repository-link", path))
    return {"reference": ref, "files": len(files), "text_objects": text_count, "image_objects": image_count,
            "issues": [{"category": a, "path": b} for a, b in sorted(issues)]}


def identity_issues(repo):
    issues = []
    for variable in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        value = decode(git(repo, "var", variable))
        match = re.search(r"<([^>]+)>", value)
        if not match or not safe_email(match[1]):
            issues.append({"category": "non-noreply-identity", "path": variable})
    return issues


def check_history(repo, base, head, owner):
    """Inspect newly introduced commits, including blobs added and later removed."""
    args = ["log", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce", head]
    if base and not set(base) == {"0"}:
        args.extend(["^" + base])
    else:
        args.extend(["--not", "--remotes"])
    issues = []
    aliases = owner_names(owner)
    introduced = {}
    for line in decode(git(repo, *args)).splitlines():
        sha, an, ae, cn, ce = line.split("\0")
        for name, email in ((an, ae), (cn, ce)):
            normalized = re.sub(r"[^a-z0-9]", "", name.casefold())
            if normalized in aliases and not safe_email(email):
                issues.append({"category": "non-noreply-commit", "path": sha[:12]})
        changed = git(repo, "diff-tree", "--root", "-m", "-r", "--no-commit-id", "--name-only", "-z", sha)
        if not changed:
            continue
        tree = entries(repo, sha)
        for name in {decode(item) for item in changed.split(b"\0") if item}:
            if name not in tree:
                continue
            issue = private_path(name)
            if issue:
                issues.append({"category": issue + "-in-new-history", "path": sha[:12] + ":" + name})
            introduced.setdefault(tree[name], set()).add((sha[:12], name))
    for oid, data, _ in read_blobs(repo, introduced):
        names = introduced[oid]
        if b"\0" in data[:8192] and not any(PurePosixPath(name).suffix.casefold() in IMAGE_SUFFIXES for _, name in names):
            continue
        for category in scan_content(data, owner):
            for sha, name in names:
                issues.append({"category": category + "-in-new-history", "path": sha + ":" + name})
    return issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--repository", required=True, help="public owner/repository name")
    parser.add_argument("--ref", default="HEAD", help="Git tree reference or index")
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--identity", action="store_true", help="verify effective local author/committer email")
    parser.add_argument("--base", help="previous revision for new developer commit identity checks")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    repo = args.repo.resolve()
    result = inspect(repo, args.ref, args.repository, args.profile)
    if args.identity:
        result["issues"].extend(identity_issues(repo))
    if args.base is not None:
        result["issues"].extend(check_history(repo, args.base, args.ref, args.repository.split("/", 1)[0]))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"Public repository check: {result['files']} files; {result['text_objects']} text objects; {result['image_objects']} images; {len(result['issues'])} issue(s)")
        for issue in result["issues"]:
            print(f"{issue['category']}: {issue['path']}")
    return 1 if result["issues"] else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("Public repository check could not read a required Git object or configuration.", file=sys.stderr)
        raise SystemExit(2)
