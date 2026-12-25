#!/usr/bin/env python3
"""Find the Helm install commands of CNCF projects and write a GitHub Actions matrix for pqc-scan.

For every repository in cncf-projects.yaml the script fetches only the documentation files
(README*, INSTALL*, docs/, charts/*/README.md, ...) with a sparse, blob-less clone, looks for
`helm repo add` and `helm install` / `helm upgrade --install` commands, picks the most plausible
one for the project and rebuilds it into a fixed, safe shape:

    helm repo add <name> <url>
    helm install <release> <chart> [--version V] --namespace <ns> --create-namespace [--set ...] --wait --timeout 10m

Nothing found in a README is ever copied verbatim into the matrix: commands are tokenised, only known
flags are kept, and anything with shell syntax, placeholders or local files goes to the review list.

Outputs:
  --out-matrix   {"include": [{"project", "namespaces", "install", "repo", "status"}]}   for `fromJSON`;
                 status is the project's maturity level (graduated, incubating, sandbox)
  --out-report   one record per project with status, source file and line, and the reason when skipped

Needs: git, python3, PyYAML. Optional: helm (only to pin OCI chart versions with --pin).

python3 util/discover-helm-installs.py \
  --projects util/data/cncf-projects.yaml \
  --overrides util/pqc-overrides.yaml \
  --pin \
  --out-matrix util/data/pqc-matrix.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import yaml

TEXT_EXT = ("md", "mdx", "markdown", "rst", "adoc", "txt")
DOC_DIRS = ("docs", "doc", "documentation", "Documentation", "Docs", "website", "site", "content", "charts", "chart",
            "helm", "deploy", "deployment", "deployments", "install", "installation", "manifests")
FALLBACK_REPOS = ("helm-charts", "charts", "helm", "helm-chart", "k8s", "docs", "website")
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 4000

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CHART_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#@%+=-]+$")
OCI_RE = re.compile(r"^oci://[A-Za-z0-9._~:/@-]+$")
SET_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]/\\,=:+@ ]+$")
VERSION_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
HELM_CMD_RE = re.compile(r"\bhelm\s+(?:repo\s+add|install|upgrade)\b[^`\n]*")
PLACEHOLDER_RE = re.compile(
    r"<[^>]*>|\$\{?[A-Za-z_]|\[[A-Z_ -]+\]|\byour[-_ ]|\bmy[-_]?(?:release|values|chart|repo)\b"
    r"|\bx\.y\.z\b|\bxxx+\b|\.\.\.|…|\bREPLACE|\bCHANGEME|\bexample\.(?:com|org)\b|\bTODO\b",
    re.IGNORECASE,
)
SHELL_META_RE = re.compile(r"[;|&`<>]|\$\(")

# Flags of `helm install` / `helm upgrade` and whether they take a value.
VALUE_FLAGS = {
    "--namespace", "-n", "--version", "--set", "--set-string", "--set-json", "--set-file", "--set-literal",
    "--values", "-f", "--timeout", "--repo", "--kube-context", "--kubeconfig", "--name-template",
    "--description", "--username", "--password", "--ca-file", "--cert-file", "--key-file", "--keyring",
    "--post-renderer", "--output", "-o", "--history-max", "--labels", "-l", "--kube-apiserver",
    "--kube-token", "--kube-as-user", "--kube-as-group", "--registry-config", "--repository-config",
    "--repository-cache", "--burst-limit", "--qps",
}
BOOL_FLAGS = {
    "--create-namespace", "--wait", "--wait-for-jobs", "--atomic", "--rollback-on-failure", "--install", "-i",
    "--generate-name", "-g", "--devel", "--debug", "--dependency-update", "--skip-crds", "--no-hooks",
    "--replace", "--force", "--reuse-values", "--reset-values", "--cleanup-on-fail", "--render-subchart-notes",
    "--disable-openapi-validation", "--insecure-skip-tls-verify", "--plain-http", "--pass-credentials",
    "--verify", "--enable-dns", "--take-ownership", "--hide-notes", "--hide-secret", "--dry-run",
    "--reset-then-reuse-values", "--skip-schema-validation",
}
# Flags that are carried over into the generated command.
KEEP_VALUE_FLAGS = {"--set", "--set-string", "--set-json", "--version", "--repo"}
KEEP_BOOL_FLAGS = {"--devel", "--skip-crds"}


def slug(text: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", text.lower())).strip("-")


@dataclass
class RepoAdd:
    name: str
    url: str
    file: str
    line: int


@dataclass
class Install:
    release: str | None
    chart: str
    namespace: str | None
    flags: list[str]
    file: str
    line: int
    raw: str
    problems: list[str] = field(default_factory=list)
    repo_url: str | None = None  # from --repo


@dataclass
class Result:
    project: str
    repo: str
    status: str  # found | review | none | error | override | skipped
    reason: str = ""
    namespaces: str = ""
    install: str = ""
    source: str = ""
    chart: str = ""
    pinned: str = ""
    scanned_repo: str = ""
    extra: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- fetching

def run(cmd: list[str], cwd: str | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    return subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, capture_output=True, text=True)


def fetch_docs(owner: str, repo: str, workdir: Path, base_url: str, timeout: int) -> Path | None:
    """Sparse, blob-less, shallow clone with only documentation files checked out."""
    dest = workdir / f"{owner}__{repo}"
    shutil.rmtree(dest, ignore_errors=True)
    url = f"{base_url.rstrip('/')}/{owner}/{repo}"
    clone = run(["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--no-checkout", url, str(dest)],
                timeout=timeout)
    if clone.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        return None
    patterns = ["/README*", "/INSTALL*", "/readme*", "/install*.md", "/Readme*"]
    for d in DOC_DIRS:
        for ext in TEXT_EXT:
            patterns.append(f"/{d}/**/*.{ext}")
            patterns.append(f"/{d}/*.{ext}")
    run(["git", "sparse-checkout", "set", "--no-cone", *patterns], cwd=str(dest))
    checkout = run(["git", "checkout", "--quiet"], cwd=str(dest), timeout=timeout)
    if checkout.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        return None
    return dest


def doc_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*"):
        if ".git" in path.parts or not path.is_file() or path.is_symlink():
            continue
        name = path.name.lower()
        if not (name.rsplit(".", 1)[-1] in TEXT_EXT or name.startswith(("readme", "install"))):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    files.sort(key=lambda p: (file_rank(p.relative_to(root).as_posix()), len(p.parts), p.as_posix()))
    return files[:MAX_FILES]


def file_rank(rel: str) -> int:
    """Lower is better: where a project most likely documents its own install."""
    low = rel.lower()
    parts = low.split("/")
    name = parts[-1]
    if len(parts) == 1 and name.startswith("readme"):
        return 0
    if len(parts) == 1 and name.startswith("install"):
        return 1
    if parts[0] in ("charts", "chart", "helm") and name.startswith("readme"):
        return 2
    if re.search(r"install|getting[-_]?started|quick[-_]?start|setup|deploy", low):
        return 3
    if re.search(r"/(blog|blogs|news|release[-_]?notes|changelog|adopters|proposals?|design|rfcs?|archive[sd]?)/", "/" + low):
        return 8
    if re.search(r"/(i18n|zh|zh-cn|ja|ko|es|fr|de|pt|pt-br|ru|it|hi|bn|vi|uk|id|tr)/", "/" + low):
        return 7
    if re.search(r"/v?\d+\.\d+(\.\d+)?(\.x)?/|versioned_docs", "/" + low):
        return 6
    return 4


# --------------------------------------------------------------------------- parsing

def logical_lines(text: str):
    """Yield (line_number, text) with backslash continuations joined."""
    buf, start = "", 0
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.rstrip()
        if not buf:
            start = number
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        yield start, buf + stripped
        buf = ""
    if buf:
        yield start, buf


def split_flags(tokens: list[str]):
    """Split helm arguments into positionals and (flag, value) pairs. Returns None on anything unexpected."""
    positionals, flags, unknown = [], [], []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            return None
        if tok.startswith("-") and len(tok) > 1:
            name, eq, value = tok.partition("=")
            if name in VALUE_FLAGS:
                if not eq:
                    i += 1
                    if i >= len(tokens):
                        return None
                    value = tokens[i]
                flags.append((name, value))
            elif name in BOOL_FLAGS:
                flags.append((name, None))
            else:
                unknown.append(name)
                flags.append((name, value if eq else None))
        else:
            positionals.append(tok)
        i += 1
    return positionals, flags, unknown


def parse_helm(raw: str, rel: str, line: int):
    """Turn one `helm ...` command into a RepoAdd or an Install, or None when it is not usable at all."""
    raw = raw.strip().rstrip("`").strip()
    if SHELL_META_RE.search(re.sub(r"<[^>\s]*>", "", raw)):
        # keep the part before a pipe / && / ; only if what precedes is a whole command
        raw = re.split(r"\s*(?:&&|\|\||[;|&])\s*", raw)[0]
    try:
        tokens = shlex.split(raw, comments=True, posix=True)
    except ValueError:
        return None
    if len(tokens) < 3 or tokens[0] != "helm":
        return None

    if tokens[1:3] == ["repo", "add"]:
        split = split_flags(tokens[3:])
        if not split or len(split[0]) != 2:
            return None
        name, url = split[0]
        if not NAME_RE.match(name) or not URL_RE.match(url) or PLACEHOLDER_RE.search(url):
            return None
        return RepoAdd(name, url.rstrip("/"), rel, line)

    if tokens[1] not in ("install", "upgrade"):
        return None
    split = split_flags(tokens[2:])
    if not split:
        return None
    positionals, flags, unknown = split
    flag_names = {name for name, _ in flags}
    if tokens[1] == "upgrade" and not flag_names & {"--install", "-i"}:
        return None
    if "--dry-run" in flag_names:
        return None
    generate = bool(flag_names & {"--generate-name", "-g"})
    if generate and len(positionals) == 1:
        release, chart = None, positionals[0]
    elif len(positionals) == 2:
        release, chart = positionals
    else:
        return None

    inst = Install(release, chart, None, [], rel, line, raw)
    if unknown:
        inst.problems.append("unknown flag " + ", ".join(sorted(set(unknown))))
    if release is not None and (not NAME_RE.match(release) or PLACEHOLDER_RE.search(release)):
        inst.release = None  # a placeholder such as my-release or [RELEASE_NAME]: the project's name is used
    if not (CHART_REF_RE.match(chart) or OCI_RE.match(chart) or (URL_RE.match(chart) and chart.endswith(".tgz"))):
        inst.problems.append("chart is a local path or not a chart reference")
    elif PLACEHOLDER_RE.search(chart):
        inst.problems.append("placeholder in chart reference")

    for name, value in flags:
        if name in ("--namespace", "-n"):
            if value and NAME_RE.match(value) and not PLACEHOLDER_RE.search(value):
                inst.namespace = value.lower()
            else:
                inst.problems.append("placeholder namespace")
        elif name in ("--values", "-f", "--set-file"):
            inst.problems.append(f"needs a local file ({name} {value})")
        elif name == "--repo":
            if value and URL_RE.match(value) and not PLACEHOLDER_RE.search(value):
                inst.repo_url = value.rstrip("/")
            else:
                inst.problems.append("placeholder in --repo")
        elif name == "--version":
            if value and VERSION_RE.match(value) and not re.search(r"latest|nightly|snapshot|^v?0\.0\.0", value, re.I):
                inst.flags += ["--version", value]
            # a placeholder version is dropped, the chart default (or --pin) applies
        elif name in KEEP_VALUE_FLAGS:
            if value is None or not SET_RE.match(value) or PLACEHOLDER_RE.search(value):
                inst.problems.append(f"placeholder or unsafe value in {name}")
            else:
                inst.flags += [name, value]
        elif name in KEEP_BOOL_FLAGS:
            inst.flags.append(name)
        elif name in ("--username", "--password", "--ca-file", "--cert-file", "--key-file"):
            inst.problems.append(f"needs credentials ({name})")
    return inst


def scan_tree(root: Path):
    repo_adds: list[RepoAdd] = []
    installs: list[Install] = []
    for path in doc_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "helm" not in text:
            continue
        for number, line in logical_lines(text):
            if "helm" not in line:
                continue
            for match in HELM_CMD_RE.finditer(line):
                parsed = parse_helm(match.group(0), rel, number)
                if isinstance(parsed, RepoAdd):
                    repo_adds.append(parsed)
                elif isinstance(parsed, Install):
                    installs.append(parsed)
    return repo_adds, installs


# --------------------------------------------------------------------------- choosing

def relevance_words(entry: dict) -> set[str]:
    words = set()
    for key in ("name", "repo", "owner"):
        s = slug(str(entry.get(key, "")))
        if len(s) >= 3:
            words.add(s)
            words.add(s.replace("-", ""))
            words.update(w for w in s.split("-") if len(w) >= 4)
    return words - {"project", "operator", "controller", "kubernetes", "cloud", "native", "charts", "helm", "core",
                    "server", "community", "docs", "website", "open", "source"}


def choose(entry: dict, repo_adds: list[RepoAdd], installs: list[Install], scanned: str):
    """Pick the best install for the project. Returns (install, repo_add, score) candidates sorted, best first."""
    words = relevance_words(entry)
    scanned_owner = scanned.split("/")[0].lower()
    candidates = []
    for inst in installs:
        problems = list(inst.problems)
        repo_add = None
        if CHART_REF_RE.match(inst.chart) and not inst.repo_url:
            alias = inst.chart.split("/")[0]
            matches = [r for r in repo_adds if r.name == alias]
            if matches:
                matches.sort(key=lambda r: (r.file != inst.file, abs(r.line - inst.line) if r.file == inst.file else 0,
                                            file_rank(r.file)))
                repo_add = matches[0]
            elif not any("local path" in p for p in problems):
                problems.append(f"no `helm repo add {alias}` found")
        haystack = " ".join(filter(None, [inst.chart, inst.release or "", inst.repo_url or "",
                                           repo_add.url if repo_add else ""])).lower()
        hay_compact = re.sub(r"[^a-z0-9]+", "", haystack)
        relevant = any(w in haystack or w in hay_compact for w in words)
        own_org = scanned_owner in haystack
        score = file_rank(inst.file) * 10
        score += 0 if relevant else (15 if own_org else 60)
        score += 100 * len(problems)
        score += 3 * sum(1 for f in inst.flags if f.startswith("--set"))
        base = slug(inst.chart.rstrip("/").split("/")[-1])
        if base == slug(entry["repo"]):
            score -= 8
        elif base == slug(entry["name"]) or base == slug(entry["owner"]):
            score -= 5
        if re.search(r"(^|-)crds?(-|$)", base):
            score += 25
        if re.search(r"demo|example|guestbook|podinfo|sample|test", (inst.release or "") + " " + base):
            score += 40
        score += min(inst.line, 2000) / 1000
        candidates.append((score, relevant or own_org, problems, inst, repo_add))
    candidates.sort(key=lambda c: c[0])
    return candidates


def build_install(entry: dict, inst: Install, repo_add: RepoAdd | None, version: str | None):
    project = slug(entry["name"])
    namespace = inst.namespace or project
    release = inst.release or project
    lines = []
    chart = inst.chart
    if repo_add:
        lines.append(shlex.join(["helm", "repo", "add", repo_add.name, repo_add.url]))
    cmd = ["helm", "install", release, chart]
    flags = list(inst.flags)
    if inst.repo_url:
        flags += ["--repo", inst.repo_url]
    if version:
        cleaned, skip = [], False
        for i, f in enumerate(flags):
            if skip:
                skip = False
                continue
            if f == "--version":
                skip = True
                continue
            cleaned.append(f)
        flags = cleaned + ["--version", version]
    cmd += flags + ["--namespace", namespace, "--create-namespace", "--wait", "--timeout", "10m"]
    lines.append(shlex.join(cmd))
    return namespace, "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- version pinning

def semver_key(version: str):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(.*)$", version)
    if not m:
        return None
    return (int(m[1]), int(m[2]), int(m[3]), m[4] == "", m[4])


def latest_from_index(index: dict, chart: str) -> str | None:
    versions = [e.get("version", "") for e in (index.get("entries") or {}).get(chart, [])
                if not e.get("deprecated")]
    stable = [(semver_key(v), v) for v in versions if semver_key(v) and semver_key(v)[3]]
    if not stable:
        return None
    return max(stable)[1]


_index_cache: dict[str, dict | None] = {}


def pin_version(inst: Install, repo_add: RepoAdd | None, timeout: int = 30) -> str | None:
    """Latest stable chart version, or None when it cannot be determined."""
    chart = inst.chart
    if OCI_RE.match(chart):
        if not shutil.which("helm"):
            return None
        shown = run(["helm", "show", "chart", chart], timeout=120)
        if shown.returncode != 0:
            return None
        try:
            version = str(yaml.safe_load(shown.stdout).get("version", ""))
        except Exception:
            return None
        return version if VERSION_RE.match(version) else None
    base = inst.repo_url or (repo_add.url if repo_add else None)
    if not base or not CHART_REF_RE.match(chart) and not inst.repo_url:
        return None
    name = chart.split("/")[-1]
    if base not in _index_cache:
        try:
            req = urllib.request.Request(base + "/index.yaml", headers={"User-Agent": "pqc-discover"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                _index_cache[base] = yaml.load(resp.read(20_000_000), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        except Exception:
            _index_cache[base] = None
    index = _index_cache[base]
    return latest_from_index(index, name) if index else None


# --------------------------------------------------------------------------- per project

def process(entry: dict, args, workdir: Path) -> Result:
    owner, repo = entry["owner"], entry["repo"]
    full = f"{owner}/{repo}"
    project = slug(entry["name"])
    result = Result(project=project, repo=full, status="none",
                    extra={k: entry.get(k, "") for k in ("name", "project_status", "category")})

    names = list(FALLBACK_REPOS)
    for base in dict.fromkeys([repo.lower(), project]):
        names += [f"{base}-helm", f"{base}-helm-charts", f"{base}-helm-chart", f"{base}-charts", f"{base}-docs",
                  f"{base}-website", f"{base}-operator"]
    to_try = [(owner, repo)] + [(owner, r) for r in dict.fromkeys(names) if r.lower() != repo.lower()]
    best_review = None
    fetched_main = False
    for index, (o, r) in enumerate(to_try):
        if index > 0 and args.no_fallback:
            break
        root = None
        try:
            root = fetch_docs(o, r, workdir, args.base_url, args.clone_timeout)
            if root is None:
                if index == 0:
                    result.status, result.reason = "error", "could not clone the repository"
                continue
            if index == 0:
                fetched_main = True
            repo_adds, installs = scan_tree(root)
        except subprocess.TimeoutExpired:
            if index == 0:
                result.status, result.reason = "error", "clone timed out"
            continue
        finally:
            if root is not None:
                shutil.rmtree(root, ignore_errors=True)

        candidates = choose(entry, repo_adds, installs, f"{o}/{r}")
        for score, relevant, problems, inst, repo_add in candidates:
            source = f"{o}/{r}:{inst.file}#L{inst.line}"
            if problems or not relevant:
                if best_review is None:
                    why = "; ".join(problems) if problems else "chart does not look like the project's own"
                    best_review = (why, source, inst.raw)
                continue
            version = None
            if args.pin:
                version = pin_version(inst, repo_add)
            namespace, install = build_install(entry, inst, repo_add, version)
            result.status = "found"
            result.reason = ""
            result.namespaces, result.install = namespace, install
            result.source, result.chart, result.scanned_repo = source, inst.chart, f"{o}/{r}"
            pinned = version or next((inst.flags[i + 1] for i, f in enumerate(inst.flags) if f == "--version"), "")
            result.pinned = pinned
            if namespace in ("kube-system", "default", "kube-public"):
                result.extra["note"] = f"installs into {namespace}: the scan will count the cluster's own pods there as the project's"
            return result

    if best_review:
        result.status = "review"
        result.reason, result.source = best_review[0], best_review[1]
        result.extra["raw"] = best_review[2]
    elif fetched_main:
        result.status, result.reason = "none", "no helm install command in README, INSTALL or docs"
    return result


def load_overrides(path: str | None) -> dict:
    if not path or not os.path.exists(path):
        return {}
    data = yaml.safe_load(open(path, encoding="utf-8")) or {}
    return {str(k).lower(): v for k, v in (data.get("projects") or {}).items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--projects", default="util/data/cncf-projects.yaml", help="project list (repositories: [{owner, repo, name}])")
    ap.add_argument("--overrides", default=None, help="YAML with hand-written entries, keyed by owner/repo (see README)")
    ap.add_argument("--out-matrix", default="pqc-matrix.json")
    ap.add_argument("--out-report", default="pqc-discovery-report.json")
    ap.add_argument("--only", default="", help="comma separated owner/repo or project names to process")
    ap.add_argument("--status", default="", help="comma separated project_status values to include (graduated,incubating,sandbox)")
    ap.add_argument("--pin", action="store_true", help="resolve the latest stable chart version and add --version")
    ap.add_argument("--require-pin", action="store_true", help="with --pin: move entries without a resolved version to review")
    ap.add_argument("--no-fallback", action="store_true", help="do not look in <owner>/helm-charts, <owner>/charts, <owner>/helm")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--clone-timeout", type=int, default=300)
    ap.add_argument("--base-url", default="https://github.com")
    args = ap.parse_args()

    entries = (yaml.safe_load(open(args.projects, encoding="utf-8")) or {}).get("repositories") or []
    if args.status:
        wanted = {s.strip() for s in args.status.split(",")}
        entries = [e for e in entries if e.get("project_status") in wanted]
    if args.only:
        only = {s.strip().lower() for s in args.only.split(",")}
        entries = [e for e in entries if f"{e['owner']}/{e['repo']}".lower() in only or slug(e["name"]) in only]
    for e in entries:
        for key in ("owner", "repo"):
            if not NAME_RE.match(str(e.get(key, ""))):
                print(f"bad {key} in project list: {e!r}", file=sys.stderr)
                return 2

    overrides = load_overrides(args.overrides)
    results: list[Result] = []
    todo = []
    for e in entries:
        full = f"{e['owner']}/{e['repo']}"
        ov = overrides.get(full.lower())
        if ov is None:
            todo.append(e)
            continue
        res = Result(project=slug(ov.get("project") or e["name"]), repo=full, status="override",
                     extra={k: e.get(k, "") for k in ("name", "project_status", "category")})
        if ov.get("skip"):
            res.status, res.reason = "skipped", str(ov.get("reason", "skipped in overrides"))
        else:
            res.namespaces = str(ov.get("namespaces", res.project))
            res.install = str(ov["install"])
            res.source = args.overrides
            for key in ("exercise", "observe-seconds", "ready-timeout"):
                if key in ov:
                    res.extra[key] = str(ov[key])
        results.append(res)

    workdir = Path(tempfile.mkdtemp(prefix="pqc-discover-"))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futures = {pool.submit(process, e, args, workdir): e for e in todo}
            for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
                e = futures[future]
                try:
                    res = future.result()
                except Exception as exc:  # one project must not stop the run
                    res = Result(project=slug(e["name"]), repo=f"{e['owner']}/{e['repo']}", status="error", reason=repr(exc))
                if args.pin and args.require_pin and res.status == "found" and not res.pinned:
                    res.status, res.reason = "review", "chart version could not be resolved"
                results.append(res)
                print(f"[{done}/{len(todo)}] {res.status:8} {res.repo}  {res.reason or res.source}", file=sys.stderr)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    results.sort(key=lambda r: r.project)
    seen, include = set(), []
    for r in results:
        if r.status not in ("found", "override"):
            continue
        name = r.project
        if name in seen:
            name = slug(r.repo)
        seen.add(name)
        item = {"project": name, "namespaces": r.namespaces, "install": r.install, "repo": r.repo,
                "status": r.extra.get("project_status", "")}
        for key in ("exercise", "observe-seconds", "ready-timeout"):
            if key in r.extra:
                item[key] = r.extra[key]
        include.append(item)

    Path(args.out_matrix).write_text(json.dumps({"include": include}, indent=2) + "\n", encoding="utf-8")
    Path(args.out_report).write_text(json.dumps([r.__dict__ for r in results], indent=2) + "\n", encoding="utf-8")

    counts: dict[str, int] = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
    print(f"{len(results)} projects. {summary}. Matrix entries: {len(include)}", file=sys.stderr)
    if len(include) > 256:
        print("warning: more than 256 matrix entries, split the matrix across jobs", file=sys.stderr)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(f"### pqc-scan discovery\n\n{len(results)} projects. {summary}.\n\n")
            fh.write("| Project | Status | Chart | Source or reason |\n|---|---|---|---|\n")
            for r in results:
                fh.write(f"| {r.project} | {r.status} | {r.chart} | {(r.source or r.reason).replace('|', '/')} |\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
