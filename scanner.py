"""Scan MCP client configs on developer machines for risky servers.

Reads the JSON configs that AI coding tools use to launch MCP servers and flags:
hard-coded secrets in env or args, servers fetched at launch without a pinned version
(npx/uvx package@latest), filesystem servers rooted at home or /, plain-http remote servers,
and servers not on the organisation's allow-list. Output is a per-finding list with a
severity and a fix, plus a machine score that a security team can aggregate fleet-wide."""
import json, re

SECRET = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"), "OpenAI-style API key"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}"), "GitHub token"),
    (re.compile(r"\bxox[bpa]-[A-Za-z0-9\-]{10,}"), "Slack token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
]
SEV = {"critical": 40, "high": 20, "medium": 8, "low": 3}


def _pkg(args):
    for a in args:
        if not a.startswith("-"):
            return a
    return None


def scan_server(name, cfg, allow):
    f = []
    add = lambda sev, what, fix: f.append({"server": name, "severity": sev, "issue": what, "fix": fix})
    blob = json.dumps(cfg)
    for rx, kind in SECRET:
        if rx.search(blob):
            add("critical", f"hard-coded {kind} in config", "move it to the OS keychain or a secrets manager and reference it by name")
    for k, v in cfg.get("env", {}).items():
        if re.search(r"(KEY|TOKEN|SECRET|PASSWORD)", k) and v and not v.startswith("${") and not any(rx.search(v) for rx, _ in SECRET):
            add("high", f"literal value in {k}", "use ${VAR} expansion instead of a literal")
    cmd, args = cfg.get("command", ""), cfg.get("args", [])
    if cmd in ("npx", "uvx", "bunx", "pnpx"):
        pkg = _pkg(args)
        if pkg and (pkg.endswith("@latest") or not re.search(r"@\d", pkg.lstrip("@"))):
            add("high", f"unpinned package {pkg} fetched at every launch", "pin an exact version, e.g. name@1.4.2")
    if "server-filesystem" in blob:
        roots = [a for a in args if a.startswith("/") or a.startswith("~")]
        if any(r in ("/", "~", "~/") or re.fullmatch(r"/(Users|home)/[^/]+/?", r) for r in roots):
            add("high", f"filesystem server can read the whole home or root ({', '.join(roots)})", "limit it to the project folder")
    url = cfg.get("url", "")
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", url):
        add("medium", f"remote server over plain http ({url})", "use https")
    ident = _pkg(args) or url or cmd
    base = re.sub(r"@[^@/]*$", "", ident) if ident else ident
    if allow is not None and base not in allow:
        add("low", f"{base} is not on the approved list", "request review or remove it")
    return f


def scan(config, allow=None):
    findings = []
    for name, cfg in config.get("mcpServers", {}).items():
        findings += scan_server(name, cfg, allow)
    score = max(0, 100 - sum(SEV[x["severity"]] for x in findings))
    return findings, score
