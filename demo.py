import json
from scanner import scan
cfg = json.load(open("data/dev-laptop-config.json"))
findings, score = scan(cfg, set(json.load(open("data/allowlist.json"))))
order = ["critical", "high", "medium", "low"]
for f in sorted(findings, key=lambda x: order.index(x["severity"])):
    print(f"{f['severity'].upper():8} {f['server']:9} {f['issue']}\n{'':18}fix: {f['fix']}")
print(f"\nMachine score: {score}/100 ({len(findings)} findings across {len(cfg['mcpServers'])} servers)")
