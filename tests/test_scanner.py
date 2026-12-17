from scanner import scan

def one(cfg, allow=None):
    return scan({"mcpServers": {"s": cfg}}, allow)[0]

def test_secret_detected():
    f = one({"command": "node", "env": {"K": "sk-abcdefghijklmnopqrstuvwxyz123"}})
    assert f[0]["severity"] == "critical"

def test_env_expansion_ok():
    assert one({"command": "node", "env": {"API_KEY": "${API_KEY}"}}) == []

def test_unpinned_vs_pinned():
    assert any("unpinned" in x["issue"] for x in one({"command": "npx", "args": ["-y", "pkg@latest"]}))
    assert one({"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}) == []

def test_filesystem_home_root():
    assert any("whole home" in x["issue"] for x in one({"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@1.0.0", "/home/dev"]}))
    assert one({"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@1.0.0", "/home/dev/project"]}) == []

def test_http_and_allowlist():
    f = one({"url": "http://example.com/mcp"}, allow=set())
    assert {x["severity"] for x in f} == {"medium", "low"}
