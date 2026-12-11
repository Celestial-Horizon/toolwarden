# ToolWarden — MCP & Agentic Security Proxy

ToolWarden is a high-performance L7 security proxy and firewall for the
[Model Context Protocol](https://modelcontextprotocol.io) (JSON-RPC 2.0 over HTTP & SSE).
It sits between MCP clients (agents) and MCP servers (tools) and provides:

- **Deterministic YAML policy enforcement** (<1 ms) on every tool call.
- **Local ONNX ModernBERT Indirect Prompt Injection detection** (<25 ms on CPU) — no data
  leaves your network.
- **Asynchronous PostgreSQL audit logging** of every request, decision and response.

## Quickstart

```bash
git clone https://github.com/Celestial-Horizon/toolwarden.git
cd toolwarden
docker-compose up --build -d
```

Then point your MCP client at the proxy instead of the upstream server:

```
http://localhost:8080/mcp/{server_name}
```

where `{server_name}` is the name of an upstream MCP server defined in your ToolWarden
configuration.

## Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest
```

## Plugins

Policy actions are resolved through a handler registry. The built-in actions are `allow` and
`block`; additional handlers are discovered from the `toolwarden.handlers` entry-point group:

```toml
[project.entry-points."toolwarden.handlers"]
my_action = "my_package.my_module:MyActionHandler"
```

## Links

- Homepage: https://github.com/Celestial-Horizon/toolwarden
- Repository: https://github.com/Celestial-Horizon/toolwarden
- Issues: https://github.com/Celestial-Horizon/toolwarden/issues

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Celestial-Horizon.
