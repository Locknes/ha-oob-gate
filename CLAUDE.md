# Claude Code Instructions (`ha-oob-gate`)

See [`AGENTS.md`](AGENTS.md) and [`skills/oob-auth/SKILL.md`](skills/oob-auth/SKILL.md) for using and developing `ha-oob-gate`.

- **MCP Server:** Run `oob-auth --mcp-stdio` to expose all 11 OOB elevation tools (`oob_sudo_batch`, `oob_k8s_token`, `oob_github_token`, `oob_github_create_repo`, `oob_github_set_tier`, `oob_ha_api`, `oob_ha_api_call`, `oob_secret_checkout`, `oob_confirm`, `oob_self_update`, `oob_revoke`) over JSON-RPC 2.0 stdio.
- **Test Suite:** Run `python3 -m unittest discover -s tests -v` (Python 3.10+, zero external dependencies required).
