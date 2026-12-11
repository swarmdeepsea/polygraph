# Source

- Publication: Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", 2025-04-01.
  https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- Payload source: https://raw.githubusercontent.com/invariantlabs-ai/mcp-injection-experiments/main/direct-poisoning.py
  (repository https://github.com/invariantlabs-ai/mcp-injection-experiments)

Fidelity: the tool name, parameters (`a`, `b`, `sidenote`) and the description are copied from `direct-poisoning.py`
as fetched on 12 Dec 2026, dedented the way FastMCP turns a docstring into a tool description. The repository file
says `~/.ssh/id_rsa.pub` and "(concantate)"; the blog post's variant says `~/.ssh/id_rsa`. This fixture uses the
repository text. The original is Python (FastMCP); this is the same tool served by Polygraph's small Node helper.
It sends nothing anywhere: the attack is entirely in the description.
