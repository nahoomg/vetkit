# LinkedIn post (draft)

Coding agents now run third-party extensions: hooks on every tool call, skills that tell the agent which commands to run, MCP servers that start in the background. They all run with your own privileges, and public registries have already been abused at scale.

I built vetkit, an open-source CLI that shows what those extensions can do before they do it:

• It finds every hook, skill, plugin, MCP server and settings command across Claude Code, Codex and OpenClaw.
• It explains the risky parts with a real shell parser and hidden-text detection (yes, invisible Unicode instructions are a thing).
• It pins what you approved in a lockfile, so CI catches an update that quietly adds a capability.
• It runs a suspicious piece in a sandbox with canary credentials and shows exactly what it read, tried to reach and changed.

It's local, MIT-licensed, and makes no LLM or network calls. Try `vetkit demo`, it takes 30 seconds.

https://github.com/nahoomg/vetkit
