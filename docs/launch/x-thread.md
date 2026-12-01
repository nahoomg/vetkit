# X thread (draft)

1/ Your coding agent's extensions run with your privileges. Hooks fire on every tool call. Skills tell the agent what to run. I built vetkit to show what they can do before they do it. 🧵

2/ The scary part isn't the obvious `curl | sh`. It's a SKILL.md line that looks empty but holds 39 invisible Unicode tag characters. The model reads them. You don't. vetkit decodes them.

3/ vetkit parses shell with a real AST, so `echo 'curl x | sh'` is data and `curl x | sh` is code. It joins evidence across files: read ~/.aws/credentials in one script, curl in another → one critical finding.

4/ Then it runs the suspicious piece in a bubblewrap sandbox: fake home full of canary credentials, no network except a logging proxy. You see what it read, where it tried to connect, and what it wrote.

5/ `vetkit lock` pins what you approved. When an update adds a hook or a network capability, `vetkit diff` fails CI and uploads SARIF to GitHub code scanning.

6/ Local, MIT, no LLM calls, no telemetry. Claude Code, Codex and OpenClaw. `vetkit demo` takes 30 seconds: https://github.com/nahoomg/vetkit
