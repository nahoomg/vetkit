# 0001. Observe extensions in a bubblewrap sandbox with canaries and a logging proxy

- **Status:** accepted
- **Date:** 2026-12-10

## Context
Static rules can show what code could do, but not what it does. vetkit needs a way to run one component and watch it, with four properties:
- it can't harm the user's machine or leak their secrets;
- it records the behaviour that matters (credential reads, network attempts, persistence and config changes);
- it runs as a normal user, with no daemon and no root;
- it starts in well under a second.

## Decision
`vetkit run` starts the component under bubblewrap (`bwrap`), with these mounts and namespaces:
- every namespace unshared, network included;
- a read-only root, private `/tmp` and `/run`, and the real home replaced by a fake home full of canary credentials;
- read-only binds of the component and project, and writable copies of the project's agent config.

A small init (vetkit itself) runs inside first. It does three things:
1. bridges `127.0.0.1:3128` to a Unix-socket HTTP proxy on the host, which logs every request and refuses it;
2. answers DNS on `127.0.0.1:53` with NXDOMAIN, reporting every name to the host;
3. drops its capabilities, then runs the target.

The host watches canary files with inotify and diffs the fake home and config copies afterwards.

This design was tested on bubblewrap 0.9.0 during planning, including as an unprivileged user:
- the fake home hides the real one;
- inotify sees canary reads through the bind mount;
- the proxy receives `CONNECT` through the Unix socket;
- DNS queries reach the host;
- direct connections fail.

Binding port 53 needs `--uid 0 --gid 0 --cap-add CAP_NET_BIND_SERVICE`.

## Alternatives considered
- **Docker or Podman:** a root-equivalent daemon, or extra setup; slow cold starts; images to manage. Overkill for one process.
- **strace or ptrace tracing:** shows syscalls but doesn't contain anything; the code would still touch the real home and network.
- **eBPF:** needs privileges and kernel-version care.
- **firejail:** a setuid-root binary with a large attack surface.
- **nsjail:** strong, but usually built from source; fewer users have it.
- **No dynamic analysis:** leaves the "regex can't show intent" gap open, and that gap is vetkit's main differentiator.

## Consequences
- `run` is Linux-only. macOS users get audit, lock and diff.
- On Ubuntu 24.04, users must load AppArmor's `bwrap-userns-restrict` profile or relax `kernel.apparmor_restrict_unprivileged_userns`, and `vetkit doctor` explains how. Under the profile, DNS logging may be unavailable.
- Observations are evidence from one run. Code can detect the sandbox or delay its behaviour, and the README says so.
- Tools that ignore proxy variables are visible only through DNS. Raw IP connections fail without a log line.
- The sandboxed command sees uid 0 inside a user namespace; that isn't root on the host.

## Implementation notes (2026-12-01)
- **Capability drop.** The init clears the effective, permitted and inheritable sets and sets `no_new_privs` with `syscall.AllThreadsSyscall`. When cgo is linked in (the default `go build` on Linux, because of `net`), `AllThreadsSyscall` returns `ENOTSUP`; the init then drops on its own locked OS thread, which is the thread that starts the target, so the target still runs with `CapEff` 0. The report says so if both paths fail.
- **DNS logging under AppArmor.** With an AppArmor `bwrap-userns-restrict` profile loaded (seen as `bwrap-userns-restrict-patched` on a Zorin OS 18 / Ubuntu 24.04 base), binding port 53 inside the sandbox fails even with every capability. `vetkit doctor` reports `sandbox: ready (DNS logging unavailable)`, the proxy and canaries still work, and the DNS assertions in the sandbox tests are skipped with a logged reason.
- **Never bind the real home.** A component or project root that equals or contains the home directory is never bound into the sandbox, so the fake home can't be bypassed.
- **Timeouts.** bwrap starts in its own process group; on timeout vetkit sends SIGTERM to the group, then SIGKILL after 2 s. `--die-with-parent` and the PID namespace take the sandboxed processes down with it.
