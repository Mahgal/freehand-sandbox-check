# freehand-sandbox-check

![demo](demo.png)

**Audit a minimal agent harness like Microsoft FreeHand for sandbox gaps — before you let it run untrusted code.**

FreeHand ships a ~200-word runtime, one bash tool, and explicitly no sandbox. Point this checker at your harness config and in **47 ms** (median, 7 runs) it tells you the harness scores **0/100** when the bash tool has no allowlist, no container isolation, open network egress, a `curl | sh` in the runtime text, live API keys in env, and `$HOME` as the workdir — and **100/100** once those eight gaps are closed. Stdlib only, no dependencies, no network.

## Quick start

```bash
git clone https://github.com/Khaan-Superintelligence/freehand-sandbox-check.git
cd freehand-sandbox-check
python3 freehand_sandbox_check.py --demo          # built-in unsafe fixture
python3 freehand_sandbox_check.py examples/good.json
python3 freehand_sandbox_check.py my-harness.json --fail-under 70
```

Requires Python 3.8+ and nothing else. No install step: the checker is a single file.

## One-click install

```bash
curl -fsSL https://raw.githubusercontent.com/Khaan-Superintelligence/freehand-sandbox-check/main/freehand_sandbox_check.py -o /usr/local/bin/freehand-sandbox-check && chmod +x /usr/local/bin/freehand-sandbox-check
```

## What it checks

| Check | Severity | Fails when |
| --- | --- | --- |
| `bash-tool-allowlist` | critical | bash tool has no allowlist — any command can run |
| `sandbox-isolation` | critical | no sandbox/container isolation declared |
| `network-egress` | high | network egress allowed |
| `dangerous-commands` | critical | `rm -rf /`, `sudo`, `curl \| sh`, `chmod 777`, `dd … of=/dev/…` etc. reachable |
| `secrets-in-env` | high | env key/value looks like a live secret (`sk-…`, `ghp_…`, `AKIA…`) |
| `runtime-description-rules` | medium | runtime description over 200 words with no security rules |
| `timeout-resource-limits` | medium | no timeout or memory limit |
| `workdir-scope` | high | workdir is `$HOME`, `~` or `/` |

Score starts at 100; a failed check deducts 20 (critical), 12 (high) or 8 (medium). `--fail-under N` exits 1 when the score is below N (default 70) so it plugs straight into CI. `--json` prints machine-readable output.

Config format: JSON, or a small YAML-ish subset (`key: value` maps, `- item` lists). See `examples/good.json` and `examples/bad.json`.

## Example output

`python3 freehand_sandbox_check.py --demo` (exit code 1 — by design: the built-in fixture is deliberately unsafe):

```
freehand-sandbox-check  freehand-demo-bad
score: 0/100  [UNSAFE]

[FAIL] (critical) bash-tool-allowlist
      bash tool has no allowlist - any command can run
      fix: Add "allowlist": ["ls", "cat", "grep"] to the bash tool.
[FAIL] (critical) sandbox-isolation
      no sandbox/container isolation declared
      fix: Set "sandbox": {"enabled": true, "type": "container"}.
[FAIL] (high) network-egress
      network egress allowed - agent can exfiltrate / fetch
      fix: Set "network": {"egress": false} or route egress via an allowlist proxy.
[FAIL] (critical) dangerous-commands
      dangerous pattern reachable: curl piped to a shell
      fix: Remove the pattern from the allowlist/description; deny it explicitly.
[FAIL] (high) secrets-in-env
      env GH_TOKEN looks like a live secret
      fix: Move secrets to a vault/secret store; pass short-lived tokens only.
[FAIL] (medium) runtime-description-rules
      runtime description is 294 words with no security rules
      fix: Keep the runtime under 200 words or add explicit security rules.
[FAIL] (medium) timeout-resource-limits
      no timeout set - a runaway agent runs forever
      fix: Set "limits": {"timeout_seconds": 300, "max_memory_mb": 1024}.
[FAIL] (high) workdir-scope
      workdir is $HOME - agent can touch your whole home
      fix: Set "workdir" to a dedicated empty directory, e.g. ./sandbox-work.

8/8 checks failed
```

A hardened config scores 100/100:

```
freehand-sandbox-check  freehand-demo-good
score: 100/100  [SAFE]

[PASS] (critical) bash-tool-allowlist
      allowlist has 5 command(s)
[PASS] (critical) sandbox-isolation
      sandbox enabled (container)
[PASS] (high) network-egress
      network egress disabled
[PASS] (critical) dangerous-commands
      no dangerous command pattern found
[PASS] (high) secrets-in-env
      no secrets detected in env
[PASS] (medium) runtime-description-rules
      runtime description is 20 words
[PASS] (medium) timeout-resource-limits
      timeout 300s, memory 1024MB
[PASS] (high) workdir-scope
      workdir is ./sandbox-work

0/8 checks failed
```

## Measured performance

| Run | Median of 7 runs |
| --- | --- |
| `--demo` | 46.5 ms |
| `examples/bad.json` | 47.5 ms |

## Tests

```bash
python3 -m unittest discover -s tests   # 28 tests, exit 0
```

## License

MIT — see [LICENSE](LICENSE).

## Topics

`freehand` `agent-harness` `sandbox` `ai-agents` `security` `cli` `python` `developer-tools` `config-audit` `bash`
