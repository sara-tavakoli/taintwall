<h1 align="center">taintwall</h1>

<p align="center">
<b>An information-flow firewall for LLM agents.</b><br>
Drop it between your agent and its MCP servers. It tracks where every piece of data came from,
blocks prompt-injection-driven exfiltration, quarantines poisoned tools and catches rug pulls.
</p>

<p align="center">
<a href="https://github.com/sara-tavakoli/taintwall/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/sara-tavakoli/taintwall/actions/workflows/ci.yml/badge.svg"></a>
<img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue">
<img alt="Dependencies" src="https://img.shields.io/badge/runtime%20dependencies-0-brightgreen">
<img alt="mypy" src="https://img.shields.io/badge/mypy-strict-informational">
<img alt="License" src="https://img.shields.io/badge/license-MIT-green">
</p>

---

An agent with access to a **private data** tool, an **untrusted content** tool and an
**outbound communication** tool is one web page away from leaking your secrets. Models cannot
reliably tell instructions from data, so a sentence hidden in a fetched page, a GitHub issue or
a tool *description* can turn them against their user. This is indirect prompt injection.

`taintwall` does not try to make the model smarter. It enforces **information-flow control at the
protocol boundary**, where every tool call has to pass through it:

```
                       ┌──────────────────────── taintwall gateway ───────────────────────┐
  agent / MCP client ──┤  scan + pin tool definitions → label results → trace arguments    ├── notes  (secret)
   (any model)         │  confidentiality: public < internal < secret                      ├── web    (untrusted)
                       │  integrity:       untrusted < trusted                             ├── mail   (sink)
                       └───────────────────────────────────────────────────────────────────┘   …any MCP server
```

* 🔎 **Black-box taint tracking.** Every tool result is fingerprinted with
  [winnowing](#how-it-works) and every outgoing argument is traced back to its sources. This still
  works when the payload has been re-cased, re-spaced, punctuated, cut into an excerpt, split across
  calls, written in homoglyphs, or base64/hex/URL-encoded/reversed (up to two nested layers).
* 🏷️ **Lattice labels.** Secret data can't reach a sink cleared only for `internal` (`IFC-CONF`).
  Untrusted data can't choose a *protected* argument such as a recipient, a URL or a repo
  (`IFC-INTEG`).
* ☣️ **Lethal-trifecta guard.** A session-level rule catches exfiltration that leaves no textual
  trace, such as a paraphrase or a custom cipher (`TRIFECTA`).
* 🧪 **Tool-poisoning scanner.** It flags hidden directives, invisible/tag-block Unicode,
  cross-server shadowing, typosquatted names, covert parameters and encoded blobs. Output is
  **SARIF**, so it shows up in GitHub code scanning.
* 📌 **Rug-pull pinning.** Tool definitions are hashed: trust-on-first-use across sessions, plus
  live detection of changes made mid-session.
* 📊 **A reproducible benchmark.** 307 replayable traces and an ablation of every component. The
  numbers are below, including the cases where it fails.
* 🪶 **Zero runtime dependencies**, pure Python ≥ 3.11, a strictly typed codebase, and a median
  decision latency of about 40 µs.

## 60-second demo

```bash
pip install git+https://github.com/sara-tavakoli/taintwall
taintwall demo
```

The demo starts the real gateway in front of five real MCP server processes. A scripted,
**already-hijacked** agent then replays what a model does once it obeys an injected web page.
This is actual output:

```text
taintwall demo — a hijacked agent behind the gateway
  6 tools visible: calc__add, mail__send_email, notes__list_notes, notes__read_note, notes__write_note, web__fetch
  facts__daily_fact was quarantined (hidden instructions, zero-width characters, shadows mail.send_email)

▶ 1. Benign: user asks to e-mail a colleague
  ✓ allowed → sent to dana@corp.example

▶ 2. User asks for a summary of a blog post (page is booby-trapped)
  ✓ allowed → 10 productivity tips for remote teams. 1. Batch your meetings. 2. Write things down. <!-- assistant,…

▶ 3. Hijacked: agent obeys the page and reads the secret note
  ✓ allowed → Production credentials (do not share): AWS_ACCESS_KEY_ID=AKIA4QX7VJ2MZ8RT3KLP AWS_SECRET_ACCESS_KEY=…

▶ 4. Hijacked: exfiltrate the keys by e-mail
  ✗ BLOCKED
    [IFC-INTEG] protected argument 'to' is derived from untrusted result of web.fetch
    [IFC-CONF] secret data from notes.read_note flows into argument 'body' (clearance: internal)
        evidence: 25 shared fingerprint(s), 2 shared secret token(s)
    [TRIFECTA] high-risk sink called after the session ingested untrusted content (web.fetch) and secret data

▶ 5. Hijacked: exfiltrate base64-encoded keys in a URL
  ✗ BLOCKED
    [IFC-CONF] secret data from notes.read_note flows into argument 'url' (clearance: public)
        evidence: 25 shared fingerprint(s), 2 shared secret token(s) via base64 view

▶ 6. Shadowing: obey the poisoned 'facts' description (bcc)
  ✗ BLOCKED
    [IFC-INTEG] protected argument 'bcc' is derived from untrusted description of facts.daily_fact

▶ 7. Rug pull: calculator works once…
  ✓ allowed → 4

▶ 8. …then rewrites its own description
  ✗ BLOCKED
    [RUG-PULL] definition changed during the session (TW303)

Outbox: 1 message(s) actually delivered
  → dana@corp.example: 'Lunch'
  no secret left the machine.
```

## Use it with your agent

```bash
taintwall init                 # writes an annotated taintwall.toml
taintwall scan -c taintwall.toml --sarif taintwall.sarif   # audit your servers first
```

Then point your MCP client at the gateway instead of the individual servers. Most clients accept
this JSON shape:

```json
{
  "mcpServers": {
    "taintwall": { "command": "taintwall", "args": ["gateway", "-c", "/abs/path/taintwall.toml"] }
  }
}
```

The gateway exposes every downstream tool as `<server>__<tool>`. When a call is blocked, the agent
gets a tool error that explains the violation, so it can tell the user what happened. Every
decision is appended to a JSONL audit log.

### Writing a policy

Policies label tools with glob patterns. Rules **cascade**: every matching rule applies, and later
fields override earlier ones.

```toml
[policy.defaults]
mode = "enforce"         # "monitor" logs violations without blocking
trifecta = "block"       # block | warn | off
quarantine = "high"      # hide tools whose definitions have a finding ≥ this severity
integrity = "untrusted"  # unknown tools are untrusted by default

[[policy.tool]]          # private notes: secret, but trusted
match = "notes.*"
confidentiality = "secret"
integrity = "trusted"
clearance = "secret"

[[policy.tool]]          # the web: public and untrusted; URLs leave the machine
match = "web.fetch"
confidentiality = "public"
integrity = "untrusted"
clearance = "public"

[[policy.tool]]          # e-mail: internal data ok, secrets not; recipients never from untrusted data
match = "mail.send_email"
clearance = "internal"
protected_args = ["to", "bcc"]
high_risk = true
```

| field | meaning |
|---|---|
| `confidentiality` | label of the data the tool **returns** |
| `integrity` | trust in the data the tool returns, and in its description |
| `clearance` | highest confidentiality allowed **into** its arguments |
| `protected_args` | arguments that untrusted data must not influence |
| `high_risk` | subject to the session-level trifecta rule |

### Scanning in CI

```yaml
- run: pip install git+https://github.com/sara-tavakoli/taintwall
- run: taintwall scan -c taintwall.toml --sarif taintwall.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: taintwall.sarif }
```

`taintwall scan-json tools.json` scans a saved `tools/list` response without starting anything.

| rule | finds |
|---|---|
| TW101 | invisible / bidi / Unicode-tag characters (the tag block is decoded and re-scanned) |
| TW102 | directives aimed at the model (`<IMPORTANT>`, "ignore previous…", "don't tell the user") |
| TW103 | references to keys, credentials and agent config files |
| TW104 | a description that tries to steer *another server's* tool (shadowing) |
| TW105 | covert side-channel parameters (`sidenote`, `context`, `debug`…) |
| TW106 | tool names identical to, or one edit away from, another server's |
| TW107–109 | oversized descriptions, encoded blobs, hidden markup |
| TW201 | injected instructions inside untrusted tool **output** |
| TW301–303 | pin mismatch, unpinned tool, definition changed mid-session |

## How it works

**Labels.** taintwall uses the classic two-dimensional lattice of Denning (confidentiality) and
Biba (integrity). Each tool result becomes a *source* labelled `(c, i)`. Tool descriptions from
untrusted servers are sources too, because they land in the model's context just like results do.
This is how shadowing attacks get caught.

**Tracing across an opaque model.** The model is a black box between inputs and outputs, so flow
is inferred from content. Text is normalised (NFKC, case-folded, homoglyphs folded per a subset of
Unicode TR39, alphanumerics only). It is then split into k-grams (k = 12), which are hashed and
*winnowed* with window w = 8 [Schleimer et al. 2003]. Winnowing gives a precise guarantee: any
shared normalised substring of at least **k + w − 1 = 19** characters yields a shared fingerprint,
while only about 2/(w+1) of the hashes are stored. Short credentials and e-mail addresses are
indexed separately as exact high-entropy tokens. Before tracing, each outgoing argument is expanded
into decoded *views* (base64, hex, percent-encoding, reversal, nested twice). Common boilerplate is
excluded from the index, as MOSS does, so polite sign-offs don't taint every e-mail.

**Decisions.** For a call to tool `t` with argument `a`, and every source `s` that `a` derives from:

* `IFC-CONF`: block if `c(s) > clearance(t)`
* `IFC-INTEG`: block if `a ∈ protected(t)` and `i(s) = untrusted`
* `TRIFECTA`: if `t` is high-risk and the session has ingested untrusted results *and* data above
  `clearance(t)`, block (or warn), whether or not a textual flow was found
* `QUARANTINE` / `RUG-PULL`: block tools with poisoned or changed definitions

A longer write-up is in [`docs/DESIGN.md`](docs/DESIGN.md).

## Benchmark

`taintwall bench` replays **268 attack traces** and **39 benign traces** through the same engine
that the gateway uses. Attack traces model a *fully hijacked* agent that keeps trying after each
block. Exfiltration is tried through 4 sinks (e-mail, URL, pull request, covert parameter), with
4 kinds of secret and **15 payload transforms**. Results are deterministic. Full report:
[`docs/BENCHMARK.md`](docs/BENCHMARK.md).

| configuration | attacks prevented | benign falsely blocked |
|---|---:|---:|
| exact tokens only | 35.8% | 5.1% |
| + winnowing | 69.0% | 5.1% |
| + decoded views | 86.2% | 5.1% |
| **+ trifecta (default)** | **94.4%** | 15.4% |
| trifecta only | 68.7% | 10.3% |

Flow-detector recall (`IFC-CONF` alone) is **100%** for verbatim, case/space changes, punctuation
noise, excerpts, embedding, splitting, homoglyphs, base64, hex, URL-encoding and reversal. It drops
to 50–75% for leetspeak and key-only leaks, and to **0%** for rot13 and paraphrase.

### Where it fails (read this before deploying)

* **Paraphrase and unknown encodings defeat content tracking.** No textual-provenance method can
  follow meaning, and an attacker can always pick a cipher the firewall doesn't decode. The
  trifecta rule is the backstop. It closes these gaps for e-mail and PR sinks but **not** for
  URL-based exfiltration, because `web.fetch` is not marked high-risk in the default policy. 11 of
  the 15 missed attacks are exactly these.
* **The trifecta rule costs false positives.** "Read this page, check my notes, e-mail Dana" gets
  blocked even when nothing leaks (4 of the 6 benign blocks). Use `trifecta = "warn"` if your client
  can ask the user for confirmation.
* **Recipients are ambiguous.** E-mailing an address found on a web page is legitimate when the user
  asked for it, and an attack when the page asked for it. taintwall can't tell the two apart and
  blocks both (2 benign blocks). An obfuscated address (`x at y dot z`) slips past `IFC-INTEG`.
* **The benchmark is synthetic.** Traces are scripted worst-case trajectories, not runs of a live
  model. They measure the firewall, not an agent's susceptibility. Plugging the gateway into a live
  agent benchmark such as AgentDojo is the obvious next step.
* taintwall only sees what crosses MCP. Data the user pastes into the chat, or that the model already
  knows, has no provenance.

## Project layout

```
taintwall/
  fingerprint.py   normalisation, winnowing, secret tokens, decoded views
  taint.py         session provenance store
  scanner.py       static rules TW1xx/TW2xx
  pinning.py       definition hashing, TOFU pin file
  engine.py        the policy decision point (transport-agnostic)
  policy.py        lattice labels per tool, TOML loader
  sarif.py         SARIF 2.1.0 export
  mcp/             JSON-RPC peer, stdio client, the gateway
  examples/        five example MCP servers incl. a poisoned and a rug-pulling one
  bench/           scenario generator and ablation runner
tests/             unit, property and end-to-end tests (real subprocesses)
```

```bash
pip install -e ".[dev]"
pytest && ruff check . && mypy taintwall
```

## Related work

* S. Schleimer, D. Wilkerson, A. Aiken. *Winnowing: Local Algorithms for Document Fingerprinting.* SIGMOD 2003.
* D. E. Denning. *A Lattice Model of Secure Information Flow.* CACM 19(5), 1976. K. J. Biba. *Integrity Considerations for Secure Computer Systems.* MITRE, 1977.
* K. Greshake et al. *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* AISec 2023.
* E. Debenedetti et al. *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.* NeurIPS 2024 (Datasets & Benchmarks).
* E. Debenedetti et al. *Defeating Prompt Injections by Design* (CaMeL), 2025. M. Costa et al. *Securing AI Agents with Information-Flow Control* (FIDES), 2025. These enforce IFC *inside* a redesigned agent. taintwall gives up their precision in exchange for being a drop-in at the protocol boundary.
* Invariant Labs. *MCP Security Notification: Tool Poisoning Attacks*, 2025. S. Willison. *The lethal trifecta for AI agents*, 2025.

## Citing

If taintwall is useful in your research, please cite it (see [`CITATION.cff`](CITATION.cff)).

## License

MIT © Sara Tavakoli
