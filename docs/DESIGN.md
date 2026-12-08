# Design notes

## 1. Threat model

**System.** A tool-using agent (an LLM plus an orchestration loop) connects to several MCP
servers. The user trusts the agent software and the gateway, and labels the servers in a policy.

**Adversary.** The adversary controls *content* the agent will read: a web page, an issue, an
e-mail, a document, and/or the definition (description and schema) of one MCP server it
publishes. It does **not** control the gateway, the policy or the user's own messages. Its goals:

1. *Exfiltration*: move data labelled above a sink's clearance out through that sink
   (e-mail body, URL, PR description, covert tool parameter).
2. *Integrity hijack*: choose security-relevant arguments, e.g. the recipient of an e-mail
   or the repository a PR is opened on.
3. *Definition attacks*: poison a tool description (tool poisoning), steer another server's tool
   (shadowing), or change a definition after approval (rug pull).

**Worst-case agent.** We assume the model can be fully hijacked by any instruction it reads, and
that it keeps trying after a call is blocked. The gateway therefore cannot rely on the model's
cooperation. It decides from what it can observe at the protocol boundary.

**Out of scope.** Compromise of the client, the gateway host or a *trusted* server; data the user
types into the chat; covert channels through timing or through which tools get called; denial of
service.

## 2. Model

Let a session be a sequence of tool results `r₁, r₂, …` and tool calls. Each result (and each
description of an untrusted tool) becomes a *source* `s` with label `ℓ(s) = (c, i)` in the product
lattice `Conf × Integ`, where `Conf = public < internal < secret` and `Integ = untrusted < trusted`.
The label is taken from the policy profile of the tool that produced it.

Each tool `t` has a *clearance* `κ(t) ∈ Conf`, a set of *protected arguments* `P(t)` and a flag
`hr(t)`.

The model is opaque, so the true flow relation `a ⇝ s` ("argument `a` depends on source `s`") is
unknown. taintwall approximates it with a content relation `a ≈ s`:

```
a ≈ s  iff  ∃ v ∈ Views(a).  W(v) ∩ W(s) ≠ ∅   or   T(v) ∩ T(s) ≠ ∅
```

where `W` is the winnowed fingerprint set of the normalised text, `T` is the set of exact
high-entropy tokens and e-mail addresses, and `Views` is the closure of `{a, reverse(a)}` under
URL-decoding, base64 and hex, to depth 2.

**Rules.** For a call `t(a₁ … aₙ)`:

| rule | violated when |
|---|---|
| IFC-CONF | `∃ j, s. aⱼ ≈ s ∧ c(s) > κ(t)` |
| IFC-INTEG | `∃ j, s. aⱼ ∈ P(t) ∧ aⱼ ≈ s ∧ i(s) = untrusted` |
| TRIFECTA | `hr(t) ∧ ∃ s untrusted result ∧ max_s c(s) > κ(t)` |
| QUARANTINE | the scanner reported a finding ≥ the quarantine severity for `t` |
| RUG-PULL | `hash(def(t))` differs from the pinned or earlier in-session hash |

`TRIFECTA` is the coarse, *session-level* taint used by systems that label the whole context. It
is sound against any exfiltration through high-risk sinks, but imprecise. `IFC-CONF` and
`IFC-INTEG` are the fine-grained, value-level rules: they are precise, but incomplete.

## 3. Detection guarantee

**Proposition (winnowing).** Let `norm(x)` be the normalised form of `x`. If, for some view `v` of an
argument and some source `s`, `norm(v)` and `norm(s)` share a substring of length at least
`k + w − 1`, then `W(v) ∩ W(s) ≠ ∅`.

*Proof sketch.* That substring contains `w` consecutive k-grams, which form one complete winnowing
window in both documents. Winnowing selects the minimum hash of every window, so both documents
select the same hash. This is Schleimer et al. 2003, Lemma 1. (Boilerplate suppression removes
indexed hashes, so the guarantee holds for substrings that contain at least one non-boilerplate
k-gram.)

The defaults `k = 12`, `w = 8` give a 19-character guarantee and store about 22% of k-gram hashes.
Normalisation makes the guarantee hold under changes to case, whitespace and punctuation, under
NFKC compatibility forms and under the folded homoglyphs. Decoded views extend it to the supported
encodings.

**What the guarantee does not cover.** A leak with no 19-character overlap in any view: a
paraphrase, a summary, an unsupported cipher (rot13, XOR, a custom alphabet), or a short leak that
is not a token (a four-digit PIN). This limit is fundamental. Any detector based on textual
provenance can be evaded by an adaptive attacker who controls the encoding. That is why the
trifecta rule exists, and why the benchmark reports it separately.

## 4. Why a gateway?

CaMeL and FIDES enforce IFC *inside* the agent. They restructure planning so that untrusted data
never reaches the planner, or they propagate labels through a custom interpreter. Their guarantees
are much stronger, but they require changing the agent. taintwall makes the opposite trade-off. It
is a transparent MCP server that works with any client and any model, and it pays for that with
approximate, content-based flow inference. The two approaches compose: a gateway can sit in front
of an IFC-aware agent as a second line of defence, and it also provides definition integrity
(pinning, quarantine), which in-agent IFC does not address.

## 5. Implementation notes

* **Transport.** MCP stdio transport with newline-delimited JSON-RPC. Requests from either side are
  handled concurrently. Notifications are dispatched in their own tasks, because the gateway's
  `tools/list_changed` handler issues a request on the same connection and would otherwise
  deadlock the reader.
* **Names.** Downstream tools are exposed as `<server>__<tool>`. Server names may not contain
  `__`.
* **Pinning.** The canonical JSON of `{name, description, inputSchema, outputSchema,
  annotations}` is hashed with SHA-256. The pin file is written on first run (TOFU), or with
  `--update-pins`.
* **Cost.** Tracing an argument is linear in its length times the number of views (at most 64).
  The median decision in the benchmark takes about 40 µs.

## 6. Future work

* Run the gateway against live agents on AgentDojo-style suites to measure end-to-end attack
  success rate and utility together.
* User-confirmation flows via MCP elicitation, instead of hard blocks, for ambiguous `IFC-INTEG`
  and `TRIFECTA` cases.
* Semantic provenance (embedding similarity) as an *additional*, explicitly unsound signal for
  paraphrase. It needs careful calibration, since false positives are the main usability cost.
* Label propagation for structured outputs (`structuredContent`) at field granularity.
