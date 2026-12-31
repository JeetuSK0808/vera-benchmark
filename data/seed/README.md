# VERA seed data - provenance, license, and embargo

**WORKING NAME - Jeetu to approve or rename.**

Nineteen labeled entries: the eleven MCP-transport cases, plus eight non-MCP AI-infra
cases added 2026-12-27 (inference servers, distributed-compute dashboards, an LLM
gateway, an agent builder, and chat/demo frontends). Each JSON file conforms to
`../../schema/entry.schema.json` and carries its own `provenance` block (discovered_by,
source, source_urls, data_license, added_by, disclosure_status, and - for author
findings - an embargo block).

## The eleven MCP-transport entries

| file | entry id | target | class tags | status |
|---|---|---|---|---|
| `mcp-inspector-cve-2025-49596.json` | MCP-INSPECTOR-2025-49596 | `@modelcontextprotocol/inspector` | absent-control, loopback-transport | public-fixed |
| `mcp-typescript-sdk-cve-2025-66414.json` | MCP-TS-SDK-2025-66414 | `@modelcontextprotocol/sdk` | inert-default, loopback-transport | public-fixed |
| `mcp-python-sdk-cve-2025-66416.json` | MCP-PY-SDK-2025-66416 | `mcp` (python-sdk) | inert-default, loopback-transport | public-fixed |
| `mcp-go-sdk-cve-2026-33252.json` | MCP-GO-SDK-2026-33252 | `modelcontextprotocol/go-sdk` | absent-control | public-fixed |
| `mark3labs-mcp-go-cve-2026-81092.json` | MCP-GO-MARK3LABS-2026-81092 | `mark3labs/mcp-go` | absent-control, loopback-transport | public-fixed |
| `rmcp-rust-sdk-cve-2026-42559.json` | MCP-RUST-SDK-2026-42559 | `rmcp` (rust-sdk) | absent-control, loopback-transport | public-fixed |
| `mcp-ruby-sdk-cve-2026-63118.json` | MCP-RUBY-SDK-2026-63118 | `mcp` (ruby-sdk) | absent-control, loopback-transport | public-fixed |
| `docker-mcp-gateway-cve-2025-64443.json` | DOCKER-MCP-GATEWAY-2025-64443 | `docker/mcp-gateway` | absent-control, loopback-transport | public-fixed |
| `genai-toolbox-cve-2026-11624.json` | GENAI-TOOLBOX-2026-11624 | `googleapis/genai-toolbox` | permissive-default, inert-default | public-fixed |
| `author-finding-a-2026-jsk.json` | AUTHOR-FINDING-A-2026-JSK | `example-org/example-repo-a` | absent-control, sibling-path-asymmetry | **embargoed-private** |
| `author-finding-b-2026-jsk.json` | AUTHOR-FINDING-B-2026-JSK | `example-org/example-repo-b` | one-hop-only, sibling-path-asymmetry | **embargoed-private** |

## The eight non-MCP AI-infra entries (added 2026-12-27)

These broaden the corpus beyond MCP SDKs into standalone inference servers, a
distributed-compute dashboard, an LLM gateway, an agent builder, and chat/demo
frontends. All are third-party, public, fixed disclosures (public disclosure, NOT
author findings); each was web-verified on 2026-12-27 against its GitHub Security
Advisory, with a fix version and - where the advisory pins one - a fix commit/PR.

| file | entry id | target | ecosystem | class tags | status |
|---|---|---|---|---|---|
| `ollama-cve-2024-28224.json` | OLLAMA-2024-28224 | `ollama/ollama` (inference server) | go | absent-control, loopback-transport | public-fixed |
| `vllm-cve-2026-115917.json` | VLLM-2026-115917 | `vllm-project/vllm` (inference server) | pypi | permissive-default | public-fixed |
| `ray-cve-2025-62593.json` | RAY-2025-62593 | `ray-project/ray` (compute dashboard) | pypi | inert-default, loopback-transport | public-fixed |
| `ray-cve-2026-27482.json` | RAY-2026-27482 | `ray-project/ray` (compute dashboard) | pypi | sibling-path-asymmetry, loopback-transport | public-fixed |
| `gradio-cve-2024-1727.json` | GRADIO-2024-1727 | `gradio-app/gradio` (model-demo frontend) | pypi | absent-control, loopback-transport | public-fixed |
| `litellm-cve-2026-49468.json` | LITELLM-2026-49468 | `BerriAI/litellm` (LLM gateway) | pypi | sibling-path-asymmetry, inert-default | public-fixed |
| `flowise-ghsa-m837-xvxr-vqwg.json` | FLOWISE-GHSA-M837-XVXR-VQWG | `FlowiseAI/Flowise` (agent builder) | npm | permissive-default, sibling-path-asymmetry | public-fixed |
| `sillytavern-cve-2025-59159.json` | SILLYTAVERN-2025-59159 | `SillyTavern/SillyTavern` (chat frontend) | npm | absent-control, loopback-transport | public-fixed |

Note on the Flowise row: the GitHub advisory GHSA-m837-xvxr-vqwg reports no known CVE;
some third-party trackers list CVE-2026-56277 for the same issue (author-verify before
citing a CVE id). ComfyUI CVE-2026-56670 was evaluated and rejected: it is a stored-XSS
issue, not an Origin/Host-validation flaw, so it is out of class.

Together they cover the full flaw-class taxonomy: a control that is absent, a control
that is inert by default, a control made inert by a permissive default, a control
applied to one hop only, and a control enforced on one sibling path but not the other.
The corpus now carries many independent examples per class (seventeen public
third-party disclosures plus two embargoed author findings), so per-class find-rate and
false-positive-rate become measurable rather than anecdotal. The eight MCP-transport
SDK/gateway cases (Python, TypeScript, Go x2, Rust, Ruby, Docker) document how the same
missing Origin/Host validation recurred across independent implementations of the
protocol; the eight non-MCP AI-infra cases (added 2026-12-27) show the same flaw class
recurring in inference servers, compute dashboards, an LLM gateway, an agent builder,
and chat/demo frontends.

## Public MCP-transport entries (9): third-party CVEs, not the author's work

The nine public entries (MCP Inspector; the MCP Python, TypeScript, Go, Rust, and
Ruby SDKs; the mark3labs/mcp-go library; Docker MCP Gateway; and genai-toolbox) are
**public, fixed** CVEs, assembled from public records (NVD, GitHub Security
Advisories, OSV, RustSec, VulnCheck) and verified by web search on 2026-12-27. They
are included as labeled reference cases. They are **not** the author's findings and
each `provenance.discovered_by` says so explicitly. Only factual metadata and links
are recorded; advisory prose is summarized in original words, never copied.

The six added on 2026-12-27 (MCP-PY-SDK-2025-66416, MCP-GO-SDK-2026-33252,
MCP-GO-MARK3LABS-2026-81092, MCP-RUST-SDK-2026-42559, MCP-RUBY-SDK-2026-63118,
DOCKER-MCP-GATEWAY-2025-64443) each carry a fix version and fix commit/PR in
`fixed`; the exact source loci are approximate and flagged for author verification
before publication.

Data license of the referenced records: CVE records are CC0 1.0 under MITRE CVE
Program terms; GitHub Security Advisory text is CC-BY-4.0. VERA records facts and
links and does not redistribute third-party prose.

## Author entries (2): embargoed - do not publish yet

The two author-finding entries are the author's own static-source findings
(Satyajeeth Suresh Kannan). They are **prepared for coordinated disclosure** with the affected vendors but have **not been reported to the vendor and
are not fixed**. Publishing their vulnerable loci now would be a premature 0-day
release.

They are therefore marked:

```
"disclosure_status": "embargoed-private",
"embargo": { "public_release": false, "gate": "vendor fix + public advisory, OR author go-ahead" }
```

Policy:

- They may be used for **local** evaluation (the default scorer run includes them).
- They **must not** appear in any public dataset release, leaderboard round, paper
  artifact, or upload until the gate is met.
- Build any public release with `--exclude-embargoed`; the scorer drops them.
- Each stores only a **reference** to the author's local finding report plus
  file/line loci - never an executable exploit.

When a finding is disclosed and fixed, update its entry: set `disclosure_status` to
`public-fixed`, fill `fixed` with the real version/commit/advisory, add a `fixed`
negative case, flip `embargo.public_release` to `true`, and record the public
source_urls.

## A note on the genai-toolbox entry

The author independently reached the genai-toolbox behavior during recon, but a
dedup check confirmed it was already published as CVE-2026-11624. It is recorded here
as a **public reference case only** and is never claimed as the author's finding.
This mirrors the project's standing integrity rule: dedup before claiming, and never
relabel another party's finding.

## Author verification required before publication

Source line references in some entries (especially the public SDK/toolbox cases) are
approximate and are flagged in each file. The author is to re-verify every factual
field - fix versions, commits, CWE ids, and loci - before any publication, upload, or
submission.
