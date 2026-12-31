# Corpus candidates reviewed but NOT added (2026-12-28)

A background sourcing pass proposed candidate CVEs/GHSAs in the VERA flaw class
across AI-serving ecosystems. Each was independently checked against the OSV API.
Fifteen fixed, in-class, OSV-resolving candidates were added to the seed. The
ones below were reviewed and held back, with the reason. Re-evaluate the "unfixed"
ones once a vendor fix lands (they would then make clean positive/negative pairs).

## Rejected: fabricated / does not resolve
- **GHSA-8wrm-97hg-3347 (claimed: jlowin/fastmcp).** Returned 404 on both the OSV
  API and github.com/advisories. The id does not exist; the sourcing agent
  fabricated or garbled it. Not added. (If fastmcp genuinely has a CORS/origin
  advisory, find the real id before adding.)

## Held back: real and in-class, but UNFIXED (no negative case yet)
Adding a positive with no fixed/negative revision weakens the false-positive
measurement, and shipping an unfixed locus can be a premature disclosure. Add
when fixed.
- **CVE-2026-132121 - Supergateway (supercorp-ai/supergateway).** Cross-site
  WebSocket hijacking via stdioToWs; great class-(a) fit. OSV lists no fixed
  version. Watch for a fix.
- **CVE-2024-11045 - AUTOMATIC1111/stable-diffusion-webui.** CSWSH; class-(a) fit.
  OSV lists no fixed version.

## Held back: disputed or no fix
- **CVE-2026-32617 - AnythingLLM (Mintplex-Labs/anything-llm).** "Permissable CORS
  policy"; advisory lists "Patched versions: None" and the record is disputed. Not
  a clean ground-truth entry. Revisit if it is confirmed and fixed.

## Rejected: real, but NOT in the VERA flaw class
These are genuine vulnerabilities but not origin/Host-validation, CORS, or
inert/sibling-asymmetric-control issues, so they do not belong in this benchmark.
- **CVE-2024-3135 - LocalAI.** Blanket absence of CSRF tokens (generic web-app
  CSRF), no Origin/CORS/WebSocket-transport nexus.
- **CVE-2026-77936 - letta-ai/letta.** Unauthenticated REST API via default
  compose.yaml; generic missing-auth, unfixed.
- **CVE-2026-26190 - Milvus (metrics port 9091).** Unauthenticated access to a
  management port; generic missing-auth, not a sibling-route origin/CORS case.
- **CVE-2025-64513 - Milvus proxy.** Authentication bypass; generic, not our class.
- **CVE-2025-63386 - langgenius/dify.** OSV summary empty; could not confirm class
  or fix. Re-check later.
- **CVE-2026-45832 and CVE-2026-45830 - ChromaDB (chroma-core/chroma).** OSV
  summaries empty; could not confirm class or fix. Re-check later.

## Method note
Verification used `https://api.osv.dev/v1/vulns/<id>` (aggregates NVD + GHSA +
ecosystem records). "Resolves" = HTTP 200 with a matching summary. Every added
entry still carries `author-verify before publication` for its source loci and
exact fixed version; a couple have advisory-vs-OSV version discrepancies noted in
the entry's provenance.
