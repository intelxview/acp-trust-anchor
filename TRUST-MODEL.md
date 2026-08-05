# ACP evidence trust model

This document explains **what a reviewer can conclude from ACP evidence, and
what makes each conclusion possible**. It is written for auditors, regulated
customers and their reviewers, and it is deliberately explicit about where each
guarantee stops.

The model is built in four layers. Each answers a different question, each can
be strengthened without disturbing the others, and **each is useless without
the one below it**.

| Layer | Question it answers | Mechanism | Status |
|---|---|---|---|
| 1. Integrity | Has this record changed since it was signed? | Ed25519 signature over a hash-chained canonical payload | **Live** |
| 2. Discovery | Where do I find the key I should check against? | `/trust` page, DNS TXT | **Live** — both published 2026-08-05; discovery only, both under our domain control |
| 3. Attribution | Whose key is it? | Contractual key schedule; OV certificate to follow | **Contractual only** |
| 4. Transparency | Could a key have been swapped without anyone noticing? | Public append-only log (Sigstore/Rekor) | **Not built** — #498 |

A reviewer who stops after layer 1 has proved that *a* key signed a
self-consistent record. That is worth having and it is not attribution.

---

## Layer 1 — Integrity

**What it establishes.** The signed payload of a record is canonically
unchanged since signing, each record commits to its predecessor, and the record
cannot be relabelled onto a different decision.

**How.** `payload_hash = SHA-256(parent_hash_ascii || canonical_json(payload))`,
signed with Ed25519. `canonical_json` is fixed by
`CANONICAL-JSON-SPEC.md` (shipped in the evidence pack; not in this repository) —
a written specification, not whatever a JSON library happens to emit. Both
`decision_id` and `signer_key_id` are inside the signed payload, so a record
cannot be re-attributed to another decision or another key.

**Assurance to an auditor.** Reproducible with `openssl`, `jq` and `sha256sum`
alone. No ACP software is involved, so the auditor is not being asked to trust
our verifier.

**Where it stops — three limits, stated because a reviewer will find them:**

1. **Completeness is attested, not witnessed.** This limit has moved. Tail
   truncation *was* undetectable — a hash chain authenticates predecessors and
   nothing committed to the last record. Since `v0.31.44` an export carries an
   Ed25519-signed chain head, and since `v0.31.47` the verifier **fails** when
   it is absent, so records removed after an export was produced are detectable
   (issue #500, closed). What remains is narrower and still real: the head is
   our own attestation of the tip, so it cannot establish that we chose an
   honest tip *at* the moment of export. That needs a witness outside ACP —
   issue #498, not built.
2. **Only the payload is signed.** Fields outside the signed payload, at row or
   envelope level, are unattested. They are now structurally constrained —
   unknown fields are rejected by name, and bundle `tenant_id` and `row_count`
   are cross-checked against the signed head — but a schema check is not a
   cryptographic one. Note that the record's `chain_seq` moved *inside* the
   signed payload in `v0.31.49`, so ledger position is attested for records
   written from that release and not for earlier ones.
3. **Canonical, not byte-for-byte.** Whitespace and member order may differ
   from what was signed without affecting the result. That is what makes the
   check portable, but "unchanged" means canonically unchanged.

## Layer 2 — Discovery

**What it establishes.** Almost nothing on its own, and that is the point.

The `/trust` page and the DNS TXT record are **convenient ways to find** the
key fingerprint. They are not proof of anything. Both reduce to control of
`intelxview.com` — the same Cloudflare account, and the zone is not
DNSSEC-signed. An attacker holding that account changes both simultaneously.

**Do not treat agreement between the page and the DNS record as
corroboration.** It is one source quoted twice.

Discovery exists because a reviewer needs to find the value quickly. Trust
comes from layer 3.

## Layer 3 — Attribution

**What it establishes.** That the key belongs to **IntelXview Limited**
(company number 17186807), a legal person who can be held to it.

This is the layer that converts "some key signed this" into "IntelXview signed
this", and it cannot be produced by cryptography. Attribution is an assertion
by a party with standing, and it needs a mechanism outside the software.

### 3a. Contractual key schedule — live

The *Evidence Signing Key Schedule*, annexed to the customer agreement and
signed by an authorised signatory, identifies the key by fingerprint and states
that it is IntelXview Limited's evidence signing key.

**Assurance to a regulated customer.** Strong, and legally meaningful: the
statement is a contractual term, so misattribution is a breach rather than an
embarrassment. It also names a counterparty who is accountable for the evidence
under the agreement.

**Where it stops.** It binds only to parties who hold the Schedule. A regulator
reviewing that customer's records, or any third party, has no way to check it.

### 3b. Organisation-validated certificate — planned (#498)

A certificate issued to IntelXview Limited after a certificate authority
validates the company registration, used to sign the trust anchor.

**Assurance it adds.** Attribution becomes checkable by **anyone**, with no
contract and no prior relationship — which is the case that matters when a
regulator, rather than our customer, is the one asking.

### Interim signed-tag anchor

Until 3b lands, the fingerprint is published in
[TRUST-ANCHOR.md](TRUST-ANCHOR.md) under a signed git tag. That removes the
*domain* from the trust path, which is a real improvement over layer 2.

**It is not attribution.** It substitutes our GitHub account and an SSH key,
and nothing in it connects either to the legal entity. Treat it as a
tamper-evident publication channel, not as proof of ownership.

## Layer 4 — Transparency

**What it would establish.** That the fingerprint we publish is the same one
everybody else was shown, and that it cannot be changed retroactively without
leaving a public trace.

**Why it is a separate layer.** Layers 1–3 are all assertions *by us*, verified
against material *we* supply. Even a perfect certificate proves only that a CA
validated us once. Transparency changes who is watching: entries in a public
append-only log such as Sigstore/Rekor are **witnessed by parties with no stake
in our claims**, so a silent substitution becomes publicly detectable rather
than merely prohibited.

**Assurance it adds for an auditor.** It answers the question the other layers
cannot: *"how would anyone know if this had been swapped?"*

**Not built.** Tracked in #498.

---

## Adding a layer without changing the model

The layers are deliberately independent, so that adding one does not require
re-issuing evidence or changing how anything below it is verified.

Three properties make that work:

1. **Evidence never references a discovery, attribution or transparency
   channel.** A signed record commits to `signer_key_id` and nothing else about
   how that key is published. Records signed today remain valid unchanged when
   layers 3b and 4 arrive.
2. **Verification is layered, not interleaved.** The published walkthrough
   completes layer 1 offline and reports its own verdict, then attempts
   attribution separately and reports `KEY OWNERSHIP NOT ESTABLISHED` if it
   cannot. A new layer adds a step; it does not modify earlier ones.
3. **Each layer names the key by the same fingerprint.** The SPKI SHA-256
   fingerprint is the join across all four. Adding Rekor means publishing that
   same value in one more place — not introducing a new identifier that would
   have to be reconciled.

**Concretely, adding Sigstore/Rekor is additive:** publish the existing
fingerprint to the log, add one verification step to the walkthrough, and add a
row to the table at the top of this document. No change to the evidence format,
the canonical JSON specification, the signing path, the key schedule, or any
record already issued.

## What a reviewer should conclude today

| Reviewer | Can establish | Cannot establish |
|---|---|---|
| Contracted customer with a key schedule | Integrity **and** attribution to IntelXview Limited | Export completeness; that the key was never compromised |
| Any other reviewer | Integrity relative to a key | That the key is ours |
| Regulator reviewing a customer's records | Integrity; attribution only via the customer's schedule | Independent attribution, until #498 lands |

If a document of ours ever suggests otherwise, that document is wrong and we
would like to be told.
