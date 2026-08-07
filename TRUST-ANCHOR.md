# ACP evidence signing key — trust anchor

This document publishes the fingerprint of the Ed25519 public key that signs
IntelXview AI Control Plane decision evidence. Its purpose is to let you
confirm that the public key shipped inside an evidence pack is **the key this
anchor publishes**, and not one an attacker generated along with matching
evidence.

Note the limit in that sentence. Matching this fingerprint does not establish
that the key belongs to IntelXview Limited as a legal entity — this anchor is
published from a GitHub account we control, so it moves the question rather
than answering it. `TRUST-MODEL.md` sets out why attribution needs the
contractual key schedule instead, and this document should not be read as
providing it.

## The fingerprint

| Field | Value |
|---|---|
| Key id | `ev-k2` |
| Algorithm | Ed25519 (RFC 8032) |
| Raw public key | `eee8a10f17176877ca181c96b2798690331ac5b44a7f243c554b94077d96b371` |
| **SPKI SHA-256 fingerprint** | `05ba016c7e7db42bd8b5b99d593117a8d32e9217f55bffb3d87007073b69fb51` |
| Active from | 2026-08-04 |

## Check it yourself

From the `acp-verification-key.json` in any evidence pack:

```bash
PUB=$(jq -r '."ev-k2".public' acp-verification-key.json)

{ printf '302a300506032b6570032100%s' "$PUB" | xxd -r -p | base64 -w0 \
    | sed -e '1s/^/-----BEGIN PUBLIC KEY-----\n/' -e 's/$/\n-----END PUBLIC KEY-----/'
  printf '\n'; } > key.pem

openssl pkey -pubin -in key.pem -pubout -outform DER | sha256sum
```

The output must equal the SPKI fingerprint above. If it does not, **the pack
you hold was not signed by the key this anchor publishes** — stop and contact
us through a channel you already trust.

This document is layer 3's interim publication channel. For how it fits with
the other layers — integrity, discovery, attribution and transparency — and
what each one does and does not establish, see
[TRUST-MODEL.md](TRUST-MODEL.md).

## Discovery versus trust

These are not the same thing, and conflating them is the mistake this section
exists to prevent.

| Channel | Role | Root of trust |
|---|---|---|
| `https://controller.intelxview.com/trust` | **Discovery** — a convenient place to find the fingerprint. **Live since 2026-08-05** | Domain control + the CA system |
| DNS `TXT acp-trust-anchor.intelxview.com` | **Secondary discovery** — machine-readable. Published 2026-08-05 | Domain control (the same Cloudflare zone as the web page; **not** DNSSEC-signed) |
| **This file, in a signed git tag on GitHub** | **Trust** — the anchor you should actually rely on | A GitHub account and an SSH signing key that is neither the evidence key nor tied to our domain |

### The DNS record is discovery, not corroboration

Published 2026-08-05:

```
acp-trust-anchor.intelxview.com. TXT
  "v=acp-trust-anchor1; key=ev-k2; alg=ed25519;
   spki-sha256=05ba016c7e7db42bd8b5b99d593117a8d32e9217f55bffb3d87007073b69fb51;
   anchor=git-tag:trust-anchor-ev-k2; note=discovery-only"
```

Read it with `dig +short TXT acp-trust-anchor.intelxview.com`.

**It does not make this anchor independently verifiable, and we will not claim
it does.** The record is served from the same Cloudflare zone as
`controller.intelxview.com/trust`, and the zone is not DNSSEC-signed. Anyone
who controlled that account could change the page and the record together, so
agreement between them is one source quoted twice rather than two sources
agreeing. Its value is that it is machine-readable and quick to query — a
convenience, nothing more.

The record says so itself: it carries `note=discovery-only` and names the
signed tag as the anchor. **The signed git tag remains the authoritative source
of trust**, because the key that signs it is neither the evidence key nor tied
to our domain.

**Correction, 2026-08-05.** Earlier versions of this file named
`https://www.intelxview.com/trust`, which returns **404** — the page is served
from `controller.intelxview.com`. A reviewer following the old URL would have
found nothing and had no independent source to compare the fingerprint
against. The signed tag `trust-anchor-ev-k2` still carries the earlier text;
the tag's purpose is to attest the *fingerprint*, which is unchanged, so that
attestation remains valid and has deliberately not been re-issued.

**Note for readers of the public copy.** The paragraph above concerns the tag
in our *private* repository. The tag in *this* repository is a different object,
and it was **replaced twice during initial publication on 2026-08-05** — once
because the original message wrongly claimed this document was byte-identical
to the private copy, and once because this document and the tag message
disagreed about how many times it had been replaced.

Two honest caveats. Git does not retain the objects a force-pushed tag
previously pointed at, so **you cannot verify that history from this
repository** — you have our account of it and the current object, nothing more.
And we cannot know whether anyone fetched an earlier version; an earlier note
here asserted that nobody had, which was not something we could establish.

**2026-08-05, third replacement — signing identity.** The release-signing
identity published here moved from a personal address to
`security@intelxview.com`, an organisational mailbox. **No key changed.** The
same Ed25519 key signs this tag as before, and any signature you have already
verified remains valid; only the principal we publish alongside it changed.

An earlier version of this note said the tag "will not move again". That was a
promise we could not keep and should not have made — it moved for this
rotation. What we can say instead, and can be held to: **every replacement so
far has removed a statement that was untrue or published an identity that was
not organisational, and the fingerprint has been identical in every version.**
That fingerprint is the value the tag exists to attest, and it is the value you
should compare.

Why the principal is not a cryptographic claim: the principal is a label in the
allowed-signers file the *verifier* supplies. Publishing
`security@intelxview.com` states which identity we ask you to associate with
this key. It does not prove the mailbox controls it. The key comment and the
tagger recorded inside older Git objects still show the personal address, and
a reviewer inspecting raw objects will see that.

**The web page and the DNS record are discovery mechanisms, not proof.** Both
reduce to control of `intelxview.com`. An attacker holding our DNS or Cloudflare
account could change both at once — they are two *paths* to the same root, not
two roots. Do not treat agreement between them as corroboration; it is one
source quoted twice.

**Trust is established by the signed anchor below**, which does not share that
root. Use the page or DNS to *find* the fingerprint quickly; confirm it against
the signed tag before you rely on it for anything that matters.

Verify the git anchor:

```bash
git verify-tag trust-anchor-ev-k2
```

The signing key is `SHA256:M86Gi9cqW7xE0wvLnS3bbJFQN5S4eViAEbueDH4ZfZU`
(Ed25519). It signs releases; it never signs evidence. Compromising the
evidence key does not let an attacker forge this tag, and compromising this
tag does not let an attacker forge evidence.

## What this does and does not establish

**Establishes:** that the public key in an evidence pack matches the key we
have published, on channels an attacker would have to compromise separately.

**Does not establish, and we would rather say so:**

- **The DNS record is not signed.** `intelxview.com` does not currently use
  DNSSEC, so a TXT record is spoofable to a resolver that can be manipulated.
  It is discovery, never proof.
- **The HTTPS chain terminates at the CA system**, not at anything
  unconditional. If a certificate authority mis-issues for our domain, the page
  can be impersonated. This is the ordinary limit of web PKI and we are not
  claiming to be outside it.
- **The current anchor is a single vendor.** A signed GitHub tag removes the
  domain from the trust path, but substitutes our GitHub account and that
  platform. It is a materially different root, not an independently governed
  one. Moving the anchor to a public transparency log such as Sigstore/Rekor —
  append-only and operated by neither us nor a vendor we choose — is tracked
  and is the intended end state.
- **Nothing here attests that a decision was correct.** It binds a key to an
  organisation. Correctness of judgement is a different question entirely.

## Key rotation

**Only the currently active key is published here.** When a key is rotated,
this file, the `/trust` page and the DNS record are updated together, and a new
signed tag is created.

The consequence, stated plainly: if you hold evidence signed by a key that has
since been rotated out, this document will not carry the fingerprint you need.
Older evidence remains cryptographically valid — every key that has ever signed
stays in the verification keyring — but you would need to request the
fingerprint for that key from us directly. We accepted that trade for a page
that is unambiguous about which key is current.

## Scope

Only decision evidence for tenants created on or after 2026-08-04 is Ed25519
signed and independently verifiable. Evidence recorded before that date is
HMAC-signed: verifying it requires a shared secret that would also permit
forging it, so we do not publish one and do not claim those records are
independently verifiable.

## Demonstration keys

Keys in this section sign **sanitised public sample packs only**. They never
sign customer or production evidence, and evidence signed by them is not
production evidence. The separation is deliberate: signing synthetic records
with the production evidence key would make a demonstration
cryptographically indistinguishable from a real customer record, so a
demonstration gets its own key and its own fingerprint.

| Field | Value |
|---|---|
| Key id | `ev-demo-k1` |
| Algorithm | Ed25519 (RFC 8032) |
| Raw public key | `33b9f891f9640443f1a2c0affdcb112ab2ee6b32b6be9d080351046eb5ad0f77` |
| **SPKI SHA-256 fingerprint** | `8ccc4ca9d0b7be1a436f344df80e011a2b14bb81cfef9e400e3855ee5fda3a2d` |
| Active from | 2026-08-07 |
| **Scope** | **Sanitised public sample packs only — never customer or production evidence** |

This is **not** `ev-k2`. The two are unrelated keys with unrelated
fingerprints, and a pack signed by `ev-demo-k1` says nothing about custody of
the production evidence key.

The private half is held separately from production key material and is never
published.

### Check it yourself

The published pack ships its own public key. Confirm it is the key named here:

```bash
curl -sO https://www.intelxview.com/evidence/acp-ed25519-pack/verification-key.json
PUB=$(jq -r .public verification-key.json)

{ printf '302a300506032b6570032100%s' "$PUB" | xxd -r -p | base64 -w0 \
    | sed -e '1s/^/-----BEGIN PUBLIC KEY-----\n/' -e 's/$/\n-----END PUBLIC KEY-----/'
  printf '\n'; } > demo-key.pem

openssl pkey -pubin -in demo-key.pem -pubout -outform DER | sha256sum
```

The output must equal the SPKI fingerprint above. If it does not, the pack you
hold was not signed by the key this section publishes.

### What a passing demonstration establishes

It establishes the **mechanism** and the **public verification journey**: that
records carry Ed25519 signatures, that the hash chain recomputes, and that a
signed chain head detects truncation.

It does **not** establish production-key custody, and it does **not** establish
that IntelXview Limited is the holder of any key here. As with `ev-k2`, this
document is published from an account we control, so matching a fingerprint
demonstrates key control rather than legal identity. `TRUST-MODEL.md` sets out
why attribution needs the contractual key schedule instead.
