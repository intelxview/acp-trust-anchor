# ACP evidence signing key — trust anchor

This document publishes the fingerprint of the Ed25519 public key that signs
IntelXview AI Control Plane decision evidence. Its purpose is to let you
confirm that the public key shipped inside an evidence pack is **ours**, and
not one an attacker generated along with matching evidence.

Note the limit in that sentence. Matching this fingerprint does not establish
that the key belongs to IntelXview Limited as a legal entity — this anchor is
published from a GitHub account we control, so it moves the question rather
than answering it. `TRUST-MODEL.md` sets out why attribution needs the
contractual key schedule instead, and this document should not be read as
providing it.

> ### The active key is `ev-k3`
>
> **`ev-k3` has been the active signer since 2026-08-23.** Its fingerprint is
> in the schedule below and in the signed git tag `trust-anchor-ev-k3`. Verify
> the tag (see "Discovery versus trust") before relying on the fingerprint.
> **The signed tags authenticate the fingerprints only.** The explanatory text
> is maintained on the public repository's main branch and may be newer than
> the copy inside a tag; where the two differ, the text on main applies.
>
> **A fingerprint match against `ev-k2` is not verification of a current
> evidence pack.** `ev-k2` is withdrawn — see the schedule.

## The key schedule

Each key below is published with its state. **The state is the point**: a
signature made under a withdrawn key is not evidence of origin, and until
this change was deployed (written 2026-09-03, shipped from card #6242) this
document named a single key with no state at all, so a reader
had no way to tell the two apart.

| Key id | Algorithm | Signed from | Signed until | State | SPKI SHA-256 fingerprint |
|---|---|---|---|---|---|
| `ev-k2` | Ed25519 | 2026-08-04 | 2026-08-23 | **Withdrawn** | `05ba016c7e7db42bd8b5b99d593117a8d32e9217f55bffb3d87007073b69fb51` |
| `ev-k3` | Ed25519 | 2026-08-23 | — | **Active** | `aff6735e6cd367a08b709e2dda953f812e1e30210d60d0b89149762c2c88fa75` |

`ev-k3`'s raw public key is
`6e962371ab78d9aaedc4eb27383c23d4a01c761db0172a74217c6a0431c516ba`.
`ev-k2`'s raw public key is
`eee8a10f17176877ca181c96b2798690331ac5b44a7f243c554b94077d96b371`.

**What "withdrawn" means here.** The private half of `ev-k2` appeared in an
operator session on 2026-08-23 and was withdrawn from the keyring that same day.
Records it signed have not been altered and still verify arithmetically — but
anyone who obtained that key could have produced them, so they are **not proof
of origin**. `/.well-known/acp-verification-key.json` marks the key
`"status": "withdrawn"`, and the offline verifier reports rows signed under it
as `PASS WITH WITHDRAWN SIGNING KEY — NOT PROOF OF ORIGIN` rather than as a
clean pass.

## Where this document is published

This file is mirrored on the main branch of the **public** repository
`https://github.com/intelxview/acp-trust-anchor`. The mirror is updated after
each change here is approved, so it can lag; do not assume the two are
identical, and where they differ on a key's state, treat the key as not
active. Each
key also has a signed tag there (`trust-anchor-<key-id>`). A tag fixes the
fingerprint at the time it was signed; the prose inside a tag is not updated
afterwards, so read fingerprints from the tag and explanations from main. That repository is readable anonymously — no account, no
credentials — and it is the copy an external reviewer should use.

Until 2026-08-05 the anchor existed only in our private main repository. The
evidence pack instructed reviewers to verify a signed tag they could not
retrieve; an anonymous clone failed. An independent reviewer found it after
eleven rounds had missed it, because every previous run stopped at the
placeholder-key guard before reaching the clone.

The `trust-anchor-ev-k2` tag in the private repository is deliberately
unchanged and has not been re-issued: an object someone may already have verified should not move.

## Check it yourself

From the `acp-verification-key.json` in any Ed25519-signed evidence pack
(see "Scope": records before 2026-08-04 are HMAC-signed and cannot be checked
this way). **Resolve the key by
its declared state, never by a hardcoded id** — the id changes at every
rotation, and this command must keep selecting the key that signs today:

```bash
set -euo pipefail
# 0. The two values the signed trust anchor publishes for the ACTIVE key.
#    If the anchor has no fingerprint for it, EXPECTED_FPR stays empty: STOP.
EXPECTED_KEY_ID="ev-k3"
EXPECTED_FPR="aff6735e6cd367a08b709e2dda953f812e1e30210d60d0b89149762c2c88fa75"
[ -n "$EXPECTED_FPR" ] || { echo "no published anchor for active key $EXPECTED_KEY_ID — STOP"; exit 2; }

# 1. Select the ACTIVE key; refuse unless there is exactly one.
KEYRING=acp-verification-key.json
ACTIVE_COUNT=$(jq '[to_entries[] | select(.value.status == "active")] | length' "$KEYRING")
[ "$ACTIVE_COUNT" = "1" ] || { echo "expected exactly 1 active key, found $ACTIVE_COUNT — STOP"; exit 1; }
KEY_ID=$(jq -r 'to_entries[] | select(.value.status == "active") | .key' "$KEYRING")
PUB=$(jq -r 'to_entries[] | select(.value.status == "active") | .value.public' "$KEYRING")
ALG=$(jq -r 'to_entries[] | select(.value.status == "active") | .value.alg' "$KEYRING")

# 2. The active key must be the one the anchor names.
[ "$KEY_ID" = "$EXPECTED_KEY_ID" ] || { echo "active key is $KEY_ID but the anchor names $EXPECTED_KEY_ID — STOP"; exit 1; }
[ "$ALG" = "ed25519" ] || { echo "active key $KEY_ID has alg $ALG, not ed25519 — STOP"; exit 1; }
printf '%s' "$PUB" | grep -Eqx '[0-9a-f]{64}' || { echo "public key for $KEY_ID is not 64 lowercase hex characters — STOP"; exit 1; }

# 3. Its SPKI SHA-256 fingerprint must equal the anchored one.
FPR=$(printf '302a300506032b6570032100%s' "$PUB" | xxd -r -p | sha256sum | cut -d' ' -f1)
[ "$FPR" = "$EXPECTED_FPR" ] || { echo "fingerprint $FPR for $KEY_ID does not match the anchor $EXPECTED_FPR — STOP"; exit 1; }
echo "MATCH: $KEY_ID $FPR"
```

Fill `EXPECTED_KEY_ID` and `EXPECTED_FPR` from the **Active** row of the key
schedule above (or from the signed tag in the public mirror). While that row
has no fingerprint, `EXPECTED_FPR` stays empty and the command stops with exit
code 2. That is deliberate: there is nothing yet to compare against.

The command prints `MATCH` and exits 0 **only** when all of these hold. Any
other outcome stops with a non-zero exit code; do not fall back to another key.

* **Exactly one key is `active`.** None, or more than one, means the keyring is
  not in a state this procedure can interpret.
* **The active key id is the one the anchor names.** A different id means the
  keyring and the anchor disagree: either we rotated without publishing an
  anchor, or the keyring is not ours.
* **Its fingerprint equals the anchored fingerprint.** A mismatch for the
  anchored key id means **the key shipped with the pack is not the key we
  published**, so do not trust the pack's signatures.
* **No anchor is published for the active key (exit 2).** That is our defect,
  not evidence of tampering. Stop and request the fingerprint through a channel
  you already trust.

Only if the fingerprint for the active key id is published *and* does not match
should you conclude that **the key shipped with the pack is not ours**. This
command checks the key, not the signatures: verify the pack's signatures
against the matching key with the offline verifier before relying on them.

> **Why this is not `jq -r '."ev-k2".public'` any more.** It was until this
> change, although `ev-k2`'s private half had been withdrawn on 2026-08-23.
> Following the instruction verbatim resolved the withdrawn key and produced a
> clean PASS — a false assurance generated by our own documentation. An auditor
> who deviated and substituted the live key instead hit the "was not signed by
> us — stop" line above, against genuine evidence. Selecting by state rather
> than by name removes both failures.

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

Published 2026-08-05, and **stale**: it still names `ev-k2`, which was
withdrawn on 2026-08-23. Reissuing it for `ev-k3` is an outstanding operator
action; the signed `trust-anchor-ev-k3` tag, not this record, is the anchor.

```
acp-trust-anchor.intelxview.com. TXT
  "v=acp-trust-anchor1; key=ev-k2; alg=ed25519;
   spki-sha256=05ba016c7e7db42bd8b5b99d593117a8d32e9217f55bffb3d87007073b69fb51;
   anchor=git-tag:trust-anchor-ev-k2; note=discovery-only"
```

Read it with `dig +short TXT acp-trust-anchor.intelxview.com`. **Until it is
reissued for `ev-k3`, treat this record as a pointer to a withdrawn key**, not
as corroboration of anything currently signing. It was never corroboration in
the first place — see the heading — but a stale discovery record pointing at a
withdrawn key is worse than none.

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

**The web page and the DNS record are discovery mechanisms, not proof.** Both
reduce to control of `intelxview.com`. An attacker holding our DNS or Cloudflare
account could change both at once — they are two *paths* to the same root, not
two roots. Do not treat agreement between them as corroboration; it is one
source quoted twice.

**Trust is established by the signed anchor below**, which does not share that
root. Use the page or DNS to *find* the fingerprint quickly; confirm it against
the signed tag before you rely on it for anything that matters.

Verify the git anchor, taking the tag-signing key from GitHub's record of our
account rather than from us. GitHub, not IntelXview, serves that list, so this
check does not rely on `intelxview.com`, this page or the repository content:

```bash
set -euo pipefail
git clone --quiet https://github.com/intelxview/acp-trust-anchor
cd acp-trust-anchor
# Signing keys GitHub has verified for the account that signs our anchor tags.
curl -fsS https://api.github.com/users/atabbiruka/ssh_signing_keys \
  | jq -r '.[] | "security@intelxview.com " + .key' > /tmp/acp-signers-from-github
git -c gpg.ssh.allowedSignersFile=/tmp/acp-signers-from-github \
  verify-tag trust-anchor-ev-k3          # must print: Good "git" signature
git show trust-anchor-ev-k3:TRUST-ANCHOR.md | grep aff6735e6cd367a08b709e2dda953f812e1e30210d60d0b89149762c2c88fa75
```

Read the fingerprint from the **tagged object** (`git show <tag>:TRUST-ANCHOR.md`),
not from the working tree or this page.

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
- **Nothing here attests that a decision was correct.** It binds evidence to
  a published key, and the key to the account that signs these tags, not to
  IntelXview Limited as a legal entity (see the note at the top). Correctness
  of judgement is a different question entirely.

## Key rotation

**Every Ed25519 key that has signed evidence is published here, with its state** (the older HMAC key is not, because publishing it would allow forgery). When
a key is rotated, this file, the `/trust` page and the DNS record are meant to
be updated together, and a new signed tag is created for the new key. On
2026-12-05 the DNS record still names `ev-k2`: treat DNS as stale until it
names `ev-k3`, and rely on the signed tag. The previous tag
stays in place: it remains the anchor for evidence signed under the old key.

This reverses the previous policy, which was *"only the currently active key is
published here"*. That policy was wrong twice over, and the second way is a
security defect rather than an inconvenience:

1. A reader holding evidence signed by a rotated-out key had to contact us for
   its fingerprint — so the one document meant to make verification
   self-service did not cover most of the evidence in existence.
2. Worse, the page did not in fact hold the *active* key. `ev-k2` was published
   as "the currently active key" from 2026-08-04 and stayed published after its
   private half was withdrawn on 2026-08-23 and `ev-k3` took over. A policy of
   publishing one unlabelled key gives a reader no way to detect that it has
   gone stale — the page looks identical either way.

A published state is what makes the difference visible. Publishing every key is
what makes the page usable for the evidence people actually hold.

## MCP server download signing key (a separate key)

No MCP server download signing key is active. The download on `/mcp` is
paused, and stays paused until a replacement key is published here.

The download key is separate from the evidence keys: a match here says nothing
about evidence, and the evidence keys above say nothing about the download.

| Key id | Algorithm | Used | State | SPKI SHA-256 fingerprint |
|---|---|---|---|---|
| `mcp-release-a8cd62e3df6eec10` | Ed25519 | rehearsal runs only (our release records show no production release signed with it) | **Withdrawn 2026-12-05** | `150746698aaafec077cdb59dfda910021b7aeb736ada4e6ee27e48275f62a022` |

**Why it was withdrawn.** The private half was created on 2026-09-09 and kept
in a secrets store that had no access log, so we cannot show who could have
read it. Until 2026-12-05 it was also readable by any branch build of our
release pipeline. Our release records show no production package signed
with it, and we have no record of any customer holding a package that depends
on it. **Do not trust any package signed
with this key.**

Its signed tag `trust-anchor-mcp-release-a8cd62e3df6eec10` stays in the public
mirror as the historical record of the fingerprint; it does not make the key
valid.

A replacement key will be listed here, with its own signed tag, once its
custody has been verified. Only then will downloads resume, each with an
Ed25519 signature you can check with `openssl pkeyutl -verify`.

Packages published before 2026-12-05 carried an HMAC "signature" made with a
public key, so anyone could forge it. They cannot be verified.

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

This is **not** an evidence key (`ev-k2`, `ev-k3`). The two are unrelated keys with unrelated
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

The output must equal the SPKI fingerprint above. If it does not, the key
shipped with the pack is not the key this section publishes.

### What a passing demonstration establishes

The steps above establish only that the key shipped with the sample pack is
the demonstration key published here. Checking the records' signatures, the
hash chain and the signed chain head is done with the offline verifier that
ships with the pack; only that run demonstrates the mechanism.

It does **not** establish production-key custody, and it does **not** establish
that IntelXview Limited is the holder of any key here. As with the evidence keys, this
document is published from an account we control, so matching a fingerprint
demonstrates key control rather than legal identity. `TRUST-MODEL.md` sets out
why attribution needs the contractual key schedule instead.
