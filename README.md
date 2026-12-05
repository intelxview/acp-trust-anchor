# ACP evidence signing key — public trust anchor

This repository exists for one purpose: to publish the fingerprint of the
Ed25519 key that signs IntelXview AI Control Plane decision evidence, in a
place an external reviewer can actually reach.

**Read [`TRUST-ANCHOR.md`](TRUST-ANCHOR.md).** It carries the fingerprint and
explains how to check it against an Ed25519-signed evidence pack (records
from before 2026-08-04 are HMAC-signed and cannot be checked this way).
[`TRUST-MODEL.md`](TRUST-MODEL.md) describes the four layers it sits in.

This repository contains five files: those two documents, this README, the
release signing public key, and `allowed_signers` — which pairs the key with
the principal `security@intelxview.com` so you can verify the tag without
retyping anything.

## Why this repository exists

Until 2026-08-05 the anchor lived only in our main repository, which is
private. Reviewers were told to verify a signed tag they could not retrieve —
an anonymous clone failed. The trust layer was, in practice, unreachable by the
people it was written for. An independent review found that, and this
repository is the fix.

## Verifying the tags

Each key has its own SSH-signed tag:

- `trust-anchor-ev-k3`: the **active** evidence signing key.
- `trust-anchor-mcp-release-a8cd62e3df6eec10`: the MCP server download signing key. **Withdrawn 2026-12-05; do not trust packages signed with it.** The tag is kept as the historical record of its fingerprint. No download key is active; a replacement will get its own tag.
- `trust-anchor-ev-k2`: the **withdrawn** evidence key. It is kept because a tag someone may already have verified should not move.

Take the tag-signing key from GitHub's record of the signing account, not from
this repository. GitHub serves that list, so the check does not depend on
anything IntelXview hosts:

```bash
git clone --quiet https://github.com/intelxview/acp-trust-anchor
cd acp-trust-anchor
curl -fsS https://api.github.com/users/atabbiruka/ssh_signing_keys \
  | jq -r '.[] | "security@intelxview.com " + .key' > /tmp/acp-signers-from-github
git -c gpg.ssh.allowedSignersFile=/tmp/acp-signers-from-github verify-tag trust-anchor-ev-k3
git -c gpg.ssh.allowedSignersFile=/tmp/acp-signers-from-github verify-tag trust-anchor-mcp-release-a8cd62e3df6eec10
```

Each must print `Good "git" signature`. Then read the fingerprints from the
tagged object (`git show trust-anchor-ev-k3:TRUST-ANCHOR.md`), not from the
working tree. `allowed_signers` in this repository is a convenience copy of
the same key, and it is discovery, not proof.

## What this does and does not establish

It **removes our domain from the trust path** — this is a GitHub account, not
`intelxview.com`, and the signing key is not the evidence key. It **substitutes
our GitHub account**. That is a different single point of trust, not the
absence of one.

It is **not** an external transparency witness. Nobody outside IntelXview
attests that this content existed at a point in time. Work towards that is
tracked internally; until it exists, treat this as the strongest anchor we
publish, not as independent corroboration.
