# ACP evidence signing key — public trust anchor

This repository exists for one purpose: to publish the fingerprint of the
Ed25519 key that signs IntelXview AI Control Plane decision evidence, in a
place an external reviewer can actually reach.

**Read [`TRUST-ANCHOR.md`](TRUST-ANCHOR.md).** It carries the fingerprint and
explains how to check it against any evidence pack.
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

## Verifying the tag

The tag `trust-anchor-ev-k2` is SSH-signed. To check it:

```bash
git clone --quiet https://github.com/intelxview/acp-trust-anchor
cd acp-trust-anchor

# Verify against a key you obtained through a channel you already trust.
# acp-release-signing-key.pub in this repo is DISCOVERY, not proof: we control
# this repository, so a reader who takes the key from here is trusting us. Use
# it to check the mechanism; use an independently obtained copy to establish
# ownership.
# This repository ships allowed_signers with the organisational principal.
cp allowed_signers /tmp/acp-allowed-signers

git -c gpg.ssh.allowedSignersFile=/tmp/acp-allowed-signers \
    verify-tag trust-anchor-ev-k2
```

## What this does and does not establish

It **removes our domain from the trust path** — this is a GitHub account, not
`intelxview.com`, and the signing key is not the evidence key. It **substitutes
our GitHub account**. That is a different single point of trust, not the
absence of one.

It is **not** an external transparency witness. Nobody outside IntelXview
attests that this content existed at a point in time. Work towards that is
tracked internally; until it exists, treat this as the strongest anchor we
publish, not as independent corroboration.
