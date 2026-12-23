# attestation-proxy

Small Rust HTTP sidecar for confidential workloads.

It serves guest attestation data, proxies KBS/CDH resource reads, and manages
storage ownership flows such as unlock, password change, and recovery.
Auto-unlock is hard-disabled: legacy `auto-unlock` mode instances boot locked
and unlock only with the owner password, and no code path creates, refreshes,
or decrypts a sealed seed copy. A legacy sealed copy without a password
envelope keeps the instance locked — it can never be claimed over or
replaced; mnemonic recovery (`POST /recover`) is the owner's way back.

## Main endpoints

- `GET /health`
- `GET /status`
- `GET /.well-known/confidential/guest-resources` — guest memory and root filesystem figures; requires a CAP-signed token
- `GET /v1/attestation?nonce=<base64-32B>&domain=<host>&leaf_spki_sha256=<hex-or-base64-32B>`
- `GET /v1/attestation/info`
- `GET /.well-known/confidential/proof-bundle?nonce=<base64url-32B>`
- `GET /.well-known/confidential/proof-material/<sha256-hex>`
- `GET /cdh/resource/<path>`
- `POST /unlock`
- `POST /change-password`
- `POST /recover`
- `POST /enable-auto-unlock` — always refused with `403 {"error": "auto_unlock_disabled"}` before any secret is read or written
- `POST /disable-auto-unlock` — password-authenticated cleanup that removes the legacy `seed-sealed` copy and preserves the password envelope
- `POST /receipts/sign`

The full cross-repo runtime contract lives in
[`enclava-tenant-manifests/docs/ATTESTATION-PROXY-CONTRACT.md`](../enclava-tenant-manifests/docs/ATTESTATION-PROXY-CONTRACT.md).

## Bootstrap diagnostics

While the enclava-init ready sentinel does not report ready, `GET /status`
may additionally include a bounded, structured `bootstrap_error` object
sourced from the enclava-init error file:

```json
{
  "error": "acme_rate_limited",
  "terminal": true,
  "retry_after": "2026-09-09T12:34:56Z"
}
```

`error` is one of the exact recognized codes `acme_rate_limited`,
`acme_certificate_issuance_failed`, or `enclava_init_failed`; `terminal` is
always `true` (a terminal bootstrap failure); `failed_step` is emitted ONLY
for the generic `enclava_init_failed` code and only when the error file
carried an exact step literal from the fixed init vocabulary
(`tls_decode_failed`, `tls_validate_failed`, `tls_write_failed`,
`tls_handoff_failed`, `bind_sentinel_failed`, `bind_source_failed`,
`bind_target_create_failed`, `bind_mount_failed`) — an instrumented failing
step for operators, absent otherwise (a broker failure never carries one).
The key is omitted, not `null`, when no step is present; `retry_after` is
`null` or a
validated canonical RFC3339 UTC deadline (`YYYY-MM-DDTHH:MM:SSZ`, seconds
`00`-`59` — leap seconds and offsets are not canonical broker output and are
rejected — exactly as emitted by the broker chain). The proxy independently
re-checks the producer-side bound at its own observation time; a deadline
more than 365 days in the future, or any otherwise-invalid `retry_after`
value, degrades to `null` while the recognized safe terminal code is
retained. Elapsed deadlines are preserved verbatim: the failure stays
terminal and a retry may be attempted separately; the proxy never retries
certificate issuance itself. Only
the first 4 KiB of the error file are read, and it is never deserialized
unbounded. Legacy free-form text, unknown codes, malformed, oversized, or
unreadable error files collapse to the generic terminal `enclava_init_failed`
diagnostic; raw file content, provider prose, and extra fields are never
echoed into status responses or error strings. A ready process never reports
a stale `bootstrap_error`, and recovery clears the stale error file before
sending a new owner seed. The diagnostic is informational only and grants no
authorization.

### Last recorded init stage

While enclava-init has not reported ready, `GET /status` may additionally
include `last_init_stage`: the last phase recorded by enclava-init in its
fixed-vocabulary stage file (for example `"waiting for owner seed"`). The
same allowlisted phase is attached as `last_init_stage` inside the
`bootstrap_error` object while a recorded failure is reported. The field is
an unattributed diagnostic only: the stage file persists across init
container restarts within the pod, so the phase may be from a previous
attempt; it names a LAST RECORDED step, never current truth, carries no
causality for the failure, and never feeds readiness or security decisions.
Only an exact match of the fixed producer vocabulary is ever surfaced —
unknown, malformed, oversized, or non-UTF-8 stage content is omitted, never
echoed. A ready process serves no stage diagnostic and skips the stage-file
read. The stage path is derived from the ready sentinel path (producer
defaults `/run/enclava/init-ready` and `/run/enclava/init-stage` share the
init surface directory); an empty ready path disables the readiness
feature and with it this diagnostic.

## Guest resource figures

Container images are unpacked into a filesystem held in guest memory, and what
containers write to their root filesystems is stored there as well, so both
count against the VM's RAM.
`GET /.well-known/confidential/guest-resources` returns one sample of how much
of that filesystem and of guest memory is in use:

```json
{
  "sampled_at": "2026-12-23T08:00:00.000000+00:00",
  "memory_total_mib": 784,
  "memory_available_mib": 302,
  "rootfs_total_mib": 392,
  "rootfs_used_mib": 372
}
```

- `memory_total_mib` and `memory_available_mib` are `MemTotal` and
  `MemAvailable` from `/proc/meminfo`, which is guest-wide inside the
  container.
- `rootfs_total_mib` and `rootfs_used_mib` come from `statvfs` on `/`. The
  proxy's root is an overlay on the filesystem that holds every unpacked
  image and every container's writable layer, so they are the size and usage
  of that shared filesystem, not of the proxy's own image.
- All four are whole MiB, rounded down. A figure that cannot be read is
  `null`; the others are still reported and the route still answers `200`.
- `sampled_at` is the guest's UTC time at the read. Every request reads the
  figures again; nothing is cached.

The route requires `Authorization: Bearer <token>`: a CAP-signed token for this
instance with the `guest-resources:read` scope, verified against
`CAP_API_SIGNING_PUBKEY` like the config and teardown tokens. Any other request
is refused with `{"error": "jwt_auth_failed", "detail": "<reason>"}` before a
figure is read: `401` or `403`, or `500` when no signing key is configured. A
config or teardown token does not open it, and its token opens neither of
those routes. It is served on both listeners and in every ownership state,
because images are unpacked when the pod starts, before the owner unlocks.

`GET /status` is unauthenticated and does not carry these figures. They are
guest-wide totals (nothing per process, nothing read from tenant files, no
paths, no names), but they follow what the workload does: available memory
moves with its activity, and the filesystem figures reflect the size of its
image and what its containers write.

## Attestation REPORT_DATA binding

`GET /v1/attestation` rejects caller-supplied `runtime_data`. Because this
proxy runs plain HTTP behind Caddy and cannot extract the TLS leaf certificate
itself, callers must provide `nonce`, `domain`, and `leaf_spki_sha256`.

The proxy computes SNP `REPORT_DATA` locally:

- bytes `0..32`: CE-v1 SHA-256 transcript hash over
  `purpose=enclava-tee-tls-v1`, `domain`, 32-byte `nonce`, and
  `leaf_spki_sha256`
- bytes `32..64`: `SHA256(raw 32-byte Ed25519 receipt public key)`

Only those 64 computed bytes are base64-encoded and forwarded to AA as
`runtime_data`.

## Independent proof bundle

The reserved proof route returns `application/vnd.enclava.proof-bundle.v1`,
`Cache-Control: no-store`, and credential-free CORS. It derives the HTTPS host
from the ingress request, requires that host in the mounted signed deployment
descriptor, reads the public ingress leaf certificate internally, and never
accepts caller-supplied policy, domain, SPKI, or runtime data.

The route answers the v2 bundle when the request's `Accept` header lists
`application/vnd.enclava.proof-bundle.v2` (q-values are not read), and
answers v1 — byte-identically to before — otherwise.

Static evidence is read from
`PROOF_MATERIAL_PATH` (default
`/etc/enclava-verification/verification-material.ce`) and the current public
TLS certificate from `PROOF_TLS_CERT_PATH` (default
`/run/enclava/public-tls/certificates/tls.crt`). `AMD_KDS_PRODUCT` defaults to
`Genoa` and remains configurable for other SNP hardware.
`AMD_KDS_CRL_MAX_BYTES` defaults to 120000 and may be lowered, but cannot be
raised beyond the proof bundle's public endorsement limit. Failed endorsement
fetches emit an `amd_endorsements_unavailable` JSON event for log-based alerts.

The v2 response is about 2 KB: it carries the quote, the caller's
inclusion proof (`nonce_tree_size`, `nonce_leaf_index`,
`nonce_inclusion_path`), and three SHA-256 digests
(`tls_leaf_sha256`, `amd_endorsements_sha256`, `static_material_sha256`)
instead of the material itself. Requests that arrive while the proxy
waits for its next quote turn share one quote whose report data binds the
RFC 6962 root over their challenges, up to 16,384 per quote. The full
field table lives in cap `docs/verification/contracts-v2.md`.

The material route returns a named blob as `application/octet-stream`
with `Cache-Control: public, max-age=31536000, immutable` and
credential-free CORS, or `404`. The proxy keeps serving the last two
digests of each kind, so a response issued just before a certificate
renewal or CRL refresh can still be completed. A `404` for a digest that
a response named means the proxy no longer holds that blob (it left the
two-digest window, or the proxy restarted and has not produced a quote
since); request a new bundle. The route is reachable while the instance
is locked, like the proof-bundle route.

Quote pacing is shared by every route that produces a quote (v2 batches,
v1 bundles, `GET /v1/attestation`): at most one quote in flight and at
most one quote start per 100 ms per proxy; a request that arrives when
the proxy has been idle that long starts at once. Under load turns
alternate between the v2 batch and one single-quote request, and among
single-quote requests the attestation route goes before v1 bundles. A
request whose turn does not come within 5 seconds receives
`429 {"error":"quote_busy"}` without `Retry-After`.

The v1 windows stay: 120 requests per source per minute and 600 total
per minute, refused with `429 {"error":"rate_limited"}` and
`Retry-After` set to the seconds until the window has room; sustained
v1 throughput is therefore at most 10 bundles per second.

v2 has no per-source or per-minute window: a full batch answers
`429 {"error":"batch_full"}` with `Retry-After: 1`. One quote serves the
whole batch, so v2 throughput does not depend on quote rate.

The 20-second end-to-end generation timeout is unchanged.

The deployment topology terminates public TLS in Caddy in the same pod and
forwards the request to this listener over loopback. Only loopback peers are
trusted to supply `X-Forwarded-For`; a non-loopback peer is rate-limited by its
socket address and cannot spoof the header.

The passthrough edge proxy in front of the pod does not forward the client
address, so Caddy reports the proxy's cluster-internal address for every client. A source address
that is not publicly routable (private, shared address space, loopback,
link-local, unique local) is therefore not treated as one source: it counts
only against the 600-per-minute total. The per-source window applies once a
publicly routable client address reaches the proxy.

## Receipt signing

`POST /receipts/sign` signs workload lifecycle receipts with an Ed25519 key
created inside the running pod. Requests use:

```json
{
  "receipt_type": "rekey",
  "app_id": "app-id",
  "resource_path": "default/app-id-owner/workload-secret-seed",
  "new_value_sha256": "64 lowercase or uppercase hex chars"
}
```

Supported `receipt_type` values are `rekey`, `teardown`, and
`unlock_mode_transition`. The response includes `receipt.pubkey`,
`receipt.pubkey_sha256`, `receipt.payload_canonical_bytes`, and
`receipt.signature`; `payload_canonical_bytes` is CE-v1 TLV and is the exact
message signed by Ed25519.

Teardown uses `DELETE` with `If-Match: *`. A KBS 404 or conditional 412 means
the resource is already absent and completes deletion, including cache eviction.
PUT conflicts, authorization failures and receipt-attestation failures still fail.

## Local development

Run tests:

```bash
cargo test
```

Run locally:

```bash
cargo run
```

By default the internal HTTP server listens on `127.0.0.1:8081`; the attested
TLS listener binds `0.0.0.0:8443`. Override them separately with
`ATTESTATION_BIND` and `ATTESTATION_TLS_BIND`.

When Trustee KBS is exposed over an internal CA, set `KBS_RESOURCE_URL` to the
HTTPS `/kbs/v0/resource` endpoint and provide either `KBS_RESOURCE_CA_CERT_PEM`
or `KBS_RESOURCE_CA_CERT_PATH`.

### Ownership reads during KBS unavailability

A Trustee policy roll makes the KBS resource endpoint briefly unreachable.
At startup the ownership probe retries inside a bounded window (attempt
count, per-refresh cap, wall-clock deadline). Slow-but-successful
unclaimed polls restart that error window, so a hard total startup
deadline of 480s clamps the whole sequence (the earlier cap+window
analysis of ~390s did not account for that restart) — preserving the
CLI's 600s per-phase bootstrap budget its full margin including the ~60s
of boot before the proxy starts, and the 900s deploy health budget.
While the pod is unclaimed, any status/claim/unlock
poll whose ownership re-check cannot complete is answered with
`503 owner_seed_refresh_unavailable` and the pod stays unclaimed: a failed
check never serves a state answer and never releases a claim challenge or
seed material, whether the dependency is unavailable or denying the read.
Permanent request-path denials therefore never release a challenge or seed;
they persist as 503s until the KBS returns a legitimate result, while a
boot-time denial is latched terminal by the startup budget.

## Container image

Build the container image:

```bash
docker build -t attestation-proxy .
```

The Dockerfile builds a statically linked `x86_64-unknown-linux-musl` binary and
copies it into a minimal runtime image with CA certificates.
