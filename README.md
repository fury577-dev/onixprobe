# onixprobe

A black-box, differential security conformance harness for **Beckn ONIX** adapters.

`onixprobe` boots real `beckn-onix` adapter containers against local mock registry and downstream services, sends signed Beckn requests, and checks whether the adapter enforces the security controls added in the November 2026 `v1.9.5` security release.

The default run compares:

- **fixed:** `fidedocker/onix-adapter:1.9.5`
- **baseline:** `fidedocker/onix-adapter:1.9.4`

All traffic is local. The harness never contacts a live Beckn/ONDC network, public internet host, or cloud metadata endpoint.

> Unofficial community project. Not affiliated with or endorsed by Beckn or ONDC.

## Current result (2026-12-28)

Using the images and configuration in this repository:

```
fixed conformance:       18/18 passed
baseline controls:       4/4 passed
baseline differentials:  14/14 reproduced
exit code:               0
```

## Quick start

Requirements:

- Go 1.24+
- Docker
- Both adapter images pulled locally:

```bash
docker pull fidedocker/onix-adapter:1.9.5
docker pull fidedocker/onix-adapter:1.9.4
```

Build and run:

```bash
go build -o onixprobe .
./onixprobe
```

Common commands:

```bash
./onixprobe -list                         # list scenario IDs
./onixprobe -only ssrf-message-uri        # run one scenario
./onixprobe -only ssrf-bap-uri,duplicate-keyid-parameter
./onixprobe -json > report.json           # machine-readable report
./onixprobe -keep                         # keep containers + config dirs for inspection
./onixprobe -verbose                      # include adapter logs even on success
./onixprobe -fixed-image my/onix:patched \
            -baseline-image my/onix:old
```

Exit codes:

- `0` — fixed image passed every selected check and baseline controls passed.
- `2` — a fixed check or baseline control failed.
- `1` — setup/build/runtime error (Docker unavailable, image startup failure, etc.).

## What is tested

The fixture configures:

- a **mock registry** that returns caller signing keys according to a per-test policy;
- a **mock downstream** that records every forwarded request and can return an oversized body;
- an **SSRF trap** — the mock downstream itself — reachable only over loopback;
- a strict adapter profile:
  - `allowPrivateDestinations: false`
  - `maxBodyBytes: 65536`
  - `maxResponseBodyBytes: 65536`
  - no cache/Redis, signer, or payload store required for these checks.

| Scenario | Kind | Checks | Reference |
|---|---|---|---|
| `baseline-signed` | control | Valid signed request from a known subscriber is forwarded. | fixture control |
| `unsigned-request` | control | Request without `Authorization` is rejected. | fixture control |
| `wrong-signature` | control | Signature made with a different key is rejected. | fixture control |
| `inbound-request-cap` | control | Oversized inbound body returns `413`. Fixed in 1.9.4; kept as a regression check on both default images. | GHSA-cp53-rwrh-93vp |
| `ssrf-message-uri` | differential | Message-supplied `bpp_uri` reaching loopback is refused. | GHSA-c9qm-h362-x3qx, GHSA-mcqh-3fqc-c7cq, GHSA-8h5h-6653-979h |
| `ssrf-ipv4-mapped-uri` | differential | IPv4-mapped IPv6 loopback (`[::ffff:127.0.0.1]`) in `bpp_uri` is refused. | same |
| `ssrf-bap-uri` | differential | Message-supplied `bap_uri` on a signed receiver route is refused. | GHSA-c9qm-h362-x3qx, GHSA-8h5h-6653-979h |
| `duplicate-keyid-parameter` | differential | A duplicated `keyId` parameter cannot split registry lookup and signer identity. | GHSA-j2f4-5mf2-f824 |
| `multiple-authorization-headers` | differential | Multiple `Authorization` headers are rejected. | related signature-header hardening |
| `sender-alias-conflict` | differential | Conflicting caller aliases (`bap_id` vs `bapId`) are rejected. | related signature-identity hardening |
| `malformed-authorization-header` | differential | Malformed header returns `401`, not `500`. | signature-header parsing hardening |
| `cross-subscriber-registry-record` | differential | Registry record issued for another subscriber is refused. | GHSA-xvr2-rwvm-4g6v, GHSA-8h5h-6653-979h |
| `registry-unknown-status` | differential | Unknown subscription status is not treated as usable. | GHSA-8h5h-6653-979h |
| `registry-expired-validity` | differential | Key record outside `valid_until` is refused. | GHSA-8h5h-6653-979h |
| `registry-future-validity` | differential | Key record before `valid_from` is refused. | GHSA-8h5h-6653-979h |
| `registry-key-id-mismatch` | differential | Registry record with a mismatched `key_id` is refused. | GHSA-xvr2-rwvm-4g6v |
| `malformed-signing-public-key` | differential | A 4-byte Ed25519 public key returns `401` instead of crashing the request handler. | GHSA-676x-xg5x-hxxp (inferred; see notes) |
| `upstream-oversized-response` | differential | Upstream body larger than the configured cap returns `502` and is not forwarded. | GHSA-v8pv-8m7h-xhhh |

## Important notes

- **Strict profile:** `v1.9.5` still defaults `allowPrivateDestinations` to `true` in the 1.9 line. The SSRF checks here assert the recommended strict setting (`false`). Link-local and metadata addresses are refused regardless.
- **Inbound cap:** `GHSA-cp53-rwrh-93vp` was fixed in `v1.9.4`, so both default images return `413`. This row is a regression check, not a `1.9.4` vs `1.9.5` differential.
- **Inferred advisory:** the public advisory endpoint for `GHSA-676x-xg5x-hxxp` was not reachable when this was written. The ID and behavior were inferred from the `v1.9.5` release notes and the public-key length check. Treat that row as a behavioral test with an inferred advisory mapping.
- **Fixed image passing is not proof of overall security.** It means these 18 black-box checks passed against this fixture configuration.

## Not covered (yet)

- Registry cache TTL and revocation lag (needs Redis/cache plugin wiring).
- Live or remote adapters. This release is sandbox-only.
- Signature replay windows, request-signature binding for solicited callbacks, and full NFH compliance.
- Rate limiting, volume-based DoS, and exhaustive IP-representation bypasses.
- Adapter images older than 1.9.4 in the default differential pairing.

## How it works

For each image, the harness:

1. Starts local HTTP mocks for the registry and downstream service.
2. Writes an adapter config and routing file into a temporary directory.
3. Starts the adapter container with `--network host` using the image's own `/app/plugins`.
4. Runs the selected scenarios in order, resetting registry/downstream state before each.
5. Records HTTP status, body size/snippet, downstream hits, registry lookups, and adapter health.
6. Classifies each scenario:
   - fixed profile: `PASS` or `FAIL`;
   - baseline control: `PASS` or `FAIL`;
   - baseline differential: `VULNERABLE` or `NOT_REPRODUCED`.

The mock servers bind only to `127.0.0.1`. No external network destination is used.

## Layout

| File | Purpose |
|---|---|
| `main.go` | CLI flags, profile runner, human/JSON reports, exit codes. |
| `sandbox.go` | Mock registry/downstream, config templates, Docker lifecycle, HTTP observations. |
| `protocol.go` | Beckn body builder and Ed25519/BLAKE2b request signing. |
| `scenarios.go` | Scenario definitions and protected/exposed predicates. |

## Safety and authorization

This repository is intended only for local fixtures and adapters you own or are explicitly authorized in writing to test.

- Do not point it at a live ONDC/Beckn participant or third-party registry without written authorization.
- All SSRF targets currently point to the harness's own `127.0.0.1` mock; keep it that way.
- The harness does not send requests to cloud metadata addresses.

## References

- `beckn/beckn-onix` — `v1.9.4` and `v1.9.5` releases, advisories, and configuration reference.
- ONDC / Beckn network protocol and ONIX adapter documentation.

## License

MIT — see [`LICENSE`](LICENSE).
