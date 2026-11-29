# Trust API

The Trust API remembers **what is being approved, under which rules, and whether it has already been authorized**. For example, the bank can request two treasury approvals for a particular transfer. The API gives the wallets a request to review and gives the bank a receipt when the signed approvals satisfy the saved rules.

## Transfer Flow

1. **Save the request before asking for signatures.** The bank sends the transfer and a policy ID. The API allows one configured policy per action kind, so the caller cannot select a weaker policy for the same kind. The service asks Rust for a short-lived challenge, then saves it with the exact transfer and policy before handing out the request ID. [Challenge creation](verifier/service.go#L50) · [Policy selection](policy/catalog.go#L47)
2. **Give each wallet the saved details.** The challenge ID is also a random 256-bit nonce. Anyone holding it can read the pending request, which lets the wallet load the transfer over HTTPS without a backend token. Treat the link like a secret and keep it out of logs, analytics, and caches. The wallet reviews the fields and signs the challenge. [Wallet request route](httpapi/handler.go#L32) · [Wallet walkthrough](../wallet/README.md)
3. **Check the approvals against the server's copy.** The bank submits the challenge ID and the signed approvals. The service loads the saved action and policy, then reads current issuer permissions and revocations. It passes that context to Rust, where Core checks both signatures and the policy. Saving the policy at issuance keeps the approval rules fixed for that request. Reading trust at verification time lets a recent revocation take effect. [Verification workflow](verifier/service.go#L105) · [Core checks](../core/README.md)
4. **Finish once.** Two submissions can both pass the signature checks while a challenge is pending. The store checks under its write lock that the challenge is still available, trust is fresh and at the same revision, and the proofs are still within their validity period. It uses its own clock after taking the lock. Marking the challenge used and writing the success audit event happen in one transaction. A trust change returns `trust_changed` and the client can retry while the challenge is valid. [Commit transaction](storage/store.go#L94) · [Commit checks](storage/store.go#L216)

A successful response is HTTP 200 with a receipt for the saved action digest. The bank's transfer executor needs its own duplicate protection keyed by the challenge ID.

## Why the code is split this way

- **Facade.** The HTTP handlers authenticate callers and translate requests and decisions. `verifier.Service` is the entry point for the authorization workflow. It puts the steps in reading order so you can trace the process from one place. [Routes](httpapi/handler.go#L18) · [Workflow](verifier/service.go)
- **Ports and adapters.** The service calls `protocol.Core` for protocol checks and `verifier.Repository` for state. The Go bridge calls a Rust executable with a size limit, deadline, and bounded concurrency. It checks the response before the service can commit a decision. The store implements a separate interface for admin operations. `cmd/trust-api` connects these pieces and supplies configuration and clocks. [Bridge](corebridge/client.go) · [Repository](verifier/repository.go) · [Admin interface](httpapi/administration.go) · [Startup](cmd/trust-api/main.go)

The bridge checks replay against an in-memory store for one call. The Go repository owns the durable decision across calls and restarts. Keep that guarantee when replacing the repository. Keep platform-specific action schemas in application code or configuration, and keep signing and credential checks in Core. When changing a workflow, give each step one clear job and test success, denial, and the boundary where the decision changes. [Rust bridge](corebridge/rust/src/lib.rs#L143)

## Tests

- **Can simultaneous submissions both succeed?** [Concurrent consumption test](storage/store_test.go#L41)
- **What if an issuer changes during the signature checks?** [Trust change test](verifier/service_test.go#L89)
- **Does an invalid proof use up the request?** [Invalid proof test](verifier/service_test.go#L71)
- **What survives a restart?** [Persistence test](storage/store_test.go#L109)

## Local run

With Go 1.23+, Rust/Cargo, and Make, run these from the repository root.

```sh
bash services/scripts/demo.sh
make -C services test
```

The demo uses port 18081, a temporary state file, a development issuer, and two signed approvals, then checks replay rejection and cleans up. The test target runs Go race tests, real HTTP/Rust integration tests, vet, and Rust checks. `make -C services test-go` runs the Go checks. The integration tests need the adapter and fixture paths set by the full target. [Demo script](scripts/demo.sh) · [Makefile](Makefile)

<details>
<summary>Run your own local instance</summary>

```sh
make -C services build
jq '.registry.valid_until = ((now | floor) + 600)' services/config.example.json > services/config.local.json
export EPIDERMIS_API_TOKEN="$(openssl rand -hex 32)"
export EPIDERMIS_ADMIN_TOKEN="$(openssl rand -hex 32)"
./target/trust-api
```

The example registry starts empty. Install authenticated issuer public metadata through the admin route before verifying credentials. [Example configuration](config.example.json) · [Startup flags](cmd/trust-api/main.go#L27)

</details>

## HTTP reference

<details>
<summary>Routes, results, and transport limits</summary>

| Route | Access | Input or result |
| --- | --- | --- |
| `GET /healthz` | Public | Process liveness |
| `POST /v1/challenges` | API token | `policy_id` and `action` → saved request |
| `GET /v1/wallet/requests/{nonce}` | Request nonce | Pending wallet context with `Cache-Control: no-store` |
| `POST /v1/verifications` | API token | `challenge_id` and `presentations` → receipt |
| `GET /v1/verifications/{id}` | API token | Committed receipt while its audit record is retained |
| `POST /v1/admin/revocations` | Admin token | `credential_id` → permanent revocation |
| `PUT /v1/admin/registry` | Admin token | Replacement issuer snapshot |
| `GET /v1/admin/audit?limit=100` | Admin token | Recent decision metadata, limit 1–1,000 |

Send `Authorization: Bearer <token>` with the separate environment-supplied API or admin token. Verification returns 409 for replay or changed trust, 410 for expiry, 403 for invalid proofs, and 503 when Core, trust, or storage is unavailable. [Routes](httpapi/handler.go) · [Status codes](httpapi/json.go#L59)

Send a single `application/json` object with known fields. Action fields are sorted, unique name/value pairs of strings. Protocol bytes use lowercase hex and timestamps use Unix seconds. Submit 1–16 presentations. [Go types](protocol/types.go) · [Rust wire types](../core/wire/src/lib.rs)

External requests, saved actions, policies, and complete trust snapshots each have a 1 MiB JSON budget. The bridge has 5 MiB for those inputs and its envelope. The Go client checks encoded size before launching Rust. Change the shared limit and both boundary tests together. A missing, ambiguous, or mismatched bridge result yields `core_unavailable`. [Limits](protocol/limits.go) · [Bridge tests](corebridge/client_test.go)

</details>

## Storage and trust

<details>
<summary>Registry updates, audit records, and file storage</summary>

- **Trust.** The operator supplies a snapshot with a `valid_until` time and an explicit `allowed_claim_kinds` list for every issuer, including inactive ones. An empty list grants no claims. Replacement preserves permanent revocations. Both replacement and individual revocation enforce the 1 MiB budget after merging revocations. Oversized updates return 413 `registry_too_large` and leave state intact. On restart the persisted snapshot takes precedence over bootstrap configuration. If it has expired, refresh it through the admin API before verifying approvals. [Registry](registry/snapshot.go) · [Storage tests](storage/store_test.go#L293)
- **Audit.** Pending actions stay in the file until success or expiry cleanup on the next challenge creation. Audit records keep the action digest, decision, timestamp, and successful approver key fingerprints. Keep submitted credentials and signatures out of storage. Protect the state file and account for those fingerprints in audit retention. [Audit fields](audit/event.go) · [Challenge state](storage/challenge_steps.go)
- **Local file adapter.** macOS and Linux development use a process lock and a flushed temporary file that atomically replaces the old state. Path aliases resolve to the same lock and target, and dangling state symlinks are rejected. Keep state paths stable while open. A filesystem write failure blocks authorization until restart. The adapter caps state at 2,048 challenge records, 10,000 audit events, and 64 MiB. Capacity exhaustion denies the write. A shared production deployment needs a shared transactional store, audit export and retention, and authenticated upstream trust data. [File adapter](storage/file.go) · [Store](storage/store.go)

</details>
