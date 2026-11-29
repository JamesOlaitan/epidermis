# Core authorization

Core checks **whether the approvals satisfy the rules for this exact action**. For a bank transfer, that means checking the amount and accounts, who approved, and whether the request is still usable. The calling service supplies the action, the approval rules, and the issuer records. Core returns the action's digest and the approved key fingerprints, or a reason to deny.

## How approvals hold up

1. **Tie each approval to the transfer.** The service creates a short-lived challenge containing a random ID, the intended service (the *audience*), and a digest of the action. A digest is a fingerprint computed from the action's kind and fields. Each holder signs the challenge together with their credential ID. Change the transfer amount and the verifier computes a different digest. Use those approvals at a different service and the audience check fails. [Action, challenge, and presentation](src/model.rs#L117)
2. **Check who can approve.** A credential is an issuer's signed statement that a public key belongs to someone with certain claims, such as a treasury role. Core checks the issuer's authority to make those claims, the credential's signature, expiration and revocation status, and whether it carries every claim the policy requires. It then uses the public key in that credential to verify the holder's approval signature. [Credential and holder checks](src/verify.rs#L229)
3. **Count distinct approvers and use the challenge once.** A person can have two keys, so Core tracks both key fingerprints and issuer-scoped subject IDs in sets. A repeated key or a repeated subject from the same issuer rejects the submission. After every check passes, Core asks its replay store to mark the issued challenge used in one atomic operation. A bad proof leaves the challenge available for a corrected submission. [Verification and replay check](src/verify.rs#L153) · [Duplicate check](src/verify.rs#L207)

The subject ID is stable within an issuer. Each issuer is responsible for assigning one ID per person. Counting the same person across issuers or making credentials unlinkable across services would require a different identity design.

## Design and change rules

- **Facade and adapters.** `Verifier::verify` is the single entry point for the full decision. It runs the checks in order and gets issuer data and one-time challenge state through `TrustRegistry` and `ReplayStore`. That lets tests use in-memory state and lets the service enforce freshness and durable consumption at its own boundary. A shared replay store must recognize only registered challenges and consume them atomically. A live trust adapter needs a way to report unavailable or stale status. The current revocation lookup returns a boolean. [Interfaces](src/verify.rs#L15) · [Service state contract](../services/README.md#storage-and-trust)
- **Treat signed bytes as a versioned format.** The same action must produce the same bytes wherever it is verified. Action field names and credential claim kinds are sorted and unique. The encoder uses type-specific labels and length prefixes so adjacent values have unambiguous boundaries. Changing the encoding, field order, labels, or signature algorithm can break existing signatures. Use a new protocol version, test vectors, and a migration plan. [Encoder](src/crypto.rs#L82)
- **Keep business rules with the caller.** The application chooses the action schema and includes every field that could change someone's decision. The issuer handles enrollment and protects its signing key. The wallet shows the signed fields and protects the holder key. Use `verify_credential` for credential import and review, and `Verifier::verify` for the full authorization decision. Shared JSON and lowercase hex conversion live in `epidermis-wire`, which both the service bridge and native wallet use. [Credential check](src/verify.rs#L258) · [Wire crate](wire/src/lib.rs)

## Where to look next

- **What if the amount changes, a second key belongs to the same subject, or someone resends the approvals?** One test walks through all three. [Exact-action test](tests/authorization.rs#L44)
- **Why reject an issuer with a valid signature?** The issuer's permitted claim kinds and the credential's revocation status are separate checks. [Issuer authority and revocation test](tests/authorization.rs#L114)
- **Can a policy require two different values for one claim?** A credential has one value per kind, so policy validation rejects conflicting values. Identical requirements can repeat in any order. [Policy test](tests/policy.rs)

After a protocol or verification change, run these from the repository root.

```sh
cargo test --locked --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
