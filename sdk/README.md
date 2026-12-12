# SDK

The SDK lets an app request approvals for its own actions and get a receipt when an action is authorized.

Suppose publishing a report requires two people to approve the same version. They can respond at different times, so the app server needs to hold the first signed response while it waits for the second. `ApprovalCollector` keeps one slot per invitation and sends the responses together to the Trust API for verification.

## Approval request flow

1. **Create the request and invitations.** The app sends the action it wants approved, such as publishing a specific report version, and selects the policy configured for it. `ApprovalCollector.create` asks the Trust API to save the request, then creates one invitation per required approver. Each invitation has a random token that identifies its slot. [Server SDK](server/src/approval-collector.ts#L33)
2. **Review and respond.** Each wallet loads the saved action from its paired service and shows it to the approver. The iOS SDK's `ApprovalDelivery.submit` sends the signed response with the invitation token. The first submission returns `pending` with one of two responses received. [Swift SDK](ios/EpidermisSDK/Sources/EpidermisSDK/ApprovalDelivery.swift#L49) · [Wallet](../wallet/README.md)
3. **Get a decision for the saved action.** The Trust API checks signatures, credentials, required claims, and whether the approvals came from distinct holders. Sending the same holder's approval through two invitations fails that last check. A successful `verified` result contains a receipt with the saved action's digest. If verification commits and the response is lost, a retry can recover the receipt while the collector still has the request. [Trust API](../services/README.md) · [Receipt recovery test](server/test/collector.test.mjs#L119)

## Integration

On your Node server, create one collector per process and expose a submission route that takes the request ID, the bearer invitation token, and the wallet's JSON envelope. For this example, configure a Trust API policy for `report.publish` that requires two approvers.

```ts
import { ApprovalCollector, TrustClient } from "@epidermis/server";

const trust = new TrustClient({ origin: trustAPIOrigin, apiToken });
const approvals = new ApprovalCollector(trust);

const { request, invitations } = await approvals.create(publishPolicyID, {
  kind: "report.publish",
  fields: [["report_id", reportID], ["version", reportVersion]],
});

// In the wallet-facing handler for POST /v1/approvals/{requestID}
const result = await approvals.submit(requestID, invitationToken, submission);
```

Run `npm ci && npm run build && npm pack` in `sdk/server` to install the package from a local tarball. Keep the Trust API token on your server. Protect request creation and status lookup with your app's authentication. Return HTTP 202 for `pending` and HTTP 200 for `verified`. Forward `GET /v1/wallet/requests/{requestID}` from the paired origin to the Trust API so the wallet can load the action. [Example HTTP adapter](examples/zoom/server.mjs)

For iOS, add `sdk/ios/EpidermisSDK` and the wallet package to the host project. Register the `epidermis-approval` scheme in the test host, then parse `epidermis-approval://approve/<requestID>#<token>` with `ApprovalInvitation(url:)`. The link only supplies the request ID and invitation token. Pass the same app-configured `RelyingParty` to the wallet and to `ApprovalDelivery`. [iOS test host](examples/zoom/ios/Host/ZoomPilotApp.swift)

## Changing the SDK

- **Transport adapter.** `TrustClient` owns wire fields, response checks, and bearer authentication. The collector works with the `TrustAPI` interface so workflow tests can supply fixtures.
- **Collection workflow.** The collector allows one proof per invitation. A corrected submission can replace a failed attempt while the request is pending. One submission at a time can trigger verification for a request. Proofs live in process memory and are cleared after success or retention cleanup. Restarting the collector clears its pending requests and invitations. The Trust API keeps committed receipts while their audit records are retained.
- **Identity hook.** Pass one issuer and subject ID per slot when your app has authenticated its users and mapped them to credential subjects. The collector checks those fields before sending the signed credentials to the Trust API.

## Running tests

```sh
make -C sdk install
make -C sdk test
```

The suite runs TypeScript collector and transport tests and Swift invitation and delivery tests. The end-to-end test uses the Zoom pilot as the host app and verifies two approvals through the Go and Rust Trust API. [End-to-end test](examples/zoom/pilot.test.mjs#L19) · [Two-iPhone walkthrough](examples/zoom/README.md)
