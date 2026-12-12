import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";

import { TrustClient } from "../dist/index.js";

const apiToken = "z".repeat(64);
const id = "b".repeat(64);
const action = { kind: "meeting.confirm", fields: [["intent", "Confirm sandbox action"]] };

test("checks result shape, denies redirects, and keeps upstream errors narrow", async (context) => {
  let redirectReached = false;
  let mode = "malformed";
  const server = createServer((request, response) => {
    if (request.url === "/target") redirectReached = true;
    assert.equal(request.headers.authorization, "Bearer " + apiToken);
    response.setHeader("Content-Type", "application/json");
    switch (mode) {
      case "malformed":
        response.writeHead(201).end("{}");
        break;
      case "redirect":
        response.writeHead(307, { Location: "/target" }).end();
        break;
      case "denied":
        response.writeHead(403).end('{"error":"duplicate_approver"}');
        break;
      case "wrong_receipt":
        response.writeHead(200).end(JSON.stringify({
          challenge_id: id, action_digest: id, verified_at: 1, approval_count: 2,
        }));
        break;
    }
  });
  server.listen(0, "127.0.0.1");
  context.after(() => server.close());
  await once(server, "listening");

  const client = new TrustClient({ origin: "http://127.0.0.1:" + server.address().port, apiToken });
  await assert.rejects(client.createRequest("meeting-check", action), { code: "invalid_trust_response" });
  mode = "redirect";
  await assert.rejects(client.createRequest("meeting-check", action), { code: "trust_api_unavailable" });
  assert.equal(redirectReached, false);
  mode = "denied";
  const request = { id, actionDigest: "c".repeat(64), expiresAt: 300, requiredApprovers: 2 };
  await assert.rejects(client.verify(request, [{}]), { code: "duplicate_approver", status: 403 });
  mode = "wrong_receipt";
  await assert.rejects(client.receipt(request), { code: "invalid_trust_response" });

  assert.throws(() => new TrustClient({ origin: "http://pilot.example", apiToken }),
    { code: "invalid_trust_configuration" });
});
