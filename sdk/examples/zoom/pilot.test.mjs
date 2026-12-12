import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { TrustClient } from "../../server/dist/index.js";
import { pilotHandler } from "./server.mjs";

const token = () => randomBytes(32).toString("hex");
const root = fileURLToPath(new URL("../../../", import.meta.url));

test("two distinct native approvals for one meeting produce a durable receipt", async (context) => {
  const backend = await startTrustAPI(context);
  const organizerToken = token();
  const pilot = await listen(context, pilotHandler({
    trustOrigin: backend.origin, apiToken: backend.apiToken, organizerToken,
    publicOrigin: "https://pilot.example",
  }));

  const home = await fetch(pilot);
  assert.equal(home.status, 200);
  assert.equal(home.headers.get("referrer-policy"), "no-referrer");
  assert.match(await home.text(), /Request two approvals/);
  assert.equal((await fetch(pilot + "/zoom-sdk.js")).status, 200);
  assert.equal((await fetch(pilot + "/invite")).status, 200);

  const input = { meeting: "test-meeting/1=", intent: "Confirm the capstone test action" };
  const organizer = "/pilot/requests";
  await request(pilot, organizer, backend.apiToken, input, 401);
  const started = await request(pilot, organizer, organizerToken, input, 201);
  const id = started.request.id;
  const grant = started.invitations.map((invitation) => readInvitation(invitation, id));
  assert.notEqual(grant[0], grant[1]);

  const walletPath = "/v1/wallet/requests/" + id;
  const wallet = await request(pilot, walletPath, null, undefined, 200);
  assert.deepEqual(wallet.action.fields, [
    ["intent", input.intent], ["meeting_ref", input.meeting],
  ]);
  const fixture = spawnSync(join(root, "target/release/examples/approval_fixture"), ["meeting_approver"], {
    input: JSON.stringify(wallet.challenge), encoding: "utf8",
  });
  assert.equal(fixture.status, 0, fixture.stderr);
  const { issuers, presentations } = JSON.parse(fixture.stdout);
  await request(backend.origin, "/v1/admin/registry", backend.adminToken, {
    revision: 0, valid_until: Math.floor(Date.now() / 1000) + 600, issuers, revoked: [],
  }, 200, "PUT");

  const receiptPath = "/v1/verifications/" + id;
  const missing = await request(backend.origin, receiptPath, backend.apiToken, undefined, 404);
  assert.equal(missing.error, "receipt_not_found");
  const envelope = (presentation) => ({ challenge_id: id, presentations: [presentation] });
  const proofPath = "/v1/approvals/" + id;
  await request(pilot, proofPath, organizerToken, envelope(presentations[0]), 403);
  const first = await request(pilot, proofPath, grant[0], envelope(presentations[0]), 202);
  assert.deepEqual(first, { state: "pending", received: 1, required: 2 });
  const duplicate = await request(pilot, proofPath, grant[1], envelope(presentations[0]), 403);
  assert.equal(duplicate.error, "duplicate_approver");
  const denied = await request(pilot, organizer + "/" + id, organizerToken, undefined, 200);
  assert.equal(denied.verificationError, "duplicate_approver");
  await request(backend.origin, receiptPath, backend.apiToken, undefined, 404);

  const final = await request(pilot, proofPath, grant[1], envelope(presentations[1]), 200);
  assert.equal(final.state, "verified");
  assert.equal(final.receipt.approvalCount, 2);
  assert.equal(final.receipt.actionDigest, wallet.challenge.action_digest);

  await request(pilot, organizer + "/" + id, undefined, undefined, 401);
  assert.deepEqual(await request(pilot, organizer + "/" + id, organizerToken, undefined, 200), final);
  assert.deepEqual(await request(pilot, proofPath, grant[0], envelope(presentations[0]), 200), final);
  await request(pilot, walletPath, undefined, undefined, 409);
  await request(backend.origin, receiptPath, undefined, undefined, 401);
  const replay = await request(backend.origin, "/v1/verifications", backend.apiToken,
    { challenge_id: id, presentations }, 409);
  assert.equal(replay.error, "replay");

  await backend.restart();
  const trust = new TrustClient({ origin: backend.origin, apiToken: backend.apiToken });
  assert.deepEqual(await trust.receipt(started.request), final.receipt);
});

async function startTrustAPI(context) {
  const directory = await mkdtemp(join(tmpdir(), "epidermis-pilot-"));
  const apiToken = token();
  const adminToken = token();
  const config = JSON.parse(await readFile(new URL("config.example.json", import.meta.url)));
  config.registry.valid_until = Math.floor(Date.now() / 1000) + 600;
  await writeFile(join(directory, "config.json"), JSON.stringify(config), { mode: 0o600 });
  const portServer = createServer().listen(0, "127.0.0.1");
  await once(portServer, "listening");
  const port = portServer.address().port;
  await new Promise((resolve) => portServer.close(resolve));

  const origin = "http://127.0.0.1:" + port;
  let process;
  async function stop() {
    if (!process || process.exitCode !== null || process.signalCode !== null) return;
    const stopped = once(process, "exit");
    process.kill("SIGTERM");
    await stopped;
  }
  async function start() {
    process = spawn(join(root, "target/trust-api"), [
      "-config", join(directory, "config.json"),
      "-state", join(directory, "state.json"),
      "-bridge", join(root, "target/release/epidermis-service-bridge"),
      "-listen", "127.0.0.1:" + port,
    ], {
      env: { EPIDERMIS_API_TOKEN: apiToken, EPIDERMIS_ADMIN_TOKEN: adminToken },
      stdio: ["ignore", "ignore", "pipe"],
    });
    let diagnostics = "";
    process.stderr.setEncoding("utf8").on("data", (data) => { diagnostics += data; });
    await once(process, "spawn");
    for (let attempt = 0; attempt < 100 && process.exitCode === null; attempt++) {
      const result = await fetch(origin + "/healthz").catch(() => null);
      if (result) {
        await result.body.cancel();
        if (result.ok) return;
      }
      await setTimeout(25);
    }
    throw new Error("Trust API did not start: " + diagnostics);
  }
  context.after(async () => {
    await stop();
    await rm(directory, { force: true, recursive: true });
  });
  await start();
  return { origin, apiToken, adminToken, restart: async () => { await stop(); await start(); } };
}

async function listen(context, handler) {
  const server = createServer(handler).listen(0, "127.0.0.1");
  context.after(() => server.close());
  await once(server, "listening");
  return "http://127.0.0.1:" + server.address().port;
}

async function request(origin, path, bearer, body, expected, method = body ? "POST" : "GET") {
  const headers = { "Content-Type": "application/json" };
  if (bearer) headers.Authorization = "Bearer " + bearer;
  const response = await fetch(origin + path, { method, headers, body: body && JSON.stringify(body) });
  const data = await response.json();
  // Error codes suffice for diagnosis without printing proof contents or invitations.
  assert.equal(response.status, expected, path.split("/").slice(0, 3).join("/") + " " + (data.error || ""));
  assert.equal(response.headers.get("cache-control"), "no-store");
  return data;
}

function readInvitation(invitation, requestID) {
  const url = new URL(invitation);
  assert.equal(url.origin, "https://pilot.example");
  assert.equal(url.pathname, "/invite");
  const [id, secret] = url.hash.slice(1).split(".");
  assert.equal(id, requestID);
  assert.match(secret, /^[a-f0-9]{64}$/);
  return secret;
}
