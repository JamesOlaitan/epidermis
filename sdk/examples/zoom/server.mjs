import { timingSafeEqual, createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

import { ApprovalCollector, ApprovalError, TrustClient } from "../../server/dist/index.js";

const idPattern = "[a-f0-9]{64}";
const organizerPath = new RegExp("^/pilot/requests/(" + idPattern + ")$");
const proofPath = new RegExp("^/v1/approvals/(" + idPattern + ")$");
const walletPath = new RegExp("^/v1/wallet/requests/" + idPattern + "$");
const maxJSON = 1 << 20;

const assets = new Map([
  ["/", ["web/index.html", "text/html"]],
  ["/invite", ["web/invite.html", "text/html"]],
  ["/pilot.js", ["web/pilot.js", "text/javascript"]],
  ["/invite.js", ["web/invite.js", "text/javascript"]],
  ["/style.css", ["web/style.css", "text/css"]],
  ["/zoom-sdk.js", ["node_modules/@zoom/appssdk/dist/sdk.es.js", "text/javascript"]],
]);

export function pilotHandler({ trustOrigin, apiToken, publicOrigin, organizerToken }) {
  const publicURL = new URL(publicOrigin);
  if (publicURL.protocol !== "https:" || publicURL.href !== publicURL.origin + "/" ||
      !/^[a-f0-9]{64}$/.test(organizerToken) || organizerToken === apiToken) {
    throw new Error("Configure an HTTPS pilot origin and a separate 32-byte hex organizer token.");
  }
  const trust = new TrustClient({ origin: trustOrigin, apiToken });
  const collector = new ApprovalCollector(trust);
  const organizerHash = digest("Bearer " + organizerToken);

  return (request, response) => {
    setHeaders(response);
    route(request, response, { collector, organizerHash, publicURL, trustOrigin }).catch((error) => {
      if (response.destroyed || response.writableEnded) return;
      const failure = error instanceof ApprovalError ? error : new ApprovalError("pilot_unavailable", 502);
      sendJSON(response, failure.status, { error: failure.code });
    });
  };
}

async function route(request, response, pilot) {
  const path = request.url;
  const method = request.method;
  if (method === "GET" && assets.has(path)) {
    const [file, type] = assets.get(path);
    response.setHeader("Content-Type", type + "; charset=utf-8");
    response.end(await readFile(new URL(file, import.meta.url)));
    return;
  }

  if (method === "GET" && walletPath.test(path)) {
    return forwardWalletRequest(response, pilot.trustOrigin, path);
  }
  const proof = proofPath.exec(path);
  if (method === "POST" && proof) {
    const token = request.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
    if (!token) throw new ApprovalError("invalid_invitation", 403);
    const result = await pilot.collector.submit(proof[1], token, await readJSON(request));
    sendJSON(response, result.state === "verified" ? 200 : 202, result);
    return;
  }

  const status = organizerPath.exec(path);
  if ((method === "POST" && path === "/pilot/requests") || (method === "GET" && status)) {
    if (!timingSafeEqual(digest(request.headers.authorization ?? ""), pilot.organizerHash)) {
      throw new ApprovalError("unauthorized", 401);
    }
    if (status) {
      sendJSON(response, 200, pilot.collector.status(status[1]));
      return;
    }
    const action = meetingAction(await readJSON(request));
    const created = await pilot.collector.create("meeting-check", action);
    if (created.invitations.length !== 2) {
      throw new ApprovalError("invalid_pilot_policy", 503);
    }
    const invitations = created.invitations.map(({ requestID, token }) =>
      new URL("/invite#" + requestID + "." + token, pilot.publicURL).href,
    );
    sendJSON(response, 201, { request: created.request, invitations });
    return;
  }

  throw new ApprovalError("not_found", 404);
}

// Accept a meeting reference as a field to be reviewed, never as caller authentication.
function meetingAction(input) {
  if (typeof input?.meeting !== "string" || !/^[a-zA-Z0-9+/=_-]{1,128}$/.test(input.meeting) ||
      typeof input?.intent !== "string" || input.intent.trim() === "" ||
      Buffer.byteLength(input.intent, "utf8") > 1024 ||
      /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(input.intent)) {
    throw new ApprovalError("invalid_meeting_request", 400);
  }
  return { kind: "meeting.confirm", fields: [["intent", input.intent], ["meeting_ref", input.meeting]] };
}

async function forwardWalletRequest(response, origin, path) {
  const upstream = await fetch(new URL(path, origin), {
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: { Accept: "application/json" },
  });
  if (!upstream.body || upstream.headers.get("Content-Type") !== "application/json") {
    await upstream.body?.cancel();
    throw new ApprovalError("trust_api_unavailable", 502);
  }
  const body = await readBounded(upstream.body);
  response.writeHead(upstream.status, { "Content-Type": "application/json" });
  response.end(body);
}

async function readJSON(request) {
  if (request.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json") {
    throw new ApprovalError("unsupported_media_type", 415);
  }
  const bytes = await readBounded(request);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new ApprovalError("invalid_request", 400);
  }
}

async function readBounded(stream) {
  const chunks = [];
  let length = 0;
  // Leave an oversized client stream open long enough to write the 413 response.
  const bytes = typeof stream.iterator === "function" ? stream.iterator({ destroyOnReturn: false }) : stream;
  for await (const chunk of bytes) {
    length += chunk.length;
    if (length > maxJSON) throw new ApprovalError("request_too_large", 413);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function sendJSON(response, status, value) {
  response.writeHead(status, { "Content-Type": "application/json" });
  response.end(JSON.stringify(value));
}

function setHeaders(response) {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'");
  response.setHeader("Strict-Transport-Security", "max-age=31536000");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
}

function digest(value) {
  return createHash("sha256").update(value).digest();
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const env = process.env;
  const handler = pilotHandler({
    trustOrigin: env.EPIDERMIS_TRUST_ORIGIN ?? "http://127.0.0.1:8080",
    apiToken: env.EPIDERMIS_API_TOKEN,
    publicOrigin: env.EPIDERMIS_PILOT_ORIGIN,
    organizerToken: env.EPIDERMIS_ORGANIZER_TOKEN,
  });
  const port = Number(env.EPIDERMIS_PILOT_PORT ?? 18083);
  createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, handler).listen(port, "127.0.0.1", () => {
    console.log("Zoom pilot listening on 127.0.0.1:" + port);
  });
}
