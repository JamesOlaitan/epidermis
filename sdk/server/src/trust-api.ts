import {
  ApprovalError, type Action, type ApprovalRequest, type Receipt,
  identifier, jsonLimit, object, unsignedInteger,
} from "./models.js";

export interface TrustAPI {
  createRequest(policyID: string, action: Action): Promise<ApprovalRequest>;
  verify(request: ApprovalRequest, presentations: readonly unknown[]): Promise<Receipt>;
  receipt(request: ApprovalRequest): Promise<Receipt>;
}

export class TrustClient implements TrustAPI {
  #origin: string;
  #token: string;

  constructor({ origin, apiToken }: { origin: string; apiToken: string }) {
    const url = new URL(origin);
    const loopback = url.hostname === "127.0.0.1" || url.hostname === "[::1]";
    if ((url.protocol !== "https:" && !(loopback && url.protocol === "http:")) ||
        url.pathname !== "/" || url.username || url.password || url.search || url.hash ||
        !/^[!-~]{32,}$/.test(apiToken)) {
      throw new ApprovalError("invalid_trust_configuration", 400);
    }
    this.#origin = url.origin;
    this.#token = apiToken;
  }

  async createRequest(policyID: string, action: Action): Promise<ApprovalRequest> {
    const result = await this.#send("/v1/challenges", 201, { policy_id: policyID, action });
    return readRequest(result);
  }

  async verify(request: ApprovalRequest, presentations: readonly unknown[]): Promise<Receipt> {
    const result = await this.#send("/v1/verifications", 200, {
      challenge_id: request.id,
      presentations,
    });
    return readReceipt(result, request);
  }

  async receipt(request: ApprovalRequest): Promise<Receipt> {
    if (!identifier(request.id)) throw new ApprovalError("invalid_request_id", 400);
    const result = await this.#send("/v1/verifications/" + request.id, 200);
    return readReceipt(result, request);
  }

  async #send(path: string, success: number, payload?: object): Promise<Record<string, unknown>> {
    const body = payload === undefined ? undefined : JSON.stringify(payload);
    if (body !== undefined && Buffer.byteLength(body) > jsonLimit) {
      throw new ApprovalError("request_too_large", 413);
    }
    const options = {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: "Bearer " + this.#token,
      },
      body,
      redirect: "error" as const,
      signal: AbortSignal.timeout(30_000),
    };
    let response: Response;
    let result: Record<string, unknown>;
    try {
      response = await fetch(this.#origin + path, options);
      result = await readJSON(response);
    } catch {
      throw new ApprovalError("trust_api_unavailable", 502);
    }
    if (response.status !== success) {
      const code = result.error;
      if (response.status >= 400 && typeof code === "string" && /^[a-z_]{1,64}$/.test(code)) {
        throw new ApprovalError(code, response.status);
      }
      throw new ApprovalError("invalid_trust_response", 502);
    }
    return result;
  }
}

async function readJSON(response: Response): Promise<Record<string, unknown>> {
  const mediaType = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/json" || !response.body) {
    await response.body?.cancel();
    throw new Error("Expected JSON");
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.byteLength;
    if (length > jsonLimit) throw new Error("Response too large");
    chunks.push(chunk);
  }
  return object(JSON.parse(Buffer.concat(chunks, length).toString("utf8")));
}

function readRequest(result: Record<string, unknown>): ApprovalRequest {
  const challenge = result.challenge;
  const count = result.required_approvers;
  if (challenge !== null && typeof challenge === "object" && !Array.isArray(challenge)) {
    const { nonce, action_digest, expires_at, issued_at } = challenge as Record<string, unknown>;
    if (identifier(result.id) && nonce === result.id && identifier(action_digest) &&
        unsignedInteger(count) && count >= 1 && count <= 16 &&
        unsignedInteger(issued_at) && unsignedInteger(expires_at) && expires_at > issued_at) {
      return {
        id: result.id,
        actionDigest: action_digest,
        expiresAt: expires_at,
        requiredApprovers: count,
      };
    }
  }
  throw new ApprovalError("invalid_trust_response", 502);
}

function readReceipt(result: Record<string, unknown>, request: ApprovalRequest): Receipt {
  const { challenge_id, action_digest, verified_at, approval_count } = result;
  if (challenge_id !== request.id || action_digest !== request.actionDigest ||
      !unsignedInteger(verified_at) || verified_at >= request.expiresAt ||
      !unsignedInteger(approval_count) || approval_count < request.requiredApprovers ||
      approval_count > 16) {
    throw new ApprovalError("invalid_trust_response", 502);
  }
  return {
    challengeID: request.id,
    actionDigest: request.actionDigest,
    verifiedAt: verified_at,
    approvalCount: approval_count,
  };
}
