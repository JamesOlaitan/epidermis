import { createHash, randomBytes } from "node:crypto";

import {
  ApprovalError, type Action, type ApprovalRequest, type ApprovalStatus, type Invitation,
  type Receipt, type SubjectBinding, identifier, jsonLimit, object,
} from "./models.js";
import type { TrustAPI } from "./trust-api.js";

interface Slot {
  readonly subject?: SubjectBinding;
  proof?: unknown;
}

interface Collection {
  readonly request: ApprovalRequest;
  readonly slots: Map<string, Slot>;
  receipt?: Receipt;
  verifying: boolean;
  verificationError?: string;
}

const maxCollections = 128;
const receiptRetentionSeconds = 300;
const unixNow = () => Math.floor(Date.now() / 1000);
const tokenHash = (token: string) => createHash("sha256").update(token).digest("hex");

export class ApprovalCollector {
  #collections = new Map<string, Collection>();
  #creating = 0;

  constructor(private readonly trust: TrustAPI, private readonly now = unixNow) {}

  async create(
    policyID: string,
    action: Action,
    subjects?: readonly SubjectBinding[],
  ): Promise<{ request: ApprovalRequest; invitations: readonly Invitation[] }> {
    const bindings = validateSubjects(subjects);
    this.#prune();
    if (this.#collections.size + this.#creating >= maxCollections) {
      throw new ApprovalError("collector_full", 503);
    }
    this.#creating++;
    try {
      const request = Object.freeze({ ...await this.trust.createRequest(policyID, action) });
      return this.#openCollection(request, bindings);
    } finally {
      this.#creating--;
    }
  }

  status(requestID: string): ApprovalStatus {
    return statusOf(this.#collection(requestID));
  }

  async submit(requestID: string, token: string, envelope: unknown): Promise<ApprovalStatus> {
    const collection = this.#collection(requestID);
    const slot = identifier(token) ? collection.slots.get(tokenHash(token)) : undefined;
    if (!slot) throw new ApprovalError("invalid_invitation", 403);
    if (collection.receipt) return statusOf(collection);
    if (collection.verifying) throw new ApprovalError("verification_in_progress", 409);
    const proofs = [...collection.slots.values()];
    if (this.now() >= collection.request.expiresAt) {
      if (proofs.every((entry) => entry.proof !== undefined)) {
        return this.#recoverReceipt(collection);
      }
      throw new ApprovalError("challenge_expired", 410);
    }
    const presentation = readPresentation(envelope, requestID, slot.subject);
    const presentations = stagePresentation(collection, slot, presentation);
    if (presentations.length < collection.request.requiredApprovers) return statusOf(collection);
    return this.#verifyCollection(collection, presentations);
  }

  #openCollection(request: ApprovalRequest, bindings?: SubjectBinding[]) {
    if (bindings && bindings.length !== request.requiredApprovers) {
      throw new ApprovalError("incorrect_subject_count", 400);
    }
    if (this.#collections.has(request.id)) {
      throw new ApprovalError("invalid_trust_response", 502);
    }
    const slots = new Map<string, Slot>();
    const invitations = Array.from({ length: request.requiredApprovers }, (_, index) => {
      const token = randomBytes(32).toString("hex");
      slots.set(tokenHash(token), { subject: bindings?.[index] });
      return { requestID: request.id, token };
    });
    this.#collections.set(request.id, { request, slots, verifying: false });
    return { request, invitations };
  }

  #collection(requestID: string): Collection {
    this.#prune();
    const collection = this.#collections.get(requestID);
    if (!collection) throw new ApprovalError("request_not_found", 404);
    return collection;
  }

  #prune() {
    const now = this.now();
    for (const [id, collection] of this.#collections) {
      if (!collection.verifying && now >= collection.request.expiresAt + receiptRetentionSeconds) {
        this.#collections.delete(id);
      }
    }
  }

  async #verifyCollection(collection: Collection, presentations: unknown[]) {
    collection.verifying = true;
    delete collection.verificationError;
    try {
      const receipt = await this.trust.verify(collection.request, presentations);
      return complete(collection, receipt);
    } catch (error) {
      // A lost HTTP response can leave a committed receipt at the Trust API.
      if (error instanceof ApprovalError && error.code === "replay") {
        return complete(collection, await this.trust.receipt(collection.request));
      }
      collection.verificationError =
        error instanceof ApprovalError ? error.code : "verification_unavailable";
      throw error;
    } finally {
      collection.verifying = false;
    }
  }

  async #recoverReceipt(collection: Collection) {
    collection.verifying = true;
    try {
      return complete(collection, await this.trust.receipt(collection.request));
    } catch (error) {
      if (error instanceof ApprovalError && error.status === 404) {
        throw new ApprovalError("challenge_expired", 410);
      }
      throw error;
    } finally {
      collection.verifying = false;
    }
  }
}

function validateSubjects(subjects?: readonly SubjectBinding[]): SubjectBinding[] | undefined {
  if (!subjects) return undefined;
  const unique = new Set<string>();
  return subjects.map(({ issuer, subjectID }) => {
    const key = JSON.stringify([issuer, subjectID]);
    if (!issuer || !identifier(subjectID) || unique.has(key)) {
      throw new ApprovalError("invalid_subject_binding", 400);
    }
    unique.add(key);
    return { issuer, subjectID };
  });
}

function readPresentation(envelope: unknown, requestID: string, subject?: SubjectBinding) {
  const { challenge_id, presentations } = object(envelope);
  if (challenge_id !== requestID || !Array.isArray(presentations) || presentations.length !== 1) {
    throw new ApprovalError("invalid_submission", 400);
  }
  const proof = object(presentations[0]);
  const credential = object(proof.credential);
  const body = object(credential.body);
  if (typeof proof.signature !== "string" || typeof credential.signature !== "string" ||
      !identifier(body.id) || typeof body.issuer !== "string" || !identifier(body.subject_id)) {
    throw new ApprovalError("invalid_submission", 400);
  }
  if (subject && (body.issuer !== subject.issuer || body.subject_id !== subject.subjectID)) {
    throw new ApprovalError("unexpected_approver", 403);
  }
  // Own the copy retained across submissions. Core verifies every credential and proof.
  const encoded = JSON.stringify(proof);
  if (Buffer.byteLength(encoded) > jsonLimit) {
    throw new ApprovalError("submission_too_large", 413);
  }
  return JSON.parse(encoded) as unknown;
}

function stagePresentation(collection: Collection, slot: Slot, presentation: unknown): unknown[] {
  const presentations = [];
  for (const entry of collection.slots.values()) {
    const proof = entry === slot ? presentation : entry.proof;
    if (proof !== undefined) presentations.push(proof);
  }
  // The combined request must fit the Trust API's shared external body budget.
  const body = JSON.stringify({ challenge_id: collection.request.id, presentations });
  if (Buffer.byteLength(body) > jsonLimit) {
    throw new ApprovalError("submission_too_large", 413);
  }
  slot.proof = presentation;
  return presentations;
}

function statusOf(collection: Collection): ApprovalStatus {
  if (collection.receipt) return { state: "verified", receipt: { ...collection.receipt } };
  const received = [...collection.slots.values()].filter((slot) => slot.proof !== undefined).length;
  return {
    state: "pending",
    received,
    required: collection.request.requiredApprovers,
    ...(collection.verificationError && { verificationError: collection.verificationError }),
  };
}

function complete(collection: Collection, receipt: Receipt): ApprovalStatus {
  collection.receipt = { ...receipt };
  for (const slot of collection.slots.values()) delete slot.proof;
  return statusOf(collection);
}
