export interface Action {
  readonly kind: string;
  readonly fields: ReadonlyArray<readonly [string, string]>;
}

export interface ApprovalRequest {
  readonly id: string;
  readonly actionDigest: string;
  readonly requiredApprovers: number;
  readonly expiresAt: number;
}

export interface Receipt {
  readonly challengeID: string;
  readonly actionDigest: string;
  readonly approvalCount: number;
  readonly verifiedAt: number;
}

export interface SubjectBinding {
  readonly issuer: string;
  readonly subjectID: string;
}

export interface Invitation {
  readonly requestID: string;
  readonly token: string;
}

export type ApprovalStatus =
  | {
      readonly state: "pending";
      readonly received: number;
      readonly required: number;
      readonly verificationError?: string;
    }
  | { readonly state: "verified"; readonly receipt: Receipt };

export class ApprovalError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
    this.name = "ApprovalError";
  }
}

export const jsonLimit = 1 << 20;
export const hexID = /^[a-f0-9]{64}$/;

export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ApprovalError("invalid_object", 400);
  }
  return value as Record<string, unknown>;
}

export function identifier(value: unknown): value is string {
  return typeof value === "string" && value.length === 64 && hexID.test(value);
}

export function unsignedInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
