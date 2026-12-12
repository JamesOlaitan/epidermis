import assert from "node:assert/strict";
import { test } from "node:test";

import { ApprovalCollector, ApprovalError } from "../dist/index.js";

const request = { id: "a".repeat(64), actionDigest: "b".repeat(64), requiredApprovers: 2, expiresAt: 300 };
const receipt = { challengeID: request.id, actionDigest: request.actionDigest, approvalCount: 2, verifiedAt: 100 };
const action = { kind: "meeting.confirm", fields: [["intent", "Confirm sandbox action"]] };

function submission(subject = "1", id = request.id) {
  return {
    challenge_id: id,
    presentations: [{
      credential: {
        body: { id: subject.repeat(64), issuer: "test-issuer", subject_id: subject.repeat(64) },
        signature: "credential-signature",
      },
      signature: "proof-signature",
    }],
  };
}

test("scopes one proof slot to each invitation and verifies only at the threshold", async () => {
  let calls = 0;
  const trust = {
    createRequest: async () => request,
    async verify(saved, proofs) {
      calls++;
      assert.deepEqual(saved, request);
      assert.deepEqual(proofs, [submission("1").presentations[0], submission("2").presentations[0]]);
      return receipt;
    },
  };
  const collector = new ApprovalCollector(trust, () => 100);
  const { invitations: [first, second] } = await collector.create("meeting-check", action);
  assert.notEqual(first.token, second.token);
  assert.deepEqual(await collector.submit(request.id, first.token, submission()), {
    state: "pending", received: 1, required: 2,
  });
  await collector.submit(request.id, first.token, submission());
  assert.equal(calls, 0);
  await assert.rejects(collector.submit(request.id, second.token, submission("2", "c".repeat(64))),
    { code: "invalid_submission" });
  await assert.rejects(collector.submit(request.id, "c".repeat(64), submission("2")),
    { code: "invalid_invitation" });
  assert.deepEqual(await collector.submit(request.id, second.token, submission("2")), {
    state: "verified", receipt,
  });
  assert.deepEqual(await collector.submit(request.id, second.token, submission("2")), {
    state: "verified", receipt,
  });
  assert.equal(calls, 1);
});

test("checks issuer and subject bindings before admitting a proof", async () => {
  const subject = { issuer: "test-issuer", subjectID: "1".repeat(64) };
  const collector = new ApprovalCollector({
    createRequest: async () => request,
    verify: async () => { throw new Error("unexpected verification"); },
  }, () => 100);
  await assert.rejects(collector.create("meeting-check", action, [subject, subject]),
    { code: "invalid_subject_binding" });

  const { invitations: [first] } = await collector.create("meeting-check", action, [
    subject, { issuer: "another-issuer", subjectID: "2".repeat(64) },
  ]);
  subject.subjectID = "2".repeat(64);
  await assert.rejects(collector.submit(request.id, first.token, submission("2")),
    { code: "unexpected_approver" });
  const oversized = submission();
  oversized.presentations[0].signature = "a".repeat(1 << 20);
  await assert.rejects(collector.submit(request.id, first.token, oversized),
    { code: "submission_too_large" });
  await collector.submit(request.id, first.token, submission());
  assert.equal(collector.status(request.id).received, 1);
});

test("serializes verification and recovers the original receipt after a lost response", async () => {
  let at = 299;
  let release;
  const hold = new Promise((resolve) => { release = resolve; });
  const collector = new ApprovalCollector({
    createRequest: async () => request,
    async verify() {
      await hold;
      throw new ApprovalError("trust_api_unavailable", 502);
    },
    receipt: async () => receipt,
  }, () => at);
  const { invitations: [first, second] } = await collector.create("meeting-check", action);
  await collector.submit(request.id, first.token, submission());
  const verifying = collector.submit(request.id, second.token, submission("2"));
  await assert.rejects(collector.submit(request.id, second.token, submission("2")),
    { code: "verification_in_progress" });
  release();
  await assert.rejects(verifying, { code: "trust_api_unavailable" });

  at = 300;
  assert.deepEqual(await collector.submit(request.id, second.token, submission("2")), {
    state: "verified", receipt,
  });
  at = 600;
  assert.throws(() => collector.status(request.id), { code: "request_not_found" });
});

test("an unfilled request expires at its deadline", async () => {
  let at = 299;
  const collector = new ApprovalCollector({
    createRequest: async () => request,
    verify: async () => { throw new Error("unexpected verification"); },
  }, () => at);
  const { invitations: [first, second] } = await collector.create("meeting-check", action);
  await collector.submit(request.id, first.token, submission());
  at = 300;
  await assert.rejects(collector.submit(request.id, second.token, submission("2")),
    { code: "challenge_expired" });
});

test("recovers a verified decision when a retry receives replay", async () => {
  let attempts = 0;
  const collector = new ApprovalCollector({
    createRequest: async () => request,
    async verify() {
      attempts++;
      throw attempts === 1
        ? new ApprovalError("trust_api_unavailable", 502)
        : new ApprovalError("replay", 409);
    },
    receipt: async () => receipt,
  }, () => 100);
  const { invitations: [first, second] } = await collector.create("meeting-check", action);
  await collector.submit(request.id, first.token, submission());
  await assert.rejects(collector.submit(request.id, second.token, submission("2")),
    { code: "trust_api_unavailable" });
  assert.equal(collector.status(request.id).verificationError, "trust_api_unavailable");
  assert.deepEqual(await collector.submit(request.id, second.token, submission("2")), {
    state: "verified", receipt,
  });
});

test("applies the body limit to the combined submission without dropping a valid slot", async () => {
  const collector = new ApprovalCollector({
    createRequest: async () => request,
    verify: async () => receipt,
  }, () => 100);
  const { invitations: [first, second] } = await collector.create("meeting-check", action);
  const large = submission();
  large.presentations[0].signature = "a".repeat(700 << 10);
  await collector.submit(request.id, first.token, large);
  await assert.rejects(collector.submit(request.id, second.token, large), { code: "submission_too_large" });
  assert.equal(collector.status(request.id).received, 1);
  assert.equal((await collector.submit(request.id, second.token, submission("2"))).state, "verified");
});
