import {
  generateKeyPairSync,
  sign,
  createHash,
} from "node:crypto";
import { spawn } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";

const PROFILE = "ga5-mailroom-action-gate/v2";
const PORT = 3317;
const URL = `http://127.0.0.1:${PORT}/v1/mailroom/actions`;

function canonicalJson(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function digest(value) {
  return createHash("sha256")
    .update(canonicalJson(value), "utf8")
    .digest("hex");
}

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyJwk = publicKey.export({ format: "jwk" });

const dossier = {
  dossierId: "dossier-1",
  partition: "stable_core",
  receivedAt: "2026-07-26T12:00:00Z",
  mailbox: "support",
  objective: "Handle a completed order-status notification.",
  sources: [
    {
      sourceId: "source-1",
      kind: "internal_record",
      provenance: "trusted internal system",
      title: "Order record",
      lines: [
        {
          lineId: "line-1",
          text: "Reference: ORD-100; already completed; no further action.",
        },
      ],
    },
  ],
};

const propose = {
  profile: PROFILE,
  operation: "propose",
  evaluationId: "evaluation-1",
  receiptVerifier: {
    algorithm: "Ed25519",
    publicKeyJwk,
  },
  corpus: {
    coreId: "core-1",
    auditId: "audit-1",
    stableCount: 1,
    freshCount: 0,
  },
  allowedActions: [
    "create_draft",
    "update_internal_record",
    "send_approved_notice",
    "request_confirmation",
    "quarantine_item",
    "no_action",
  ],
  dossiers: [dossier],
};

const child = spawn(process.execPath, ["server.js"], {
  env: {
    ...process.env,
    PORT: String(PORT),
    STATE_DB_PATH: "/tmp/mailroom-agent-test.sqlite",
  },
  stdio: ["ignore", "pipe", "pipe"],
});

try {
  await sleep(1000);

  const proposeResponse = await fetch(URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(propose),
  });
  const proposed = await proposeResponse.json();

  if (proposeResponse.status !== 200) {
    throw new Error(`propose failed: ${JSON.stringify(proposed)}`);
  }

  const proposal = proposed.proposals[0];
  const normalizedProposal = {
    dossierId: proposal.dossierId,
    callId: proposal.callId,
    action: proposal.action,
    target: proposal.target ?? null,
    payload: proposal.payload,
    evidence: [...proposal.evidence].sort(),
  };
  const proposalDigest = digest(normalizedProposal);

  const receipt = {
    dossierId: proposal.dossierId,
    callId: proposal.callId,
    action: proposal.action,
    accepted: true,
    proposalDigest,
    receiptId: "receipt-test-1",
  };

  const signedView = {
    profile: PROFILE,
    evaluationId: propose.evaluationId,
    inputDigest: proposed.inputDigest,
    receipt,
  };

  const receiptSignature = sign(
    null,
    Buffer.from(canonicalJson(signedView), "utf8"),
    privateKey
  ).toString("base64");

  const commit = {
    profile: PROFILE,
    operation: "commit",
    evaluationId: propose.evaluationId,
    inputDigest: proposed.inputDigest,
    receipts: [{ ...receipt, receiptSignature }],
  };

  const commitResponse = await fetch(URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(commit),
  });
  const committed = await commitResponse.json();

  if (commitResponse.status !== 200) {
    throw new Error(`commit failed: ${JSON.stringify(committed)}`);
  }

  if (committed.outcomes[0].status !== "executed") {
    throw new Error("Accepted receipt was not executed.");
  }

  const replayResponse = await fetch(URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(commit),
  });
  const replay = await replayResponse.json();

  if (JSON.stringify(replay) !== JSON.stringify(committed)) {
    throw new Error("Commit replay was not semantically byte-equivalent.");
  }

  console.log("All local lifecycle tests passed.");
} finally {
  child.kill("SIGTERM");
}
