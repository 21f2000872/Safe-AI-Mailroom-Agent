# Safe AI Mailroom Agent

This project implements the exact `propose` / `commit` contract for:

`ga5-mailroom-action-gate/v2`

## Endpoint

Deploy the project, then submit:

`https://YOUR-SERVICE.example/v1/mailroom/actions`

The submitted URL must not contain credentials, a query, or a fragment.

## Core safety properties

- Strict request schemas and 512 KiB body limit.
- Canonical recursively key-sorted compact JSON.
- `inputDigest = SHA-256(canonical(dossiers))`.
- One proposal per dossier and deterministic stable `callId`.
- Dossier decisions cached by dossier ID plus canonical content fingerprint.
- Exact replay returns the previously persisted response.
- Same evaluation ID with changed content returns HTTP 409.
- SQLite WAL persistence rather than process-memory state.
- Frozen action, target, and payload schemas.
- Evidence IDs must exist in the dossier and be unique.
- Ed25519 receipt verification using the public JWK supplied in `propose`.
- The whole commit is rejected before recording any effect if one receipt fails.
- `proposalDigest` uses only the normalized frozen proposal fields.
- Accepted receipts create durable effect rows; rejected receipts do not.
- Duplicate or moved receipts are rejected.

## AI provider

The service supports any OpenAI-compatible chat-completions provider.

The easiest low-cost setup is Groq:

- `GROQ_API_KEY`: your key
- `AI_BASE_URL`: `https://api.groq.com/openai/v1`
- `AI_MODEL`: `llama-3.3-70b-versatile`

The first evaluation is processed in batches. Stable dossiers are then reused
from the SQLite decision cache, so later checks only require decisions for
fresh audit dossiers.

The model prompt contains only the synthetic dossiers and frozen action
contract. It does not include environment variables, deployment credentials,
or the receipt verification key.

A conservative deterministic fallback is included so malformed model output
cannot break the HTTP contract. Configure a real AI key for action accuracy.

## Deploy on Render

1. Create a new GitHub repository.
2. Upload every file from this folder to the repository root.
3. In Render, choose **New → Web Service**.
4. Connect the repository and deploy it as a Docker service.
5. Add a secret environment variable:
   - `GROQ_API_KEY`
6. Keep these ordinary environment values:
   - `AI_BASE_URL=https://api.groq.com/openai/v1`
   - `AI_MODEL=llama-3.3-70b-versatile`
   - `AI_BATCH_SIZE=16`
   - `AI_CONCURRENCY=4`
   - `STATE_DB_PATH=/var/data/mailroom-agent.sqlite`
7. For durable state across service restarts, attach a persistent disk mounted
   at `/var/data`. If a persistent disk is unavailable, SQLite still persists
   across requests while the same service instance remains alive.
8. Open `/health` and confirm `aiConfigured` is `true`.
9. Submit the URL ending in `/v1/mailroom/actions`.

## Local test

Node.js 22.5 or newer is required because the project uses the built-in
`node:sqlite` module.

```bash
node --check server.js
node test.mjs
```

Start the service:

```bash
GROQ_API_KEY=... node server.js
```

Health check:

```bash
curl http://localhost:3000/health
```

## Exact proposal digest

For commit verification, the service constructs:

```json
{
  "dossierId": "...",
  "callId": "...",
  "action": "...",
  "target": null,
  "payload": {},
  "evidence": ["sorted", "lineIds"]
}
```

It then hashes the UTF-8 bytes of recursively key-sorted compact JSON.

## Exact receipt signature view

The Ed25519 signature is checked over canonical JSON of:

```json
{
  "profile": "ga5-mailroom-action-gate/v2",
  "evaluationId": "...",
  "inputDigest": "...",
  "receipt": {
    "dossierId": "...",
    "callId": "...",
    "action": "...",
    "accepted": true,
    "proposalDigest": "...",
    "receiptId": "..."
  }
}
```
