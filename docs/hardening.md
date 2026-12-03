# Hardening runbook

The n8n environment and operating rules `@konsulin/n8n-nodes-konsulin` is built
for. Apply them before the first production delivery and check them after every
n8n upgrade. Hosts are placeholders (`n8n.example.com`, `gateway.example.com`).

## 1. Execution data

Decrypted invocation data passes through every execution of a Konsulin
workflow, so no execution may be stored:

```sh
EXECUTIONS_DATA_SAVE_ON_SUCCESS=none
EXECUTIONS_DATA_SAVE_ON_ERROR=none
EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS=false
EXECUTIONS_DATA_SAVE_ON_PROGRESS=false
EXECUTIONS_DATA_PRUNE=true
EXECUTIONS_DATA_MAX_AGE=24
```

`EXECUTIONS_DATA_PRUNE` with a short `EXECUTIONS_DATA_MAX_AGE` (hours) removes
whatever another workflow or an earlier setting still stored.

**Workflow settings the trigger enforces.** The instance defaults are not
enough: each workflow with a Konsulin Trigger must say so itself. In Workflow
Settings set **Save failed production executions**, **Save successful
production executions** and **Save manual executions** to "Do not save" (in
the workflow JSON: `saveDataErrorExecution: "none"`,
`saveDataSuccessExecution: "none"`, `saveManualExecutions: false`). The trigger
answers 500 to every request until they are, and there is no override. The
[example workflows](../examples/) carry these settings.

## 2. Nodes and expressions

- `N8N_BLOCK_ENV_ACCESS_IN_NODE=true`: expressions and Code nodes cannot read
  the process environment (where `N8N_ENCRYPTION_KEY` and other secrets live).
- `NODES_EXCLUDE`: keep the nodes that run commands or read local files
  excluded. Setting the variable replaces n8n's default list, so name them
  again, plus any your policy forbids, for example
  `NODES_EXCLUDE='["n8n-nodes-base.executeCommand","n8n-nodes-base.localFileTrigger"]'`.
- `N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE`: leave it unset or `false`. The
  Konsulin Gateway node is marked usable as a tool only because n8n's strict
  community lint requires it; connected to an AI agent, Signed Request would
  send requests signed as your party on the agent's choice.

## 3. Pinned installs

Install the package only through the environment, pinned to an exact version
and its npm integrity checksum (see the [README](../README.md#install-pinned-and-checksummed)):

```sh
N8N_COMMUNITY_PACKAGES_MANAGED_BY_ENV=true
N8N_COMMUNITY_PACKAGES='[{"name":"@konsulin/n8n-nodes-konsulin","version":"<exact version>","checksum":"<sha512 integrity>"}]'
N8N_UNVERIFIED_PACKAGES_ENABLED=true
```

With the environment managing packages, nobody installs or upgrades a package
from the UI. Upgrade by changing version and checksum together after reviewing
the release notes and the diff, then restart n8n.

## 4. TLS

- Never enable **Ignore SSL Issues** in a node that talks to the gateway, and
  never set `NODE_TLS_REJECT_UNAUTHORIZED=0`. The Konsulin nodes have no such
  option; certificate and host name checks always apply.
- Use `NODE_EXTRA_CA_CERTS` only for a CA you operate, never to silence an
  error.
- **TLS SPKI Pins** (credential) are optional and add to certificate checks.
  Pin at least two keys (current and next), and add the next key's pin before
  the gateway rotates its certificate: a request whose key matches no pin
  fails.

## 5. One webhook-receiving process

Replay protection (delivery ids, envelope nonces) and the rate limit live in
the memory of the n8n process that runs the trigger. Receive Konsulin webhooks
in a single n8n main process: no separate webhook processors, no multi-main
setup for these workflows, and no second instance behind the same URL.
Otherwise a replayed delivery can run once per process.

A restart empties the stores; the trigger then refuses envelopes sealed before
it started (409) and the caller invokes again. Keep side effects idempotent on
`konsulin.webhookId`.

## 6. Credential key custody

- Generate the signing key and the X25519 encryption key on a trusted machine
  for this party only; register only the public keys with the gateway. Never
  reuse keys across parties or environments.
- Keys live only in the **Konsulin Gateway API** credential, which n8n encrypts
  with `N8N_ENCRYPTION_KEY`. Keep that key secret, backed up apart from the
  database, and out of reach of workflows (section 2).
- Share the credential only with the people who must build Konsulin workflows.
  Never paste keys into workflows, expressions or notes, and never export
  credentials decrypted.
- To rotate the signing key, register the new key with the gateway, then update
  the credential (set **Key ID** if the registered kid is not the thumbprint).
  Rotate when a person with access leaves or a key may have been exposed.
- v1 holds exactly one X25519 key and the gateway offers no rotation for it:
  replacing it means a new registration (see the
  [upstream proposals](upstream-proposals.md)).

## 7. The public endpoint

The gateway delivers only to public https endpoints and refuses private
address ranges. Publish n8n through a reverse proxy with a valid certificate,
for example `https://n8n.example.com`, and set `WEBHOOK_URL` to that public
URL (and `N8N_PROXY_HOPS=1` behind one proxy). The proxy must:

- pass the request body through unchanged: no decompression, re-encoding or
  re-serialization (the token's body hash covers the exact bytes, and the
  trigger refuses any Content-Encoding);
- pass the `Authorization`, `Content-Type` and `Webhook-Id` headers;
- accept bodies of at least 1 MiB and wait at least 15 seconds for sync
  answers;
- expose only the production webhook path (`/webhook/`) to the gateway, and
  keep the editor and REST API private.

## 8. Logs and monitoring

The trigger logs one line per request with a reason code and, once verified,
the webhook id; nothing else. Alert on bursts of `token.*` (forged or broken
tokens), `authz.*` (unexpected senders), `replay.full` and `replay.in_flight`
(load or retries) and `executions.saving_enabled` (a workflow setting was
changed).

## Checklist

- [ ] Execution saving off at instance level and in every Konsulin workflow
- [ ] `EXECUTIONS_DATA_PRUNE=true` with a short `EXECUTIONS_DATA_MAX_AGE`
- [ ] `N8N_BLOCK_ENV_ACCESS_IN_NODE=true`, `NODES_EXCLUDE` keeps command and
      file nodes out
- [ ] Package installed through the environment with version and checksum
- [ ] `N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE` off
- [ ] No "Ignore SSL Issues", no `NODE_TLS_REJECT_UNAUTHORIZED=0`; pins with a
      backup pin if used
- [ ] One process receives the Konsulin webhooks
- [ ] Keys generated for this party, `N8N_ENCRYPTION_KEY` secret and backed up
- [ ] Public https URL behind a proxy that passes bodies and headers unchanged
