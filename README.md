# Obo Vault

Throw away the conversation and you can still see what you authorized, pause it, or revoke it in one click.

A native [Pi Roam](https://earendil.com/posts/pi-roam/) (`1.12+`) plugin that adds an **On Behalf Of** delegation vault: OAuth 2.0 custody outside the agent (macOS Keychain locally or AES-256-GCM encrypted file custody on Linux servers), `Admin`-only delegation mandates, single-use Just-In-Time (JIT) grants, and cascading revocation.

Part of the [Obo](https://github.com/mpuig/obo) (*on behalf of*) plugin family alongside [pi-roam-obo-github](https://github.com/mpuig/pi-roam-obo-github) and [pi-roam-obo-gmail](https://github.com/mpuig/pi-roam-obo-gmail).

## Install

Into a running Pi Roam (`1.12+`):

```sh
pi-roam plugin install https://github.com/mpuig/pi-roam-obo-vault
```

## What it provides

- **Connection mandates (`obo.vault.connection`)**: `Admin`-only configuration in Place Settings showing provider, account label, status (`active | paused | revoked`), `allowedScopes`, `allowedRepos`, and `allowDraftOnly`—never exposing raw tokens.
- **Inbox permission requests (`obo.vault.permission`)**: Agents can propose scope or repository changes without self-approving; an `Admin` decides in the Pi Roam Inbox.
- **Agent toolset (`obo.vault.tools`)**:
  - `obo__vault__tools__list_connections` — Read-only redacted connection metadata.
  - `obo__vault__tools__propose_permission` — Stage a permission change request for human review.
- **Core primitives (`lib/`)**: Single-use JIT secret grants (`withAuthorizedSecret`), cascading lineage revocation (`#lineage`), execution gate with taint awareness, and durable revocation order (persists `revoked` before deleting custody).

## Develop

```sh
npm install --ignore-scripts
npm run format
npm run check
npm test
npm run test:page
```

`npm run test:page` runs the view in a real browser page (requires Chrome or Chromium; set `CHROMIUM_BIN` if not auto-detected).

The worker marks a conversation as tainted after an `obo__knowledge__` result. Its execution gate then refuses irreversible bash calls in that conversation.
