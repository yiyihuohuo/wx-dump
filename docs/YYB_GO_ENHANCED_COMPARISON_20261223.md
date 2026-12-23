# wx-dump and YYB-Go-Enhanced comparison

## Conclusion

As of 2026-12-23, wx-dump has a usable account-service core, but it does not yet fully match the account-management, login, callback, and keepalive maturity of `YYB-Go-Enhanced-main`.

The login protocol chain exists. The remaining gap is in persistence, recovery semantics, management APIs, and the fact that every consumer does not yet use the service boundary.

## Capability matrix

| Capability | wx-dump | YYB-Go-Enhanced | Assessment |
|---|---|---|---|
| QR login | begin login, QR image, polling | QR, polling, status resources | broadly equivalent |
| Login callback | OAuth code exchange, cookie hand-back, credential parsing | callback, session persistence, error classification | usable, weaker management surface |
| Pending login recovery | persistent `pending/*.json` | database login and session state | present, weaker transactionality |
| Refresh-token keepalive | refresh, check-login, login-buffer chain | layered sessions, checkpoints, recovery | core exists, narrower coverage |
| Background keepalive | concurrency, refresh-ahead, retry backoff, stale state | configurable scheduler, indexes, notifications, native routing | usable, weaker operations surface |
| Rotation race protection | account-change checks and CAS | database transaction and session update | protection exists, cross-file transaction missing |
| Multiple accounts | list, select, delete | multiple accounts, links, merge, rebind | basic parity, advanced features missing |
| Session checkpoint | embedded in account session | explicit session table and checkpoint | needs strengthening |
| Session recovery | pending plus keepalive retry | recovery, expiry index, resync | needs strengthening |
| Health state | online, expired, stale, last refresh | layered status and expiry diagnostics | public diagnostics need expansion |
| Expiry notification | SSE events and logs | account-expiry events with context | event contract needs unification |
| Account links and rebind | no equivalent public surface found | present | missing |
| Authentication and authorization | loopback and admin key | protocol token, user and admin permissions | suitable for local use, weaker remote management |
| Storage transaction | file lock, atomic replace, single-file CAS | SQLite transactions and indexes | cross-file crash transaction missing |
| Package export | recent, info, download, export | business proxy plus account management | retained |
| Consumer service boundary | Linux and Windows partly migrated, wx-search still reads account data | business calls remain server-side | incomplete |

## Accurate login, callback, and keepalive status

wx-dump is not an empty facade. The source contains these real flows.

1. QR login creates a persistent pending session.
2. The pending session keeps QR cookies and client identity so polling can resume after restart.
3. Confirmation performs OAuth code exchange.
4. The callback result is parsed into UAL credentials and an iLink session.
5. Keepalive refreshes ahead of credential expiry and continues with check-login and login-buffer updates when required.
6. Refresh failures distinguish network failures from definitive credential rejection and mark the account stale when appropriate.
7. Multi-account keepalive uses bounded concurrency, per-account locks, and a re-read check to avoid overwriting a newer scan.

It is therefore inaccurate to say that login, callback, or keepalive are absent. It is also inaccurate to claim full parity because recovery indexes, checkpoints, notification contracts, management authorization, and durable transactions still differ.

## Hard gaps

### 1. launch-context exposes the internal session

`/api/ilink/account/launch-context` currently returns the full account and session object. The service generated the response, but the client still receives internal credential material. The final design should use a short-lived one-time lease or let wx-dump perform the credential-bearing launch action itself.

### 2. wx-search still understands account internals

wx-search still reads account files, reads sessions, checks expiry, refreshes credentials, obtains login buffers, calls `manual_auth`, and performs `transfer_raw`. This conflicts with the goal that wx-dump owns all account capabilities.

### 3. File storage is not a complete transaction store

Atomic replacement, locks, and CAS solve many concurrency problems. Account records, pending sessions, caches, and device subscriptions still span multiple files, so a process crash can leave cross-file state inconsistent. The reference project's SQLite transactions and indexes are more mature here.

### 4. Release provenance still needs proof

Being able to compile Linux and Windows binaries does not prove that existing release packages came from the current wx-dump commit. The build must emit a manifest containing source commit, target triple, API version, and SHA-256, and startup should validate it.

## Completion criteria

- Linux, Windows, and wx-search no longer read account files or parse account schemas.
- Clients no longer assemble sessions, refresh credentials, or call the lower-level login protocol.
- wx-dump exposes stable APIs for login tasks, callback results, keepalive tasks, health, expiry events, and launch leases.
- A lease never returns long-lived credentials and has a short lifetime, selection-revision binding, and one-time consumption.
- Pending login, account updates, and keepalive updates have recoverable consistency semantics.
- Linux and Windows packages trace to the same wx-dump source commit and contain a verified manifest.
- Package-export regression tests remain green.


## Progress update (2026-12-23, second pass)

Implemented and covered by tests in this pass:

- One-time short-lived launch lease (`/api/ilink/account/launch-lease` +
  `/redeem`), bound to selection revision and consumed on first use.
- Per-account health contract (`GET /api/ilink/account/{identity}/health`,
  `GET /api/ilink/accounts/health`) with expiry, last check/error, next check
  and login requirement.
- Structured lifecycle events (`login.created/scanned/confirmed/expired/cancelled/failed`,
  `account.keepalive`, `account.keepalive.failed`, `account.expired`).
- Login task inspection and cancellation (`GET/DELETE /api/ilink/login/{session}`),
  plus scan-time rebind (`rebind` on `POST /api/ilink/login/qr`).
- Account merge (`POST /api/ilink/account/merge`) and session checkpoint/recovery
  (`POST /api/ilink/account/{identity}/recover`).
- Both Linux and Windows clients now acquire account context through launch
  leases, use status for host reuse/profile scope, and release builds emit a
  `wx-dump.manifest.json` with source commit, target, API version and SHA-256.

Still open:

- Standalone Linux CLI helpers (`wmpf-launch`, `wmpf-session`) still accept an
  explicit `-store` file mode.
- Windows account diagnostics (`InspectDumpAccount`) still reads the mirror for
  display purposes only.
- Cross-file crash journaling for account records/pending logins is not yet a
  full single-transaction store.
