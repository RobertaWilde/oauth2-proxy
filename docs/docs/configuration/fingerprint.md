---
id: fingerprint
title: Device Fingerprint Drift
---

# Device Fingerprint Stability and Drift Tolerance

Historically a device fingerprint built from `User-Agent + client IP` locks
users out the moment they switch networks (Wi-Fi to mobile, VPN on/off,
roaming). OAuth2-Proxy therefore grades each fingerprint factor by stability
and only invalidates a session when drift exceeds a configurable tolerance.

## Factor stability grading

Every factor is classified as either **strong** or **weak**:

| Factor | Flag source | Class | Weight | Rationale |
| ------ | ----------- | ----- | ------ | --------- |
| `user_agent` | `User-Agent` header | strong | 2 | Stable for the lifetime of a browser session; changing it suggests a different device. |
| `client_ip` | `RemoteAddr` / trusted forwarded headers | weak | 1 | Changes legitimately when the user switches networks, so it must never invalidate a session on its own. |

The client IP uses the same trusted-proxy logic as the rest of the proxy:
when `--reverse-proxy` is enabled and the direct peer is in
`--trusted-proxy-ip`, the forwarded client IP is parsed via
`--real-client-ip-header`; otherwise the transport `RemoteAddr` is used.

## Stability score

Each request is compared against the baseline persisted on the session. The
stability score is the weighted fraction of factors that still match:

```
score = 100 * sum(weight of matching factors) / sum(weight of all factors)
```

With the default weights, the possible scores are:

- `100` — every factor matches.
- `66` — only the weak IP factor drifted or went missing (2 of 3 weights match).
- `33` — only the weak IP matches, i.e. the strong User-Agent drifted or is missing.
- `0` — every factor drifted or is missing.

A factor that cannot be observed (for example a missing `User-Agent`, or a
Unix-socket peer with no IP) is recorded as a `missing` event. A missing weak
factor is tolerated; a missing strong factor drives the score below the
threshold and invalidates the session.

## Drift tolerance and invalidation

A session is invalidated when **any** of the following holds:

1. A **strong** factor changed value.
2. The stability score is below `--fingerprint-min-stability-score`.
3. More than `--fingerprint-max-drift-per-window` drift events occurred within
   `--fingerprint-drift-window` (repeated rapid drift, set to `0` to disable).

Weak-only drift never invalidates a session directly. When weak drift is
tolerated the new value is adopted into the baseline, so the next identical
request is a match rather than another drift event. On invalidation the old
strong baseline is retained and the session is cleared from storage so the
user must re-authenticate.

## Session fingerprint table

Each authenticated session carries a persisted fingerprint state in the
session record (msgpack-encoded, so it works with both cookie and Redis
storage). An in-memory table additionally mirrors, per session:

- the session ID,
- the fingerprint factors and their strong/weak class,
- the current stability score,
- the most recent drift event (`session - fingerprint factors - stability
  score - last drift`).

The table is an O(1) map guarded by a read/write mutex and is bounded by
`--fingerprint-max-registry-rows` (oldest rows are evicted first). Drift
events are also logged and retained per session up to
`--fingerprint-max-drift-history`.

## Options

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--fingerprint-enabled` | `false` | Enable stability grading and drift tolerance. |
| `--fingerprint-min-stability-score` | `60` | Score (0-100) below which a session is invalidated. |
| `--fingerprint-drift-window` | `10m` | Period over which repeated drift events are counted. |
| `--fingerprint-max-drift-per-window` | `5` | Tolerated drift events allowed in the window; `0` disables the limit. |
| `--fingerprint-max-drift-history` | `20` | Drift events retained per session. |
| `--fingerprint-max-registry-rows` | `100000` | Maximum rows in the in-memory table; `0` means unbounded. |

## Edge case behaviour

| Scenario | Score | Verdict |
| -------- | ----- | ------- |
| Only the weak client IP changes | `66` | Tolerated, baseline adopted, session kept. |
| Strong User-Agent changes | `33` | Invalidated, session cleared. |
| Weak factor missing | `66` | Tolerated; repeated identical missing requests do not re-drift. |
| Strong factor missing | `33` | Invalidated by score. |
| Every factor missing | `0` | Invalidated. |
| Repeated drift inside the window | `66` | Tolerated until the per-window limit, then invalidated. |
| First request / no baseline yet | `100` | Onboarded as the trusted baseline, no drift event. |
