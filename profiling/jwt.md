# JWT validation measurements

Run `cargo test --release --lib jwt_benchmark -- --ignored --nocapture`.
These local measurements used Rust 1.101 on macOS arm64. The baseline used
46ca857 with the benchmark and allocation counter added before the profile split.
All payloads are synthetic and signed with a test key. The heavy workload adds
64 groups and a 2 KiB description. Each time is the median of 31 batches of
100 operations after 20 warmups. Allocation counters sample one additional call.

## Full validation

Includes a cached key lookup, key conversion, RS256 verification and authorization.
Only the cached case enables introspection. Its cache is warm before sampling.

| Case | Median ns | Ops/s | Allocations | Bytes allocated | Peak live bytes |
|---|---:|---:|---:|---:|---:|
| Keycloak minimal before | 67249 | 14870 | 106 | 15368 | 8742 |
| Keycloak minimal after | 68968 | 14499 | 113 | 17123 | 8742 |
| Keycloak heavy before | 76154 | 13131 | 111 | 18774 | 8742 |
| Keycloak heavy after | 80695 | 12392 | 196 | 28213 | 12471 |
| Wrong audience before | 65815 | 15194 | 88 | 14555 | 8742 |
| Wrong audience after | 66345 | 15072 | 98 | 16345 | 8742 |
| Cached before | 67104 | 14902 | 106 | 15368 | 8742 |
| Cached after | 68490 | 14600 | 113 | 17123 | 8742 |
| Okta | 68168 | 14669 | 109 | 15779 | 8745 |

Minimal and heavy Keycloak latency rose 2.6% and 6.0%, both within 10%.
Heavy allocated bytes grew 1.50× and peak live bytes grew 1.43×, within
the 2× budgets. These are review measurements and will vary by host.

## Profile and identity conversion

The input claim tree is prepared before timing. Peak live bytes include that
input, while allocation totals cover only the work to consume it and produce
the result. The heavy case allocates 337 bytes during authorization, less than
the size of the description alone. The cached case has the same input as the
minimal case because introspection happens outside the profile.

| Case | Median ns | Ops/s | Allocations | Bytes allocated | Peak live bytes |
|---|---:|---:|---:|---:|---:|
| Keycloak minimal | 874 | 1144164 | 9 | 199 | 2061 |
| Keycloak heavy | 2174 | 459981 | 12 | 337 | 7718 |
| Wrong audience | 262 | 3816793 | 0 | 0 | 2031 |
| Cached | 813 | 1230012 | 9 | 199 | 2061 |
| Okta | 882 | 1133786 | 10 | 223 | 859 |

## Tenant verification still needed

Use a test Keycloak realm and an Okta custom authorization server. Configure a
dedicated read or write role and an administrator-controlled pool claim. Request
an access token and an ID token for the same application using an OIDC login.
Check the issuer, audience, client and role mapping locally. Record the encoded
header and total lengths against the 4 KiB and 32 KiB limits.

Keep live credentials outside the repository. Preserve only sanitized JSON
payloads, replacing all personal, tenant, client, subject, session and token
identifiers consistently. Store the tenant type, capture date, mapping and
recapture steps alongside each fixture. Refresh timestamps in tests and sign
with the local test key. Rerun both workloads with the captured claim shapes.
After Phase 8, measure a prefixed JWT with a 1,000-command pipeline.
