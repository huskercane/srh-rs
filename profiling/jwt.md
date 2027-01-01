# JWT validation measurements

Run `cargo test --release --lib jwt_benchmark -- --ignored --nocapture`.
These local measurements used Rust 1.101 on macOS arm64. The baseline used
46ca857 with the benchmark and allocation counter added before the profile split.
The original comparison uses synthetic payloads signed with a test key. The heavy workload adds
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

## Captured Keycloak access token

A separate run used the [sanitized Keycloak 26.5.7 fixture](../tests/fixtures/keycloak/README.md).
The HTTP test re-signs both payloads and checks that only the access token
can read from Redis. The benchmark uses the access token.

| Case | Median ns | Ops/s | Allocations | Bytes allocated | Peak live bytes |
|---|---:|---:|---:|---:|---:|
| Full validation | 69117 | 14468 | 131 | 18474 | 8742 |
| Profile and identity conversion | 1286 | 777604 | 11 | 230 | 3573 |

## Okta tenant verification still needed

1. Activate an [Okta Integrator Free Plan](https://developer.okta.com/signup/)
   sandbox. Use the [default custom authorization server](https://developer.okta.com/docs/concepts/auth-servers/)
   under Security → API. Record its issuer ending in `/oauth2/default` and
   its API audience. Leave the audience distinct from the application's client ID.
2. Register a dedicated OIDC application with authorization code and PKCE,
   a loopback callback matching the test client, and one assigned test user.
   On the custom server, add an access policy for that application and a rule
   allowing that user to use the authorization code grant with `openid`.
3. In this disposable sandbox, create a group named `redis:read` for the test user.
   Under the server's Claims tab, create an [access-token groups claim](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/)
   named `srh_roles` with the filter `^redis:read$` and include it for any scope.
   Keep membership under test administrator control.
4. Use the test client to [sign in with PKCE](https://developer.okta.com/docs/guides/implement-grant-type/authcodepkce/main/)
   and request `openid` to receive an access token and ID token together.
   Verify that the access token has the API audience, the application's
   `cid`, an array of scopes in `scp`, and `srh_roles: ["redis:read"]`.
   Record any mismatch before changing the test or the profile.

Check the issuer, audience, client and role mapping locally. Record the encoded
header and total lengths against the 4 KiB and 32 KiB limits.

Keep live credentials outside the repository. Preserve only sanitized JSON
payloads, replacing all personal, tenant, client, subject, session and token
identifiers consistently. Store the tenant type, capture date, mapping and
recapture steps alongside each fixture. Refresh timestamps in tests and sign
with the local test key. Rerun both workloads with the captured claim shapes.
After Phase 8, measure a prefixed JWT with a 1,000-command pipeline.
