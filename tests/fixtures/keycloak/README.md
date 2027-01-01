# Keycloak test realm

Captured on 2027-01-01 UTC from an isolated Keycloak 26.5.7 development realm
using a public OIDC client with direct access grants. All names, addresses,
client and realm labels are test data. The original issuer, generated identifiers,
hashes and timestamps were replaced. No encoded credentials are stored here.

| Token | Encoded header bytes | Total encoded bytes |
|---|---:|---:|
| Access | 111 | 1086 |
| ID | 111 | 1025 |

The access token depends on the authorized party because it has no audience
claim. The ID token has both an audience and an authorized party matching the
client. The HTTP test expects a 401 for the ID token even though its signature,
issuer, timestamps and audience pass verification.

## Recapture

1. Run `quay.io/keycloak/keycloak:26.5.7` in development mode bound only to
   loopback. Create a disposable realm named `test` and a public OIDC client
   named `srh`. Enable direct access grants only in this isolated realm.
2. Add a client role named `redis:read`. Add a User Client Role mapper for
   `srh` with a multivalued string claim named `resource_access.srh.roles`.
   Include it in access tokens only. Leave the audience mapper unset for this client.
3. Assign that role to a disposable user named `reader` with a complete test
   profile and a random, non-temporary password. Request `scope=openid` with
   the password grant at `/realms/test/protocol/openid-connect/token` using
   the test client and user. Keep the response in memory.
4. Record the encoded lengths and decode the middle segment of each JWT locally.
   Replace the issuer with `https://issuer.test/realms/test`, substitute fixture
   values for all identifiers, hashes and personal fields, and normalize times.
   Preserve claim types and omissions. Discard the realm and credentials.
5. Review the JSON files, update the date and lengths, and run
   `cargo test --test phase6_http captured_keycloak`. The test refreshes times
   and signs both payloads using the repository's RSA test key.
