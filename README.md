# Python backend SDK for the synthetic issuer (#153)

This source-only example uses the existing demo environment with Python 3.10+
and PyJWT[crypto] (tested with 2.13.0). Run from the repository root with
`python3 -B test_authika.py` and `python3 -B test_admin.py`. Use the live runner only with the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md). Never use real credentials.

## Callback contract

Before redirecting the browser, generate a fresh random nonce and bind a
single `Login` object to the server-side transaction. Create one `KeyCache`
per realm from trusted configuration and share it. You can pass a trusted JWKS
dictionary instead to pin one or two keys. Do not select keys or servers from
incoming tokens. Validate state, callback issuer and PKCE before passing the
exchange result to the same object. With this directory on the import path:

```python
from authika import KeyCache, Login

east_keys = KeyCache("http://127.0.0.1:8081/east")  # once per process

login = Login("http://127.0.0.1:8081/east", "east-web", east_keys, nonce)
# Retain this instance across the redirect. In an asynchronous callback:
subject = await login.verify_async(id_token, access_token)
```

For synchronous code call `login.verify(id_token, access_token)` instead.
One attempt consumes the object even on failure. Reject unknown, expired and
repeated callbacks. Never recreate the object from a replayed request.
The lock serializes consumption within one process. Multi-process deployments
would require an atomic shared transaction store and expiry policy.

Only the two fixed loopback demo issuers and their assigned web clients are
accepted. The ID token must match the synthetic RS256 profile, exact issuer,
single audience, nonce and time constraints. Only after verification will the
client send the opaque access token to the same realm's UserInfo route and
require a matching subject. No redirects, retries or caller-provided paths.
This corroborates identity for the demo. It cannot bind an access token to a
particular login for the same subject or authorize access to an arbitrary API.

Handle `VerificationError` by denying login and `Unavailable` by failing closed
and starting a new transaction if needed. The timeout bounds individual socket
operations in seconds (default 3, maximum 10). Cancellation of the async
wrapper cannot stop an already running worker. Limit concurrent work externally.
Never log inputs, exception chains or tracebacks containing local variables.

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. Both keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```python
from authika_admin import Admin

users = Admin("east", credential).users
record = users.create("alice", "demo")
users.disable("alice", record["version"])
for user in users.all():
    print(user["id"], user["enabled"])
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `AdminError.code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.
- Calls block. Use `asyncio.to_thread` from asynchronous code.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Evidence and limits

Tests use ephemeral RSA keys and simulated HTTP responses for rejection of
incorrect signatures, issuers, audiences, nonce and expiry, replay races,
timeout, redirects, authorization failures and redacted public errors.
`python3 -B live.py` reads one harness-generated JSON object from
stdin containing `issuer`, `audience`, `jwks`, `nonce`, `id_token` and
`access_token`. It checks actual UserInfo and rejects a second use.
The harness supplies trusted transaction inputs for testing only.

`python3 -B live_admin.py` exercises a running administration example.

Production use requires human security review, protected transport,
dependency review and durable transaction management.
Install from the extracted directory with `python -m pip install .`.
