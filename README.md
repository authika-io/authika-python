# Authika Python backend SDK

Use Python 3.12 or later. The package needs PyJWT with its cryptography extra
and includes type hints. It is a pre-release without a human security review,
so do not use it for real identities yet. Install it from a checkout with
`python -m pip install .`.

## Sign in

```python
from authika import Client

# Once per realm. Issuer and audience come from trusted configuration.
client = Client("https://login.example.com/realms/demo", "web")
sign_in = client.sign_in("https://app.example.com/callback")

# Login route: remember the handle for this browser and redirect to the URL.
started = sign_in.start()

# Callback route: pass the handle and the raw query of the request.
session = sign_in.finish(handle, query)
print(session.issuer, session.subject)

access_token = session.refresh()
session.sign_out()
```

`start_async`, `finish_async`, `refresh_async` and `sign_out_async` do the same in
a worker thread.

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Simultaneous calls share one request.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `Unavailable` then means that the issuer
  did not confirm it.
- `store` takes a shared store with an atomic `take` when several processes run.
  The default `MemoryStore` keeps up to 10000 pending sign-ins for ten minutes.
- `client_secret` authenticates an application that has a secret. `scope` starts
  with `openid`, the default.

## FastAPI and Django

Install the package with the extra `fastapi` or `django`. It works without both.

```python
from authika.fastapi import WebSignIn

auth = WebSignIn(sign_in)
app.include_router(auth.router)

@app.get("/")
async def home(person: Annotated[Identity, Depends(auth.required)]) -> str:
    return person.subject
```

```python
from authika.django import CacheStore, WebSignIn

sign_in = client.sign_in("https://app.example.com/callback", store=CacheStore())
auth = WebSignIn(sign_in)

@auth.required
def home(request):
    return HttpResponse(request.identity.subject)

urlpatterns = [path("", include(auth.urls)), path("", home)]
```

- Both add `/login`, the path of the redirect URI and `/logout`, which accepts only
  POST.
- `required` sends browsers without a session to `/login` and answers everyone
  else with 401. A refused sign-in is 403, an unavailable issuer 503.
- The browser gets a new session ID with every sign-in. Sessions with their tokens
  stay on the server for one hour at most (`lifetime`). A sign-out elsewhere takes effect
  here only after that. `client.user_info` checks at once.
- `auth.session(request)` returns the whole session, for example for its access token.
  Do not refresh it there, because other requests can use the same one.
- FastAPI: the cookies are `HttpOnly` and `SameSite=Lax`, and with an HTTPS redirect URI also
  `Secure` and bound to the host. Several processes need a shared `sessions` store and a
  shared `TransactionStore`. Sites below the same domain can still send a sign-out for a
  visitor, because `SameSite` does not separate them.
- Django: its own sessions are used, so set `SESSION_COOKIE_SECURE`. Signed-cookie
  sessions are refused, because they would give the tokens to the browser. A sign-in
  empties the session. The sign-out form needs `{% csrf_token %}`. Several
  processes need a shared cache with an atomic `add`, such as Redis or Memcached.
  Guarded views are synchronous.

Complete servers are in `examples`.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

```python
from authika import Client

# Once per realm. Issuer and audience come from trusted configuration.
client = Client("https://login.example.com/realms/demo", "web")

# During authorization, keep this object with one server-side transaction.
login = client.login(nonce)
# After state and PKCE checks, using the issuer's token response:
identity = login.verify(id_token, access_token)
print(identity.issuer, identity.subject)
```

In asynchronous code, `await login.verify_async(id_token, access_token)` does
the same in a worker thread. Cancelling it does not stop the running worker.

The call checks the ID token first. Only then does it send the access token to
the issuer and require the same person. Use issuer and subject together as the
account key, because two realms can have the same subject.
`client.user_info(access_token)` checks again later that the session is alive.

- Use a fresh random nonce and bind state to the initiating browser. One
  attempt consumes the login, even on failure and between threads. Never create
  it again from a replayed request. Several processes need a shared store that
  consumes each transaction atomically.
- `VerificationError` means that the sign-in is invalid, `Unavailable` that the
  issuer gave no usable answer. Start a new authorization after either.
- Never log inputs, or tracebacks that contain local variables.

| Argument | Meaning |
| --- | --- |
| `issuer` | HTTPS URL of the realm. HTTP works only on `127.0.0.1` and `[::1]` |
| `audience` | Client ID in that realm |
| `timeout` | Seconds for each whole request, 3 by default and at most 10. Looking up the host name is not included |
| `jwks` | One to three trusted keys, which replace the lookup at the issuer |

The issuer's endpoints come from its discovery document. They are read once and
must lie below the issuer. Requests use no redirects, proxies or retries. HTTPS
uses the system's trusted certificates or `SSL_CERT_FILE`.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. All keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

`Client.demo` accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

### Changes from earlier previews

`Client` replaces the `KeyCache` and `Login` constructors. `verify` returns an
`Identity` instead of the subject. The admin client moved from `authika_admin`
to `authika` and returns objects instead of dictionaries.

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```python
service = Client(issuer, "east-service")
tokens = service.service_tokens(client_secret, "demo.read")
access_token = tokens.get()

inspector = Client(issuer, "east-inspector").inspector(api_secret)
caller = inspector.authorize(headers.get("Authorization"), "demo.read")
print(caller.client_id, caller.scopes)
```

- `get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. Simultaneous calls share one request. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `authorize` checks the `Authorization` header and one scope. `inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- `VerificationError` means that the token or scope is missing. `Unavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```python
from authika import Admin

users = Admin("east", credential).users
record = users.create("alice", "demo")
users.disable("alice", record.version)
for user in users.all():
    print(user.id, user.enabled)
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
- `AsyncAdmin` offers the same operations for an event loop, with
  `async for user in users.all()`. Cancelling a call stops the wait and not the
  request, so a cancelled write may still be applied.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Tests

Run `python3 -B test_authika.py`, `test_flow.py`, `test_machine.py`,
`test_web.py` and `test_admin.py` from the repository root, and `mypy --strict authika`.
`test_web.py` needs both extras and `httpx`. The tests start loopback servers
on free ports. The Authika repository runs `live.py`, `live_admin.py`,
`cases.py` and `flow_runner.py` against running issuers with synthetic input on stdin.

A human security review remains a prerequisite for broader use.
