# py-auth-boilerplate

Python library for service-to-service auth in DareAISearch's FastAPI services. **Inbound:** verifies RS256 M2M
JWTs issued by iam-service (JWKS fetch + cache, `aud` = this service) via a FastAPI dependency. **Outbound:** mints
and caches client-credentials tokens from iam-service per audience. Both share a pluggable `Cache` protocol (Redis or
in-memory) with single-flight locks. Not on PyPI; installed from a GitHub tag. TypeScript twin: `ts-auth-boilerplate`.

## Stack

Python `>=3.14`, hatchling build, package `src/py_auth_boilerplate` (ships `py.typed`). Deps: `pyjwt[crypto]>=2.15.0`,
`redis>=8.1.0` (asyncio client), `pydantic>=2.13.5`, `httpx2>=2.13.1` (imported as `httpx2`), `fastapi>=0.141.1`.
Dev extra: uvicorn, pytest + pytest-asyncio (`asyncio_mode = auto`), ruff (line 110, rules E,F,I,UP,B; B008 ignored),
mypy strict (covers `py_auth_boilerplate` and `tests`).

## Public API (`py_auth_boilerplate.__all__`)

| Export | Signature | Purpose |
|---|---|---|
| `load_auth_config_from_env` | `(env: Mapping[str, str] \| None = None) -> AuthConfig` | pydantic-validate env (below); raises `AuthConfigError`; derives `jwks_url` |
| `AuthConfig` | frozen dataclass: `iam_service_url, jwks_url, service_name, jwks_cache_ttl_seconds, token_cache_max_ttl_seconds, clock_tolerance_seconds, client_id, client_secret, outbound_token_max_ttl_seconds, outbound_token_safety_margin_seconds` | |
| `create_auth_plugin` | `(*, app, config, cache, fetch_impl=None) -> AuthPlugin(require_auth, verify)` | `require_auth(request) -> dict` is a dependency (`Depends(plugin.require_auth)`): needs `Authorization: Bearer …`, sets `request.state.identity`, returns claims. `AuthError` → `UnauthorizedError` (reason logged via `logging`). **Also calls `register_http_error_handler(app)`** |
| `register_http_error_handler` | `(app) -> None` | exception handler for `HttpError` only → `{error, message}` |
| `create_jwt_verifier` | `(*, config, cache, fetch_impl=None) -> JwtVerifier(verify)` | `async verify(token) -> dict`: RS256 only, requires `exp` + `aud`, `aud == SERVICE_NAME`, leeway; **no `iss` check**; unknown `kid` rejected without refetch; key must decode to `RSAPublicKey`. Verdict cached `min(exp-now, TOKEN_CACHE_MAX_TTL_SECONDS)` |
| `create_token_provider` | `(*, config, cache, fetch_impl=None) -> TokenProvider(get_token)` | `async get_token(aud, custom_claims=None) -> str`: `POST <IAM>/token`, Basic auth, body `{aud, sub: SERVICE_NAME, exp, custom_claims?}`; cache `min(expires_in, max) - margin`, keyed per aud + claims hash. Missing creds → `AuthConfigError`; bad response → `UpstreamError` |
| `assert_claim_matches` | `(identity, claim_name, supplied_value=UNSET) -> None` | `UNSET` = no-op (explicit `None` is still checked); mismatch → `ForbiddenError` |
| `UNSET` | sentinel | distinguishes "field absent" from `None` |
| `RedisCache` | `RedisCache(redis.asyncio.Redis)`, `RedisCache.from_url(url, **kw)`, `aclose()` | TTLs as `PX` ms (ceil); locks `SET NX PX` + Lua compare-and-delete |
| `InMemoryCache` | `InMemoryCache()`, `.size` | per-process only |
| `Cache` (Protocol), `CacheSetManyEntry` | `get`, `set(key, value, ttl_seconds)`, `set_many`, `acquire_lock(key, ttl_ms)`, `release_lock(key, token)` | |
| `with_single_flight` | `(cache, lock_key, do_work, poll_for_cached, opts: SingleFlightOptions \| None)` | lock 15 s, poll 100 × 200 ms, 2 s failure marker |
| `acquire_lock`, `release_lock`, `wait_for_result`, `SingleFlightOptions` | low-level helpers | |
| `http_fetch`, `HttpClientOptions`, `FetchImpl` | `async http_fetch(url, {method, headers, content, timeout_seconds=10, follow_redirects=False})` | one `httpx2.AsyncClient` per call |
| Errors | `HttpError(status_code, message, code)`, `UnauthorizedError` (401), `ForbiddenError` (403), `AuthError`, `JwksUnavailableError`, `UpstreamError`, `AuthConfigError` | |
| `AuthPlugin`, `JwtVerifier`, `TokenProvider` | dataclasses holding the callables | |

Redis keys: `tok:<fp>:<sha256>`, `jwks:document:<fp>`, `jwks:refresh:lock:<fp>`, `iam_token:<fp>:<aud>[:<hash>]`
(the same scheme as the TS library).

## Environment variables (read by `load_auth_config_from_env`)

`IAM_SERVICE_URL` (required), `SERVICE_NAME` (required; inbound `aud`, sent as `sub` when minting — IAM ignores it),
`JWKS_CACHE_TTL_SECONDS` (900), `TOKEN_CACHE_MAX_TTL_SECONDS` (300), `CLOCK_TOLERANCE_SECONDS` (0), `CLIENT_ID`,
`CLIENT_SECRET` (optional, needed for `get_token`), `OUTBOUND_TOKEN_MAX_TTL_SECONDS` (3600),
`OUTBOUND_TOKEN_SAFETY_MARGIN_SECONDS` (30). `REDIS_URL` is only a convention for the consumer's
`RedisCache.from_url` call; the library never reads it.

## Install, pin, release

- Consumers: `"py-auth-boilerplate @ git+https://github.com/DareAISearch/py-auth-boilerplate.git@v0.1.4"` in
  `[project].dependencies`.
- Release (from git history: commits like "bump to 0.1.3" then a tag): bump `version` in `pyproject.toml`, run the
  checks, commit, tag `vX.Y.Z`, push the tag, update consumers' `@vX.Y.Z`. Never move a published tag.
- Tags: `v0.1.0` … `v0.1.4` (`v0.1.4` = HEAD: ms Redis TTLs, mypy on tests).

## Consumers (both pin `@v0.1.4`)

`services/platform/llm-gateway`, `services/platform/brand-intelligence` (they import `UNSET`,
`UnauthorizedError`, `assert_claim_matches`, `ForbiddenError`, `TokenProvider` among others).

## Repo map

```
src/py_auth_boilerplate/__init__.py        # public exports
config.py, errors.py, claims.py, http_client.py
jwt/jwt_verifier.py, outbound/token_provider.py, fastapi/auth_plugin.py
cache/{types,redis_cache,memory_cache}.py, lock/single_flight.py
tests/**                                   # pytest mirrors src; tests/cache/cache_contract.py shared Cache suite
tests/fixtures/keys.py                     # RSA test keys
examples/fastapi_server/server.py          # runnable example
```

## Run & check

```bash
pip install -e ".[dev]"
pytest                                    # Redis integration tests only when REDIS_URL is set
ruff check .
ruff format --check .
mypy
```

## TS / Py parity differences

- Error handler: Py handles `HttpError` only (FastAPI defaults for the rest); TS replaces Fastify's handler and
  turns unknown errors into JSON 500. The README's "anything else → generic 500" is FastAPI's default, not this
  library's code.
- `require_auth` returns the claims and sets `request.state.identity`; TS sets `request.identity`.
- `assert_claim_matches` uses the `UNSET` sentinel and `!=`; TS uses `undefined` and `!==`.
- Redis TTLs: `PX` ms here vs `EX` seconds in TS; `aclose()` vs `close()`.
- Non-finite numbers in custom claims hash differently from TS (both send `null` on the wire). Depth cap only (no
  explicit cycle check).

## Gotchas

- No issuer check (kb gaps #8). Callers' rules (`sub`, `webhook_url`) are the consumer's job.
- llm-gateway and brand-intelligence accept any `webhook_aud` (kb gaps #10); this library does not prevent it.
- Every `http_fetch` creates a new `AsyncClient` (no connection reuse).
- Python 3.14 is required; older interpreters fail at install.

## Related docs

`D:\dais\services\docs\dareaisearch-kb\auth.md`, `services\platform-core.md`, `gaps-and-risks.md`;
sibling `D:\dais\services\libs\ts-auth-boilerplate`; `README.md` here.
