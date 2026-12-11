# jwt-pq-web

Website and live verifier for the [jwt-pq](https://github.com/marcelopazzo/jwt-pq)
Ruby gem.

The app serves the landing page and documentation for the gem, plus a
live JWT debugger that verifies post-quantum tokens against the real
`jwt-pq` library server-side — no JavaScript reimplementation.

## Running locally

Tool versions are pinned in `.tool-versions` (Ruby, plus the CMake that
jwt-pq needs only where it builds liboqs from source) and are meant to be
managed with [mise](https://mise.jdx.dev):

1. Install mise and a C compiler with `make` (on macOS:
   `xcode-select --install`). Other gems in the bundle, such as Puma,
   build native extensions.
2. `mise install` installs the pinned Ruby and CMake.
   On Linux (x86_64/aarch64, glibc or musl) and Apple Silicon macOS,
   `bundle install` uses jwt-pq's precompiled gem, which bundles liboqs.
   Elsewhere it builds liboqs from source with that CMake. The app uses
   that default liboqs backend, so leave `JWT_PQ_BACKEND` unset.
3. `mise exec -- bin/setup` installs gems, prepares the database and
   starts `bin/dev` (pass `--skip-server` to stop before the server).
4. http://localhost:3000

Run the other commands through mise too (`mise exec -- bin/rails test`),
or activate mise in your shell so they pick up the pinned versions.

When bumping Ruby, update `.tool-versions`, `.ruby-version` and the
`RUBY_VERSION` in the `Dockerfile` together; CI fails if they disagree.

## Tests

```bash
bin/rails test           # Unit and controller tests
bin/rails test:system    # Debugger end-to-end (Selenium + headless Chrome)
bundle exec rubocop
bundle exec brakeman --no-pager
```

## Key endpoints

- `GET /` — landing page
- `GET /quickstart` `GET /algorithms` `GET /hybrid` `GET /security` `GET /debugger`
- `POST /verify` — accepts `{ token, pubkey }`, runs `jwt-pq` server-side,
  returns `{ valid, algorithm, header, payload }` or `{ valid: false, error }`
- `GET /samples/:id` — returns a freshly signed ML-DSA or composite
  ML-DSA sample token and its public JWK (for the debugger "Load sample"
  buttons), e.g. `/samples/ml_dsa_65` or `/samples/ml_dsa_65_es256`
- `GET /.well-known/jwks.json` — stable public JWKS (ML-DSA-65) for
  integration testing
- `GET /up` — health check; loads jwt-pq's ML-DSA backend and returns 503
  if it cannot

## JWKS rotation

Keys live on a persistent volume mounted at `/rails/storage` (see
`config/deploy.yml`). Rotation is manual:

```bash
bin/rails jwks:show      # Inspect current kid
bin/rails jwks:rotate    # Generate a fresh ML-DSA-65 key
```

## License

MIT
