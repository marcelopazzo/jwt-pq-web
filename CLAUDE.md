# CLAUDE.md — jwt-pq-web

## What is this?

Rails 8 website and live verifier for the [jwt-pq](https://github.com/marcelopazzo/jwt-pq) gem. Two jobs:

1. **Landing / docs** — explain post-quantum JWT signatures and how to use the gem.
2. **Live verifier** — `POST /verify` takes a token + JWK and validates them using the actual `jwt-pq` gem running server-side. A known-good JWKS is published at `/.well-known/jwks.json` and sample tokens are generated on demand at `/samples/:alg`.

Signing is deliberately not exposed. Adopters should not paste real private keys into a public web form.

## Development commands

Ruby and CMake versions are pinned in `.tool-versions` and managed with mise: run `mise install` once, then run every Ruby command through `mise exec --` (e.g. `mise exec -- bin/rails test`). Do not use asdf, rbenv or the system Ruby.

```bash
bin/setup                       # Install deps + prepare DB (first run)
bin/dev                         # Start dev server (Puma + Tailwind watcher)
bin/rails test                  # Run unit tests
bin/rails test:system           # Run system tests (headless Chrome)
bundle exec rubocop             # Lint (Rails Omakase)
bundle exec rubocop -a          # Auto-fix
bundle exec brakeman --no-pager # Security scan
bin/bundler-audit check --update # Gem CVE audit
bin/rails jwks:show             # Print the current public JWKS
bin/rails jwks:rotate           # Rotate the long-lived JWKS key pair
```

## Architecture

- `app/controllers/verify_controller.rb` — `POST /verify` endpoint, rate-limited
- `app/controllers/jwks_controller.rb` — serves `/.well-known/jwks.json`
- `app/controllers/samples_controller.rb` — `GET /samples/:id` returns `{ token, jwk }`
- `app/controllers/pages_controller.rb` — static landing / docs pages
- `app/controllers/concerns/size_limited.rb` — input byte caps for `/verify`
- `app/services/verifier.rb` — wraps `JWT.decode` and normalises errors to a struct
- `app/services/sample_token_factory.rb` — generates ephemeral ML-DSA and composite ML-DSA keys + signs a demo token
- `app/services/jwks_key_store.rb` — long-lived ML-DSA-65 key pair persisted on the Kamal volume
- `app/javascript/controllers/debugger_controller.js` — Stimulus controller for the `/debugger` page
- `config/deploy.yml` — Kamal config;
- `.github/workflows/deploy.yml` — manual-trigger deploy via `kamal deploy`

## Stack

- Rails 8 + SQLite + Propshaft + Importmap + Tailwind + Stimulus + Turbo
- Solid Queue / Solid Cache / Solid Cable (no Redis)
- Puma behind Thruster
- Kamal 2 for deploy
- `jwt-pq ~> 0.12` (the whole reason this app exists)
- `ed25519 ~> 1.4` (used by jwt-pq only for its deprecated `EdDSA+ML-DSA-*` mode; the samples do not need it, since composite keys use Ruby's `openssl`)

## System dependency

Since jwt-pq 0.11 the gem ships precompiled platform gems that bundle liboqs (`x86_64-linux-gnu`, `aarch64-linux-gnu`, `x86_64-linux-musl`, `aarch64-linux-musl`, `arm64-darwin`), so `bundle install` needs no CMake or C compiler for it on those platforms; production (aarch64 glibc) and CI (x86_64 glibc) use them. Keep those platforms in `Gemfile.lock`. CMake and a C compiler are only needed for a source install on any other platform (locally, CMake comes from mise via `.tool-versions`). The app uses the default liboqs backend; do not set `JWT_PQ_BACKEND`. Since jwt-pq 0.8.0 liboqs is loaded at the first ML-DSA operation, not at boot, so `/up` loads it explicitly and returns 503 when it is unavailable.

## Deploy

- **Host**: Hetzner CAX11 ARM server (`46.225.176.175`); kamal-proxy terminates SSL and routes by `Host:` header.
- **Domain**: `jwt-pq.marcelopazzo.com`
- **Trigger**: manual only via GitHub Actions `workflow_dispatch`.
- **Secrets (GitHub)**: `SSH_PRIVATE_KEY`, `RAILS_MASTER_KEY`. `GITHUB_TOKEN` is used for GHCR registry auth.
- **Invariants** — do not break:
  - Service name stays `jwt-pq-web`.
  - Volume stays `jwt_pq_web_storage`.
  - SSH user is `jwt-pq-deploy` — a **dedicated** account, member of the `docker` group with no sudo rights.
  - Host key is pinned in the workflow — update if the server is ever rekeyed.

## Rules

- **Never expose a signing endpoint.** Verify and sample generation only. Samples use ephemeral keys destroyed (`destroy!`) after signing.
- **Cap inputs aggressively.** `/verify` rejects tokens > 16 KB and pubkeys > 8 KB. Rate limit is 10/min per IP. Do not raise these casually.
- **Always destroy private key material** after use — `ensure key&.destroy!` in any path that allocates a `JWT::PQ::Key`, `JWT::PQ::CompositeKey` or `JWT::PQ::HybridKey`.
- **Never log user input** — `priv` is in `filter_parameters`; do not add other params that could carry credentials.
- **Never commit `config/master.key`.** It's gitignored. If it ever lands in the index, stop and fix before committing.
- **Do not add auth, analytics, or user-submitted persistence.** The site is read-only public by design.
- **Double-quoted strings** everywhere in Ruby.
- **Conventional commits** (`feat:`, `fix:`, `chore:`, `docs:`, `test:`, `ci:`). One commit per logical step.
- **No `Co-Authored-By`** trailer on any commit.
- **No emojis** in code, commits, or UI copy.
- **All code, commits, docs, UI copy in English.**
- **Keep the Ruby version in sync.** A Ruby bump updates `.tool-versions`, `.ruby-version` and the Dockerfile's `RUBY_VERSION` in the same PR; CI checks they match.
- **Run tests after every change** — `bin/rails test && bundle exec rubocop`.
- **Push and open a PR when the task asks for one.** Work on your own branch; never push to `main`, never force-push a branch you did not create, and never merge or deploy without the maintainer's explicit OK. One PR per logical change, merged with squash.
- **After a merge that affects production, remind the maintainer to run `deploy.yml`.** Deploys are manual only.

## When the gem changes

This site is downstream of `jwt-pq`. Every gem release is followed by a site PR covering everything in it. The PR can be opened as a draft before the release, but the `Gemfile.lock` bump can only be added once the version is on RubyGems, and the PR must not merge before that. In PR bodies, reference gem PRs as `marcelopazzo/jwt-pq#N`: a bare `#N` links to this repository. Check the copy against the gem's README, CHANGELOG, MIGRATING, SECURITY.md and SPEC.md for that version.

When the gem releases a version:

- Bump the `Gemfile` constraint and run `bundle update jwt-pq`.
- Run the full test suite — fixture tokens / JWKs may need regenerating via `bin/rails runner script/generate_fixtures.rb`.
- If the gem adds or removes an algorithm, keep `SampleTokenFactory::ALGORITHMS`, the `samples` route constraint, the sample buttons in `app/views/shared/_debugger.html.erb` and `VerifyController::ALLOWED_ALGS` in step. An algorithm whose keys have no JWK form (such as the deprecated `EdDSA+ML-DSA-*`) can be neither sampled nor verified here.
- Update copy on `/quickstart`, `/algorithms`, `/hybrid`, `/security` if the public API or threat model changed.
