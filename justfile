# Google OAuth credentials live outside the repo (see README.md).
secrets_file := env("GYRE_SECRETS_DIR", env("HOME") / ".gyre/secrets") / "google.env"

# List recipes
default:
    @just --list

# Start only Postgres (on localhost:5433), for local development
db: env-file
    docker compose --env-file .env -f docker/docker-compose.yml up -d db

# Run the backend on :3000 (needs `just db`; serves apps/web/dist if built)
dev-api: env-file
    set -a && . "{{secrets_file}}" && set +a && cargo run --bin gyre

# Run the Vite dev server on :5173 (proxies /api to :3000)
dev-web:
    cd apps/web && npm install && npm run dev

# Format, lint and test the Rust workspace
check:
    cargo fmt --all --check
    cargo hakari generate --diff
    cargo hakari manage-deps --dry-run
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

# Regenerate workspace-hack after adding or changing dependencies
hakari:
    cargo hakari generate
    cargo hakari manage-deps --yes

# Build the web app
build-web:
    cd apps/web && npm ci && npm run build

# Build and start the stack in Docker on :8080
up: env-file
    docker compose --env-file .env -f docker/docker-compose.yml up -d --build

# Stop the Docker stack (keeps the database volume)
down:
    docker compose -f docker/docker-compose.yml down

[private]
env-file:
    @test -f .env || (echo "Missing .env: run 'cp .env.example .env'" >&2; exit 1)
    @test -f "{{secrets_file}}" || (echo "Missing {{secrets_file}}: see 'Google OAuth setup' in README.md" >&2; exit 1)
    @if grep -qE '^[[:space:]]*(export[[:space:]]+)?GOOGLE_CLIENT_(ID|SECRET)[[:space:]]*=[[:space:]]*[^[:space:]]' .env; then echo "Google credentials found in .env: move them to {{secrets_file}} and delete them from .env" >&2; exit 1; fi
    @if [ -n "$(find "{{secrets_file}}" -perm -004 -o -perm -040)" ]; then echo "{{secrets_file}} is readable by others: run 'chmod 600 {{secrets_file}}'" >&2; exit 1; fi
