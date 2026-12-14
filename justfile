# List recipes
default:
    @just --list

# Start only Postgres (on localhost:5433), for local development
db: env-file
    docker compose --env-file .env -f docker/docker-compose.yml up -d db

# Run the backend on :3000 (needs `just db`; serves apps/web/dist if built)
dev-api: env-file
    cargo run --bin gyre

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
    @test -f .env || (echo "Missing .env: run 'cp .env.example .env' and fill in the Google OAuth client" >&2; exit 1)
