# List recipes
default:
    @just --list

# Run the backend on :3000 (serves apps/web/dist if built)
dev-api:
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
up:
    docker compose -f docker/docker-compose.yml up -d --build

# Stop the Docker stack
down:
    docker compose -f docker/docker-compose.yml down
