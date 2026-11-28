#!/usr/bin/env bash
# Compile and run PhishGuard (Linux/macOS). Requires JDK 21+.
set -e
mkdir -p out
javac --release 21 -d out src/*.java

# Secrets (DB_URL, DB_USER, DB_PASS, SB_KEY, PORT) live in a private .env file that is NOT committed.
# Copy .env.example to .env and fill it in. Without it the app runs with file storage and no Safe Browsing.
if [ -f .env ]; then set -a; . ./.env; set +a; fi

java -cp "out:lib/*" Main
