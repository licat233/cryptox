#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

node "$ROOT/spec/v2/interop/javascript-cli.js" emit > "$TMP/javascript.json"
node --experimental-strip-types "$ROOT/spec/v2/interop/typescript-cli.ts" emit > "$TMP/typescript.json"
php "$ROOT/php/v2/interop.php" emit > "$TMP/php.json"
(cd "$ROOT/golang/v2" && go run ./cmd/interop emit) > "$TMP/golang.json"

for producer in javascript typescript php golang; do
  for consumer in javascript typescript php golang; do
    case "$consumer" in
      javascript) node "$ROOT/spec/v2/interop/javascript-cli.js" decrypt < "$TMP/$producer.json" ;;
      typescript) node --experimental-strip-types "$ROOT/spec/v2/interop/typescript-cli.ts" decrypt < "$TMP/$producer.json" ;;
      php) php "$ROOT/php/v2/interop.php" decrypt < "$TMP/$producer.json" ;;
      golang) (cd "$ROOT/golang/v2" && go run ./cmd/interop decrypt < "$TMP/$producer.json") ;;
    esac
  done
done

echo "Cryptox v2 interoperability passed: 16 producer/consumer combinations (password + share-key checks)."
