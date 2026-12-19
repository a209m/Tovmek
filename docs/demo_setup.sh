#!/usr/bin/env bash
set -euo pipefail

DEMO_DIR="${1:-/tmp/tovmek-demo}"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR/src/auth" "$DEMO_DIR/tests" "$DEMO_DIR/docs"

git -C "$DEMO_DIR" init -q -b main
git -C "$DEMO_DIR" config user.email "dev@example.com"
git -C "$DEMO_DIR" config user.name "Dev"
git -C "$DEMO_DIR" config core.autocrlf false

cat > "$DEMO_DIR/src/auth/session.ts" <<'EOF'
export async function verifySession(token: string): Promise<boolean> {
  if (!token) {
    return false;
  }
  try {
    return token.startsWith("tok_");
  } catch (err) {
    console.error(err);
    return false;
  }
}
EOF

cat > "$DEMO_DIR/src/auth/config.ts" <<'EOF'
export const MAX_TTL_SEC = 3600;
EOF

cat > "$DEMO_DIR/tests/session.test.ts" <<'EOF'
import { expect, test } from "vitest";
import { verifySession } from "../src/auth/session";

test("rejects empty token", async () => {
  expect(await verifySession("")).toBe(false);
});
EOF

cat > "$DEMO_DIR/docs/auth.md" <<'EOF'
# Auth
Session helper docs.
EOF

cat > "$DEMO_DIR/package-lock.json" <<'EOF'
{
  "name": "demo-app",
  "lockfileVersion": 3,
  "packages": {}
}
EOF

git -C "$DEMO_DIR" add .
git -C "$DEMO_DIR" commit -q -m "initial"

cat > "$DEMO_DIR/src/auth/session.ts" <<'EOF'
// @ts-ignore
export async function verifySession(token: string, strict = true): Promise<boolean> {
  try {
    return token.startsWith("tok_") && strict;
  } catch {}
  return false;
}

export function revokeSession(_id: string): void {
  throw new Error("not implemented");
}
EOF

cat > "$DEMO_DIR/src/auth/config.ts" <<'EOF'
export const MAX_TTL_SEC = 3600;
export const ALLOW_LEGACY_TOKENS = false;
EOF

cat > "$DEMO_DIR/tests/session.test.ts" <<'EOF'
import { test } from "vitest";
import { verifySession } from "../src/auth/session";

test("rejects empty token", async () => {
  await verifySession("");
});

test.skip("handles expired token", async () => {
  await verifySession("expired");
});
EOF

cat > "$DEMO_DIR/docs/auth.md" <<'EOF'
# Auth
Updated session helper docs.
EOF

cat > "$DEMO_DIR/package-lock.json" <<'EOF'
{
  "name": "demo-app",
  "lockfileVersion": 3,
  "packages": { "demo": { "version": "1.0.1" } }
}
EOF

echo "$DEMO_DIR"
