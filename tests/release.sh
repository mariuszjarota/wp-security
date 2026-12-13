#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WP_SECURITY_RELEASE_LIBRARY_ONLY=1 source "$ROOT/scripts/prepare-release.sh"

assert_equals() {
  local expected="$1"
  local actual="$2"
  local description="$3"
  if [[ "$expected" != "$actual" ]]; then
    printf 'FAIL: %s\nExpected: <%s>\nActual:   <%s>\n' "$description" "$expected" "$actual" >&2
    exit 1
  fi
  printf 'PASS: %s\n' "$description"
}

assert_fails() {
  local description="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    printf 'FAIL: %s (command unexpectedly succeeded)\n' "$description" >&2
    exit 1
  fi
  printf 'PASS: %s\n' "$description"
}

assert_equals "1.5.17" "$(wp_security_next_version "1.5.16" "fix: correct release metadata")" "patch release calculation"
assert_equals "1.6.0" "$(wp_security_next_version "1.5.16" "feat: add a security control")" "minor release calculation"
assert_equals "2.0.0" "$(wp_security_next_version "1.5.16" "fix: change API

BREAKING CHANGE: the old behavior is removed")" "breaking-change release calculation"
assert_equals "2.0.0" "$(wp_security_next_version "1.5.16" "feat!: replace the public API")" "Conventional Commit breaking marker"
assert_fails "reject malformed base version" wp_security_next_version "1.5" "fix: invalid base"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
cd "$TEMP_DIR"
git init -q
git config user.name "WP Security Release Tests"
git config user.email "release-tests@example.invalid"
mkdir -p scripts
cat > wp-security.php <<'PHP'
<?php
/**
 * Plugin Name: WP Security
 * Version: 1.5.16
 */
final class WP_Security {
    const VERSION = '1.5.16';
}
PHP
printf 'Initial documentation\n' > README.md
printf 'Initial license\n' > LICENSE
git add .
git commit -qm "chore: initial fixture"
BASE_COMMIT="$(git rev-parse HEAD)"

# Reproduce the actual regression: a meaningful README change sorts before a
# version-only wp-security.php change, which is the final path in git diff.
printf 'Updated documentation\n' > README.md
sed -i 's/Version: 1.5.16/Version: 1.5.17/' wp-security.php
sed -i "s/VERSION = '1.5.16'/VERSION = '1.5.17'/" wp-security.php
git add .
git commit -qm "docs: update release documentation and synchronize version"
MEANINGFUL="$(wp_security_meaningful_changes "$BASE_COMMIT" HEAD)"
assert_equals "README.md" "$MEANINGFUL" "version-only final path does not fail change detection"

# A commit containing only the two version fields must be skipped cleanly.
VERSION_BASE="$(git rev-parse HEAD)"
sed -i 's/Version: 1.5.17/Version: 1.5.18/' wp-security.php
sed -i "s/VERSION = '1.5.17'/VERSION = '1.5.18'/" wp-security.php
git add wp-security.php
git commit -qm "chore: synchronize plugin version"
VERSION_ONLY="$(wp_security_meaningful_changes "$VERSION_BASE" HEAD)"
assert_equals "" "$VERSION_ONLY" "version-only commit is not considered a meaningful release"

# Real PHP code changes in the plugin must still trigger a release.
CODE_BASE="$(git rev-parse HEAD)"
printf '\n// Meaningful code change\n' >> wp-security.php
git add wp-security.php
git commit -qm "fix: change plugin behavior"
CODE_CHANGE="$(wp_security_meaningful_changes "$CODE_BASE" HEAD)"
assert_equals "wp-security.php" "$CODE_CHANGE" "plugin code changes remain meaningful"

# The version writer must update both the WordPress header and runtime constant.
wp_security_update_version wp-security.php "1.5.19"
wp_security_verify_version_file wp-security.php "1.5.19"
assert_equals "1.5.19" "$(wp_security_read_header_version wp-security.php)" "version update keeps header and runtime constant synchronized"

printf '\nAll release preparation regression tests passed.\n'
