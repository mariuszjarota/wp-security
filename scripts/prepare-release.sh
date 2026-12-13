#!/usr/bin/env bash
set -Eeuo pipefail

wp_security_validate_version() {
  local version="$1"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    printf 'Invalid semantic version: %s (expected MAJOR.MINOR.PATCH)\n' "$version" >&2
    return 1
  }
}

wp_security_read_header_version() {
  local file="$1"
  awk '$1 == "*" && $2 == "Version:" { print $3; exit }' "$file"
}

wp_security_meaningful_changes() {
  local previous_tag="$1"
  local target_sha="$2"
  local changes path code_diff

  changes="$(git diff --name-only "$previous_tag" "$target_sha" -- '*.php' 'assets/**' 'languages/**' 'README.md' 'LICENSE' 'SECURITY.md' 'CONTRIBUTING.md' 'TODO.md' 'tests/**')"
  [[ -n "$changes" ]] || return 0

  while IFS= read -r path; do
    [[ -n "$path" ]] || continue

    if [[ "$path" == "wp-security.php" ]]; then
      code_diff="$(git diff --unified=0 "$previous_tag" "$target_sha" -- wp-security.php |
        grep -E '^[+-]' |
        grep -vE '^(---|\+\+\+)' |
        grep -vE '^[+-][[:space:]]*(\* Version:|const VERSION[[:space:]]*=)' || true)"
      if [[ -n "$code_diff" ]]; then
        printf '%s\n' "$path"
      fi
    else
      printf '%s\n' "$path"
    fi
  done <<< "$changes"
}

wp_security_next_version() {
  local base="$1"
  local messages="$2"
  local major minor patch

  wp_security_validate_version "$base" || return 1
  IFS='.' read -r major minor patch <<< "$base"

  if grep -Eiq 'BREAKING CHANGE:|^[a-zA-Z]+(\([^)]*\))?!:|\[major\]' <<< "$messages"; then
    major=$((major + 1))
    minor=0
    patch=0
  elif grep -Eiq '^(feat|feature)(\([^)]*\))?:|\[minor\]' <<< "$messages"; then
    minor=$((minor + 1))
    patch=0
  else
    patch=$((patch + 1))
  fi

  printf '%s.%s.%s\n' "$major" "$minor" "$patch"
}

wp_security_update_version() {
  local file="$1"
  local version="$2"
  WP_SECURITY_VERSION_FILE="$file" VERSION="$version" php <<'PHP'
<?php
$file = getenv('WP_SECURITY_VERSION_FILE');
$version = getenv('VERSION');
$content = file_get_contents($file);
if (false === $content) {
    fwrite(STDERR, "Unable to read plugin entry point: {$file}\n");
    exit(1);
}
$header = preg_replace_callback(
    '/^([ \t]*\*[ \t]*Version:[ \t]*)[0-9]+\.[0-9]+\.[0-9]+[^\r\n]*$/m',
    static function ($matches) use ($version) {
        return $matches[1] . $version;
    },
    $content,
    1,
    $headerCount
);
$constant = preg_replace(
    '/(\bconst[ \t]+VERSION[ \t]*=[ \t]*)[\'"][^\'"]+[\'"]/',
    '$1' . var_export($version, true),
    $header,
    1,
    $constantCount
);
if (1 !== $headerCount || 1 !== $constantCount) {
    fwrite(
        STDERR,
        sprintf(
            "Expected exactly one plugin Version header and VERSION constant; found header=%d constant=%d.\n",
            $headerCount,
            $constantCount
        )
    );
    exit(1);
}
if (false === file_put_contents($file, $constant)) {
    fwrite(STDERR, "Unable to write updated plugin version.\n");
    exit(1);
}
PHP
}

wp_security_verify_version_file() {
  local file="$1"
  local expected="$2"
  local header constant

  header="$(wp_security_read_header_version "$file")"
  constant="$(php -r '
    $content = file_get_contents($argv[1]);
    if (1 !== preg_match("/\\bconst[ \\t]+VERSION[ \\t]*=[ \\t]*[\\x27\\\"]([^\\x27\\\"]+)[\\x27\\\"];/", $content, $matches)) {
        exit(2);
    }
    echo $matches[1];
  ' "$file")"

  [[ "$header" == "$expected" ]] || {
    printf 'Plugin header version mismatch: expected %s, found %s\n' "$expected" "${header:-<missing>}" >&2
    return 1
  }
  [[ "$constant" == "$expected" ]] || {
    printf 'VERSION constant mismatch: expected %s, found %s\n' "$expected" "${constant:-<missing>}" >&2
    return 1
  }
}

wp_security_prepare_release() {
  local current previous_tag changes base range messages version existing_assets existing_release
  local archive_listing

  : "${GITHUB_SHA:?GITHUB_SHA is required}"
  : "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
  : "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
  : "${GH_TOKEN:?GH_TOKEN is required}"

  for command_name in git gh php rsync zip unzip; do
    command -v "$command_name" >/dev/null 2>&1 || {
      printf 'Required release command is unavailable: %s\n' "$command_name" >&2
      return 1
    }
  done

  git fetch --force --tags origin
  git cat-file -e "${GITHUB_SHA}^{commit}" || {
    printf 'Target commit is not available locally: %s\n' "$GITHUB_SHA" >&2
    return 1
  }

  current="$(wp_security_read_header_version wp-security.php)"
  wp_security_validate_version "$current"

  previous_tag="$(gh release list --repo "$GITHUB_REPOSITORY" --limit 1 --json tagName --jq '.[0].tagName // ""')"
  existing_release=false
  if [[ -n "$previous_tag" ]]; then
    git rev-parse --verify "${previous_tag}^{commit}" >/dev/null || {
      printf 'Latest published release tag does not resolve to a commit: %s\n' "$previous_tag" >&2
      return 1
    }
    if ! git merge-base --is-ancestor "$previous_tag" "$GITHUB_SHA"; then
      printf 'Refusing to release stale commit %s: latest published tag %s is not its ancestor.\n' "$GITHUB_SHA" "$previous_tag" >&2
      return 1
    fi

    base="${previous_tag#v}"
    wp_security_validate_version "$base"
    changes="$(wp_security_meaningful_changes "$previous_tag" "$GITHUB_SHA")"
    if [[ -z "$changes" ]]; then
      existing_assets="$(gh release view "$previous_tag" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name')"
      if grep -Fxq 'wp-security.zip' <<< "$existing_assets"; then
        echo "No meaningful plugin changes since $previous_tag and the release asset is present; skipping release."
        echo "skip=true" >> "$GITHUB_OUTPUT"
        return 0
      fi

      echo "Release $previous_tag exists without wp-security.zip; rebuilding the same version to repair the incomplete release."
      version="$base"
      existing_release=true
    else
      range="$previous_tag..$GITHUB_SHA"
      messages="$(git log --format=%B "$range")"
      version="$(wp_security_next_version "$base" "$messages")"
    fi
  else
    range="$GITHUB_SHA"
    base="$current"
    wp_security_validate_version "$base"
    messages="$(git log --format=%B "$range")"
    version="$(wp_security_next_version "$base" "$messages")"
  fi

  wp_security_update_version wp-security.php "$version"
  wp_security_verify_version_file wp-security.php "$version"

  rm -rf dist/wp-security dist/wp-security.zip
  mkdir -p dist/wp-security
  rsync -a ./ dist/wp-security/ \
    --exclude '.git' \
    --exclude '.github' \
    --exclude 'dist' \
    --exclude 'tests' \
    --exclude 'scripts' \
    --exclude 'TODO.md' \
    --exclude 'node_modules' \
    --exclude 'vendor' \
    --exclude '.env*' \
    --exclude '.wp-env*' \
    --exclude '*.log' \
    --exclude '*.sql' \
    --exclude '*.pem' \
    --exclude '*.key'

  [[ -s dist/wp-security/wp-security.php ]] || {
    echo "Release package is missing wp-security.php." >&2
    return 1
  }
  [[ -s dist/wp-security/LICENSE ]] || {
    echo "Release package is missing LICENSE." >&2
    return 1
  }

  (cd dist && zip -qr wp-security.zip wp-security)
  unzip -t dist/wp-security.zip

  archive_listing="$(unzip -Z1 dist/wp-security.zip)"
  grep -Fxq 'wp-security/wp-security.php' <<< "$archive_listing"
  grep -Fxq 'wp-security/LICENSE' <<< "$archive_listing"
  if grep -Eq '(^|/)(\.git|\.github|tests|dist)/' <<< "$archive_listing"; then
    echo "Release archive contains excluded development files." >&2
    return 1
  fi
  unzip -p dist/wp-security.zip wp-security/wp-security.php | grep -Fq "Version: $version"
  echo "Prepared WP Security release v$version from $GITHUB_SHA."
  echo "version=$version" >> "$GITHUB_OUTPUT"
  echo "existing_release=$existing_release" >> "$GITHUB_OUTPUT"
  echo "skip=false" >> "$GITHUB_OUTPUT"
}

if [[ "${WP_SECURITY_RELEASE_LIBRARY_ONLY:-0}" != "1" ]]; then
  trap 'status=$?; printf "::error::Release preparation failed at line %s (exit %s): %s\n" "$LINENO" "$status" "$BASH_COMMAND" >&2; exit "$status"' ERR
  wp_security_prepare_release
fi
