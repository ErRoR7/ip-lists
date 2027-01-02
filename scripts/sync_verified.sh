#!/usr/bin/env bash
# scripts/sync_verified.sh
# Download selected IP lists from GitHub Pages (or custom --base-url),
# verify every file against SHA256SUMS.txt in a temporary directory,
# atomically move verified files into --out-dir, and optionally execute
# a reload command only after all checksums pass.
#
# Example:
#   ./scripts/sync_verified.sh --out-dir /etc/firewall/ip-lists \
#     --reload-cmd "nft -f /etc/nftables.conf" \
#     block_high_confidence_ipv4.txt ipv6/block_high_confidence_ipv6.txt
set -euo pipefail

BASE_URL="https://error7.github.io/ip-lists/lists"
OUT_DIR="./ip-lists-synced"
RELOAD_CMD=""
LISTS=()

usage() {
  cat <<'USAGE'
Usage: sync_verified.sh [options] <list-rel-path> [<list-rel-path> ...]

Options:
  --base-url URL     Base URL serving lists/ and SHA256SUMS.txt
                     (default: https://error7.github.io/ip-lists/lists)
  --out-dir DIR      Destination directory (default: ./ip-lists-synced)
  --reload-cmd CMD   Command to run after verified atomic swap (optional)
  -h, --help         Show this help text

Examples:
  sync_verified.sh --out-dir /etc/pf/tables block_high_confidence_ipv4.txt
  sync_verified.sh --out-dir /etc/ip-lists --reload-cmd "systemctl reload nginx" \
    block_strict_perimeter_ipv4.txt ipv6/block_strict_perimeter_ipv6.txt
  # Optional provenance check:
  gh attestation verify /etc/ip-lists/SHA256SUMS.verified --repo ErRoR7/ip-lists
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url)
      BASE_URL="${2:?missing value for --base-url}"
      BASE_URL="${BASE_URL%/}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?missing value for --out-dir}"
      shift 2
      ;;
    --reload-cmd)
      RELOAD_CMD="${2:?missing value for --reload-cmd}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      LISTS+=("$@")
      break
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      LISTS+=("$1")
      shift
      ;;
  esac
done

if [[ ${#LISTS[@]} -eq 0 ]]; then
  LISTS=("block_high_confidence_ipv4.txt" "ipv6/block_high_confidence_ipv6.txt")
fi

# Pick SHA-256 verification tool
if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD=(sha256sum -c --strict)
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD=(shasum -a 256 -c)
else
  echo "Error: neither sha256sum nor shasum found." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
TMP_DEST_FILES=()
cleanup() {
  for f in "${TMP_DEST_FILES[@]:-}"; do
    [[ -n "$f" ]] && rm -f -- "$f" || true
  done
  rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

# Deduplicate LISTS while preserving order so backups are never overwritten by a duplicate arg
DEDUP_LISTS=()
for rel in "${LISTS[@]}"; do
  seen=0
  for existing in "${DEDUP_LISTS[@]:-}"; do
    if [[ "$existing" == "$rel" ]]; then
      seen=1
      break
    fi
  done
  if [[ "$seen" -eq 0 ]]; then
    DEDUP_LISTS+=("$rel")
  fi
done
LISTS=("${DEDUP_LISTS[@]}")

echo "Downloading SHA256SUMS.txt from ${BASE_URL}..."
curl -fsSL --proto =https --proto-redir =https --max-filesize 2097152 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 -o "${TMP_DIR}/SHA256SUMS.txt" -- "${BASE_URL}/SHA256SUMS.txt"

FILTERED_SUMS="${TMP_DIR}/SHA256SUMS.selected"
: > "$FILTERED_SUMS"

for rel in "${LISTS[@]}"; do
  # Only allow safe relative list paths (no traversal, absolute paths, leading '-', '.', './', or '//')
  if [[ ! "$rel" =~ ^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*(\.[a-zA-Z0-9_-]+)+$ || "$rel" == *".."* ]]; then
    echo "Error: invalid list path '${rel}'" >&2
    exit 2
  fi
  mkdir -p -- "${TMP_DIR}/$(dirname -- "$rel")"
  echo "Downloading ${rel}..."
  curl -fsSL --proto =https --proto-redir =https --max-filesize 67108864 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 -o "${TMP_DIR}/${rel}" -- "${BASE_URL}/${rel}"

  line="$(awk -v target="$rel" '{ sub(/\r$/, ""); f = $2; sub(/^\*/, "", f); if ($1 ~ /^[0-9a-fA-F]{64}$/ && f == target && NF == 2) { print $1 "  " f; exit } }' "${TMP_DIR}/SHA256SUMS.txt")"
  if [[ -z "$line" ]]; then
    echo "Error: checksum entry for '${rel}' not found in SHA256SUMS.txt" >&2
    exit 1
  fi
  printf '%s\n' "$line" >> "$FILTERED_SUMS"
done

echo "Verifying SHA-256 checksums..."
(cd "$TMP_DIR" && "${SHA_CMD[@]}" "$FILTERED_SUMS")

echo "Promoting verified files to ${OUT_DIR}..."
mkdir -p -- "$OUT_DIR"
BACKUP_DIR="${TMP_DIR}/backup"
mkdir -p -- "$BACKUP_DIR"
BACKED_UP=()
CREATED_NEW=()
HAD_VERIFIED_SUMS=0

rollback_promoted() {
  set +e
  echo "Rolling back synced lists in ${OUT_DIR}..." >&2
  for rel in "${BACKED_UP[@]:-}"; do
    [[ -z "$rel" ]] && continue
    local dst="${OUT_DIR}/${rel}"
    local rb_tmp="${dst}.rb.$$"
    if cp -f -- "${BACKUP_DIR}/${rel}" "$rb_tmp"; then
      mv -f -- "$rb_tmp" "$dst"
    else
      rm -f -- "$rb_tmp"
    fi
  done
  for rel in "${CREATED_NEW[@]:-}"; do
    [[ -z "$rel" ]] && continue
    rm -f -- "${OUT_DIR}/${rel}"
  done
  if [[ "$HAD_VERIFIED_SUMS" -eq 1 ]]; then
    local rb_sums="${OUT_DIR}/SHA256SUMS.verified.rb.$$"
    if cp -f -- "${BACKUP_DIR}/SHA256SUMS.verified" "$rb_sums"; then
      mv -f -- "$rb_sums" "${OUT_DIR}/SHA256SUMS.verified"
    else
      rm -f -- "$rb_sums"
    fi
  else
    rm -f -- "${OUT_DIR}/SHA256SUMS.verified"
  fi
}

promote_all() {
  # Back up any existing SHA256SUMS.verified BEFORE touching list files so an
  # early failure never causes rollback_promoted() to delete it.
  if [[ -f "${OUT_DIR}/SHA256SUMS.verified" ]]; then
    cp -f -- "${OUT_DIR}/SHA256SUMS.verified" "${BACKUP_DIR}/SHA256SUMS.verified" || return 1
    HAD_VERIFIED_SUMS=1
  fi

  # Explicit `|| return 1` on every step because `if ! promote_all` disables `set -e`.
  for rel in "${LISTS[@]}"; do
    local dest="${OUT_DIR}/${rel}"
    if [[ -f "$dest" ]]; then
      mkdir -p -- "${BACKUP_DIR}/$(dirname -- "$rel")" || return 1
      cp -f -- "$dest" "${BACKUP_DIR}/${rel}" || return 1
      BACKED_UP+=("$rel")
    else
      CREATED_NEW+=("$rel")
    fi
    mkdir -p -- "$(dirname -- "$dest")" || return 1
    local tmp_dest="${dest}.tmp.$$"
    TMP_DEST_FILES+=("$tmp_dest")
    cp -f -- "${TMP_DIR}/${rel}" "$tmp_dest" || return 1
    mv -f -- "$tmp_dest" "$dest" || return 1
  done

  # Persist the full downloaded SHA256SUMS.txt so `gh attestation verify` matches its digest
  local tmp_sums="${OUT_DIR}/SHA256SUMS.verified.tmp.$$"
  TMP_DEST_FILES+=("$tmp_sums")
  cp -f -- "${TMP_DIR}/SHA256SUMS.txt" "$tmp_sums" || return 1
  mv -f -- "$tmp_sums" "${OUT_DIR}/SHA256SUMS.verified" || return 1
}

if ! promote_all; then
  echo "Error: promotion failed mid-sync." >&2
  rollback_promoted
  exit 1
fi
echo "Done: verified and synced ${#LISTS[@]} list(s)."

if [[ -n "$RELOAD_CMD" ]]; then
  echo "Running reload command: ${RELOAD_CMD}"
  if ! bash -c "$RELOAD_CMD"; then
    echo "Error: reload command failed." >&2
    rollback_promoted
    exit 1
  fi
fi
