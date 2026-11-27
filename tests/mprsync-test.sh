#!/bin/bash
set -eu

REPO_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
MPRSYNC="$REPO_DIR/mprsync.py"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_DIR"' EXIT

cat > "$TEST_DIR/rsync" <<'EOF'
#!/bin/bash
printf '<%s>\n' "$@"
exit "${MPRSYNC_TEST_STATUS:-0}"
EOF
chmod +x "$TEST_DIR/rsync"
export PATH="$TEST_DIR:$PATH"

printf '%s\n' atlas > "$TEST_DIR/one-host"
printf '%s\n' atlas betax > "$TEST_DIR/two-hosts"
COMMON=(--noheader --delay 0 -p 1 -u deploy -f "$TEST_DIR/one-host")

function check_output() {
	local EXPECTED="$1" ACTUAL
	shift
	ACTUAL="$("$@")"
	diff -u <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$ACTUAL")
}

function check_status() {
	local EXPECTED="$1" STATUS=0 OUTPUT
	shift
	OUTPUT="$("$@" 2>&1)" || STATUS=$?
	if [ "$STATUS" -ne "$EXPECTED" ]; then
		printf 'Expected exit status %s, got %s for %s\n%s\n' "$EXPECTED" "$STATUS" "$*" "$OUTPUT" >&2
		exit 1
	fi
}

check_output "$(cat <<'EOF'
atlas -> <-S>
atlas -> <-->
atlas -> <./local file>
atlas -> <-literal>
atlas -> <deploy@atlas:/remote/>
EOF
)" "$MPRSYNC" "${COMMON[@]}" push -S -- './local file' -literal /remote/

check_output "$(cat <<'EOF'
atlas -> <-av>
atlas -> <--exclude>
atlas -> <*.tmp>
atlas -> <-->
atlas -> <deploy@atlas:/remote/a>
atlas -> <deploy@atlas:/remote/b>
atlas -> <./backup path/atlas/>
betax -> <-av>
betax -> <--exclude>
betax -> <*.tmp>
betax -> <-->
betax -> <deploy@betax:/remote/a>
betax -> <deploy@betax:/remote/b>
betax -> <./backup path/betax/>
EOF
)" python3 "$MPRSYNC" "${COMMON[@]}" -f "$TEST_DIR/two-hosts" pull -av --exclude '*.tmp' -- \
	/remote/{a,b} './backup path/'

MPRSYNC_TEST_STATUS=23 check_output "atlas -> rsync -- './local file' deploy@atlas:/remote/" \
	"$MPRSYNC" "${COMMON[@]}" --dry-run push -- './local file' /remote/
check_output "atlas -> /missing/ssh '-o NumberOfPasswordPrompts=0' deploy@atlas 'echo a b'" \
	"$REPO_DIR/mpssh.py" "${COMMON[@]}" -S /missing/ssh --dry-run 'echo a b'

MPRSYNC_TEST_STATUS=23 check_status 1 "$MPRSYNC" "${COMMON[@]}" push -- source destination
MPRSYNC_TEST_STATUS=23 check_status 0 "$MPRSYNC" "${COMMON[@]}" --ignexit push -- source destination
PATH="$TEST_DIR/missing" check_status 1 "$MPRSYNC" "${COMMON[@]}" --ignexit push -- source destination

check_status 2 "$MPRSYNC" "${COMMON[@]}" push source destination
check_status 2 "$MPRSYNC" "${COMMON[@]}" pull -- source -- destination
check_status 2 "$MPRSYNC" "${COMMON[@]}" pull -- destination
check_status 2 "$MPRSYNC" "${COMMON[@]}" -S /bin/true push -- source destination
check_status 2 "$MPRSYNC" "${COMMON[@]}" --sshopt a push -- source destination

ln -s "$REPO_DIR/mpssh.py" "$TEST_DIR/unknown.py"
check_status 1 "$TEST_DIR/unknown.py" --help

echo 'mprsync tests passed'
