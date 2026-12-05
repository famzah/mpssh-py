#!/bin/bash
set -eu

REPO_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
if [[ -z "${MPSSH_START_METHOD+x}" ]]; then
	exec bash "$REPO_DIR/tests/run-start-methods.sh" "$0" "$@"
fi
MPSSH="$REPO_DIR/mpssh.py"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_DIR"' EXIT
ORIGINAL_PATH="$PATH"

cat > "$TEST_DIR/rsync" <<'EOF'
#!/bin/bash
if [[ -n "${TEST_CALL_LOG:-}" ]]; then
	: > "$TEST_CALL_LOG"
fi
if [[ "${RSYNC_TEST_STATUS:-0}" == killed ]]; then
	kill -KILL "$$"
fi
if [[ "${RSYNC_TEST_PRINT_RSH:-0}" == 1 ]]; then
	printf 'RSYNC_RSH=<%s>\n' "${RSYNC_RSH-}"
fi
printf '<%s>\n' "$@"
exit "${RSYNC_TEST_STATUS:-0}"
EOF
chmod +x "$TEST_DIR/rsync"
export PATH="$TEST_DIR:$PATH"
unset RSYNC_RSH

printf '%s\n' atlas > "$TEST_DIR/one-host"
printf '%s\n' atlas betax > "$TEST_DIR/two-hosts"
printf '%s\n' '::1' 'fe80::2%eth0' atlas > "$TEST_DIR/ipv6-hosts"
DEFAULTS=(--delay 0 -p 1 -f "$TEST_DIR/one-host")
COMMON=(--noheader "${DEFAULTS[@]}" -u deploy)

function check_output() {
	local EXPECTED="$1" ACTUAL STATUS=0 SAME=1
	shift
	ACTUAL="$("$@")" || STATUS=$?
	diff -u <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$ACTUAL") >&2 || SAME=0
	if [[ "$STATUS" -ne 0 || "$SAME" -ne 1 ]]; then
		printf 'Expected exit status 0 and the expected output for %s\nGot exit status %s\n' "$*" "$STATUS" >&2
		exit 1
	fi
}

function check_status() {
	local EXPECTED="$1" MESSAGE="$2" STATUS=0 OUTPUT
	shift 2
	OUTPUT="$("$@" 2>&1)" || STATUS=$?
	if [[ "$STATUS" -ne "$EXPECTED" || "$OUTPUT" != *"$MESSAGE"* || "$OUTPUT" == *'Traceback (most recent call last):'* ]]; then
		printf 'Expected exit status %s and output containing <%s> without a traceback for %s\nGot exit status %s and output:\n%s\n' \
			"$EXPECTED" "$MESSAGE" "$*" "$STATUS" "$OUTPUT" >&2
		exit 1
	fi
}

SSH_VERSION="$("$MPSSH" --version)"
VERSION="${SSH_VERSION#MPSSH.py }"
check_output "MPSSH.py $VERSION" "$MPSSH" -V
for INVALID_METHOD in '' Spawn 'spawn '; do
	MPSSH_START_METHOD="$INVALID_METHOD" check_status 1 "Invalid MPSSH_START_METHOD '$INVALID_METHOD'" \
		"$MPSSH" --version
done
check_status 0 'mpssh.py -f FILE [options] COMMAND' "$MPSSH" --help
check_status 0 'mpssh.py -f FILE [options] {push,pull}' "$MPSSH" --help
check_status 0 'Runs SSH commands and rsync file transfers on many hosts in parallel.' "$MPSSH" --help
check_status 0 "mpssh.py -f hosts.txt pull -av -- '/etc/passwd*' ./backup/" "$MPSSH" --help
check_status 0 'mpssh.py -f hosts.txt pull -av -- /etc/{passwd,passwd-} ./backup/' "$MPSSH" --help
SSH_HELP="$(COLUMNS=80 "$MPSSH" -h)"
SSH_HELP="${SSH_HELP#*SSH mode options:}"
SSH_HELP="${SSH_HELP%%=== SSH mode ===*}"
if [[ "$SSH_HELP" != *'ssh on PATH'* || "$SSH_HELP" != *'/usr/bin/ssh'* ||
	"$SSH_HELP" != *'-o BatchMode=yes'* || "$SSH_HELP" == *'(default:'* ]]; then
	printf 'Unexpected SSH option help:\n%s\n' "$SSH_HELP" >&2
	exit 1
fi
for DIRECTION in push pull; do
	check_status 0 'rsync mode arguments:' "$MPSSH" -f "$TEST_DIR/missing-hosts" "$DIRECTION" --help
	check_status 0 'rsync mode arguments:' "$MPSSH" "$DIRECTION" -h
	check_status 0 'Runs rsync file transfers over SSH on many hosts in parallel.' "$MPSSH" "$DIRECTION" --help
done

RSYNC_TEST_PRINT_RSH=1 check_status 0 'atlas -> RSYNC_RSH=<ssh -o BatchMode=yes>' \
	"$MPSSH" "${COMMON[@]}" push -- src /remote/
RSYNC_RSH='ssh -p 2222' RSYNC_TEST_PRINT_RSH=1 check_status 0 'atlas -> RSYNC_RSH=<ssh -p 2222>' \
	"$MPSSH" "${COMMON[@]}" push -- src /remote/

check_output "$(cat <<EOF
MPSSH.py - Mass parallel rsync in Python (Version $VERSION)
(c) 2013 Ivan Zahariev <famzah>

  [*] read (1) hosts from the list
  [*] executing: rsync -av extra -- src 'deploy@<host>:/remote/'
  [*] spawning 1 parallel rsync sessions

atlas -> <-av>
atlas -> <extra>
atlas -> <-->
atlas -> <src>
atlas -> <deploy@atlas:/remote/>
atlas =: rsync exit code 0

  Done. 1 hosts processed (ok/non-ok/rsync-failed = 1/0/0).
EOF
)" "$MPSSH" "${DEFAULTS[@]}" -u deploy --zeroexit push -av extra -- src /remote/

check_output "$(cat <<EOF
MPSSH.py - Mass parallel rsync in Python (Version $VERSION)
(c) 2013 Ivan Zahariev <famzah>

  [*] read (2) hosts from the list
  [*] executing: rsync -av --exclude '*.tmp' -- 'deploy@<host>:remote file' 'backup dir/<host>/'
  [*] RSYNC_RSH: 'ssh -o BatchMode=yes'
  [*] spawning 1 parallel rsync sessions

atlas -> rsync -av --exclude '*.tmp' -- 'deploy@atlas:remote file' 'backup dir/atlas/'
betax -> rsync -av --exclude '*.tmp' -- 'deploy@betax:remote file' 'backup dir/betax/'

  Done. 2 hosts processed (ok/non-ok/rsync-failed = 2/0/0).
EOF
)" "$MPSSH" "${DEFAULTS[@]}" -f "$TEST_DIR/two-hosts" -u deploy -v --dry-run pull -av --exclude '*.tmp' -- 'remote file' 'backup dir'

RSYNC_RSH='ssh -p 2222' check_status 0 "  [*] RSYNC_RSH: 'ssh -p 2222'" \
	"$MPSSH" "${DEFAULTS[@]}" --verbose --dry-run push -- src /remote/
RSYNC_RSH='' check_status 0 '  [*] RSYNC_RSH: (empty)' \
	"$MPSSH" "${DEFAULTS[@]}" --verbose --dry-run push -- src /remote/

check_status 0 "  [*] executing: rsync -- \$'./file\\033name\\012' 'deploy@<host>:/remote/'" \
	"$MPSSH" "${DEFAULTS[@]}" -u deploy --dry-run push -- $'./file\033name\n' /remote/
check_output "atlas -> rsync -- \$'./file\\033name\\012' deploy@atlas:/remote/" \
	"$MPSSH" "${COMMON[@]}" --dry-run push -- $'./file\033name\n' /remote/
# Arguments that aren't valid UTF-8 are escaped too, instead of crashing the worker on output
LC_ALL=en_US.UTF-8 check_output "atlas -> rsync -- \$'./file\\377name' deploy@atlas:/remote/" \
	"$MPSSH" "${COMMON[@]}" --dry-run push -- $'./file\xffname' /remote/

check_output "$(cat <<'EOF'
atlas -> <-S>
atlas -> <-O>
atlas -> <-->
atlas -> <./local file>
atlas -> <-literal>
atlas -> <deploy@atlas:/remote/>
EOF
)" "$MPSSH" "${COMMON[@]}" push -S -O -- './local file' -literal /remote/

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
)" python3 "$MPSSH" "${COMMON[@]}" -f "$TEST_DIR/two-hosts" pull -av --exclude '*.tmp' -- \
	/remote/{a,b} './backup path/'

check_output "$(cat <<'EOF'
atlas -> <-av>
atlas -> <--dry-run>
atlas -> <-e>
atlas -> <ssh>
atlas -> <-u>
atlas -> <-l>
atlas -> <-H>
atlas -> <-h>
atlas -> <--help>
atlas -> <-p>
atlas -> <-D>
atlas -> <-v>
atlas -> <-E>
atlas -> <-f>
atlas -> <x>
atlas -> <--del>
atlas -> <-V>
atlas -> <--delay=3>
atlas -> <-->
atlas -> <deploy@atlas:/remote/a>
atlas -> <./backup/atlas/>
EOF
)" "$MPSSH" "${COMMON[@]}" pull -av --dry-run -e ssh -u -l -H -h --help -p -D -v -E -f x --del -V --delay=3 -- \
	/remote/a ./backup

check_output "$(cat <<'EOF'
atlas -> <-->
atlas -> <./a:b>
atlas -> <dir/c:d>
atlas -> </abs:x>
atlas -> <./host::mod>
atlas -> <deploy@atlas:./dst:y>
EOF
)" "$MPSSH" "${COMMON[@]}" push -- './a:b' 'dir/c:d' '/abs:x' './host::mod' './dst:y'

check_output "$(cat <<'EOF'
::1          -> <-->
::1          -> <deploy@[::1]:./we:ird>
::1          -> <deploy@[::1]:/r/ok>
::1          -> <./b:k/::1/>
fe80::2%eth0 -> <-->
fe80::2%eth0 -> <deploy@[fe80::2%eth0]:./we:ird>
fe80::2%eth0 -> <deploy@[fe80::2%eth0]:/r/ok>
fe80::2%eth0 -> <./b:k/fe80::2%eth0/>
atlas        -> <-->
atlas        -> <deploy@atlas:./we:ird>
atlas        -> <deploy@atlas:/r/ok>
atlas        -> <./b:k/atlas/>
EOF
)" "$MPSSH" "${COMMON[@]}" -f "$TEST_DIR/ipv6-hosts" pull -- './we:ird' /r/ok './b:k'

RSYNC_TEST_STATUS=23 check_output "atlas -> rsync -- './local file' deploy@atlas:/remote/" \
	"$MPSSH" "${COMMON[@]}" --dry-run push -- './local file' /remote/
RSYNC_RSH='ssh -p 2222' RSYNC_TEST_STATUS=23 check_output "atlas -> rsync -- './local file' deploy@atlas:/remote/" \
	"$MPSSH" "${COMMON[@]}" --dry-run push -- './local file' /remote/
check_output "atlas -> /missing/ssh '-o BatchMode=yes' deploy@atlas 'echo a b'" \
	"$MPSSH" "${COMMON[@]}" 'echo a b' -S /missing/ssh --dry-run
check_output "atlas -> /missing/ssh '-o BatchMode=yes' deploy@atlas /usr/local/bin/push" \
	"$MPSSH" "${COMMON[@]}" -S /missing/ssh --dry-run /usr/local/bin/push
check_output "atlas -> /missing/ssh '-o BatchMode=yes' push@atlas uptime" \
	"$MPSSH" "${COMMON[@]}" -u push -S /missing/ssh --dry-run -- uptime
# Dry-run lines aren't wrapped at --maxlen
LONG_PATH="/remote/$(printf 'x%.0s' {1..100})/"
check_output "atlas -> rsync -- src deploy@atlas:$LONG_PATH" \
	"$MPSSH" "${COMMON[@]}" --dry-run push -- src "$LONG_PATH"
check_output "atlas -> rsync -- src deploy@atlas:/remote/" \
	"$MPSSH" "${COMMON[@]}" --maxlen 10 --dry-run push -- src /remote/

for STATUS in 23 255; do
	RSYNC_TEST_STATUS="$STATUS" check_status 1 "atlas =: rsync exit code $STATUS" \
		"$MPSSH" "${COMMON[@]}" push -- source destination
	RSYNC_TEST_STATUS="$STATUS" check_output 'atlas -> <-->
atlas -> <source>
atlas -> <deploy@atlas:destination>' "$MPSSH" "${COMMON[@]}" --ignexit push -- source destination
done
RSYNC_TEST_STATUS=killed check_status 1 'atlas =: rsync killed with signal 9' \
	"$MPSSH" "${COMMON[@]}" --ignexit push -- source destination
PATH="$TEST_DIR/missing" check_status 1 'exec(rsync) error(2)' \
	"$MPSSH" "${COMMON[@]}" --ignexit push -- source destination

SEPARATOR_ERROR='expected exactly one -- before the source and destination paths'
PATHS_ERROR='provide at least one source and a destination after --'
SSH_BIN_ERROR="-S/--sshbin is only available for SSH commands. For transfers, use rsync's -e/--rsh after push or pull."
SSH_OPT_ERROR="-O/--sshopt is only available for SSH commands. For transfers, use rsync's -e/--rsh after push or pull."
for DIRECTION in push pull; do
	check_status 2 'unrecognized arguments: --itemize-changes' \
		"$MPSSH" "${COMMON[@]}" --itemize-changes "$DIRECTION" -- source destination
	check_status 0 $'atlas -> <--itemize-changes>\natlas -> <-->' \
		"$MPSSH" "${COMMON[@]}" "$DIRECTION" --itemize-changes -- source destination
	check_status 2 'the following arguments are required: -f/--file' "$MPSSH" "$DIRECTION"
	check_status 2 "$SEPARATOR_ERROR" "$MPSSH" "${COMMON[@]}" --dry-run "$DIRECTION"
	check_status 2 "$SEPARATOR_ERROR" "$MPSSH" "${COMMON[@]}" --dry-run "$DIRECTION" -v
	check_status 2 "$PATHS_ERROR" "$MPSSH" "${COMMON[@]}" --dry-run "$DIRECTION" --
	check_status 2 'put push or pull before --' "$MPSSH" "${COMMON[@]}" --dry-run -- "$DIRECTION"
	for FLAG in -S --sshbin; do
		check_status 2 "$SSH_BIN_ERROR" "$MPSSH" "${COMMON[@]}" "$FLAG" /bin/true "$DIRECTION" -- source destination
		check_status 2 "$SSH_BIN_ERROR" "$MPSSH" "${COMMON[@]}" "$FLAG=/bin/true" "$DIRECTION" -- source destination
	done
	for FLAG in -O --sshopt; do
		check_status 2 "$SSH_OPT_ERROR" "$MPSSH" "${COMMON[@]}" "$FLAG" 'o ConnectTimeout=5' "$DIRECTION" -- source destination
		check_status 2 "$SSH_OPT_ERROR" "$MPSSH" "${COMMON[@]}" "$FLAG=o ConnectTimeout=5" "$DIRECTION" -- source destination
	done
done
check_status 2 "$SEPARATOR_ERROR" "$MPSSH" "${COMMON[@]}" push source destination
check_status 2 "$SEPARATOR_ERROR" "$MPSSH" "${COMMON[@]}" pull -- source -- destination
check_status 2 "$PATHS_ERROR" "$MPSSH" "${COMMON[@]}" pull -- destination
check_status 2 "$PATHS_ERROR" "$MPSSH" "${COMMON[@]}" push -- source ''
check_status 2 "Use './a:b' or an absolute path" "$MPSSH" "${COMMON[@]}" push -- source 'a:b' destination
check_status 2 "Use './dst:y' or an absolute path" "$MPSSH" "${COMMON[@]}" push -- source 'dst:y'
check_status 2 "Use './host::mod' or an absolute path" "$MPSSH" "${COMMON[@]}" --dry-run pull -- 'host::mod' backup
check_status 2 "Use './b:k' or an absolute path" "$MPSSH" "${COMMON[@]}" pull -- source 'b:k'
check_status 2 'unrecognized arguments: source destination' "$MPSSH" "${COMMON[@]}" sync -- source destination
check_status 2 'unrecognized arguments: destination' "$MPSSH" "${COMMON[@]}" -- source destination

ln -s rsync "$TEST_DIR/ssh-stub"
for MODE in ssh push pull; do
	if [[ "$MODE" == ssh ]]; then
		COMMAND=(-S "$TEST_DIR/ssh-stub" uptime)
	else
		COMMAND=("$MODE" -- source destination)
	fi
	for HOST_FILE in "$TEST_DIR/missing-hosts" "$TEST_DIR"; do
		check_status 1 "Cannot read host file '$HOST_FILE':" \
			"$MPSSH" "${COMMON[@]}" -f "$HOST_FILE" "${COMMAND[@]}"
	done
	check_status 2 'argument -l/--maxlen: must be a positive integer' \
		"$MPSSH" "${COMMON[@]}" -l 0 "${COMMAND[@]}"
	check_status 2 'argument -l/--maxlen: must be a positive integer' \
		"$MPSSH" "${COMMON[@]}" --maxlen=-1 "${COMMAND[@]}"
	check_status 2 'argument -p/--procs: must be a positive integer' \
		"$MPSSH" "${COMMON[@]}" -p 0 "${COMMAND[@]}"
	check_status 2 'argument -p/--procs: must be a positive integer' \
		"$MPSSH" "${COMMON[@]}" --procs -1 "${COMMAND[@]}"
done

for USERNAME in a:b a/b a@b '[alice]' -alice .alice '' 'alice bob' $'alice\n' 'josé' 'use current user'; do
	TEST_CALL_LOG="$TEST_DIR/invalid-user-called" check_status 2 'argument -u/--user: invalid username' \
		"$MPSSH" "${DEFAULTS[@]}" "-u=$USERNAME" -S "$TEST_DIR/ssh-stub" uptime
	for DIRECTION in push pull; do
		TEST_CALL_LOG="$TEST_DIR/invalid-user-called" check_status 2 'argument -u/--user: invalid username' \
			"$MPSSH" "${DEFAULTS[@]}" "--user=$USERNAME" "$DIRECTION" -- source backup
	done
done
if [[ -e "$TEST_DIR/invalid-user-called" ]]; then
	printf 'A command ran with an invalid username\n' >&2
	exit 1
fi

check_output "atlas -> $TEST_DIR/ssh-stub '-o BatchMode=yes' _Deploy.01-ops@atlas uptime" \
	"$MPSSH" "${DEFAULTS[@]}" --noheader --dry-run -u _Deploy.01-ops -S "$TEST_DIR/ssh-stub" uptime
check_output 'atlas -> rsync -- source _Deploy.01-ops@atlas:backup' \
	"$MPSSH" "${DEFAULTS[@]}" --noheader --dry-run -u _Deploy.01-ops push -- source backup
check_output 'atlas -> rsync -- _Deploy.01-ops@atlas:source backup/atlas/' \
	"$MPSSH" "${DEFAULTS[@]}" --noheader --dry-run -u _Deploy.01-ops pull -- source backup

check_output 'atlas -> <-o BatchMode=yes>
atlas -> <atlas>
atlas -> <uptime>' "$MPSSH" "${DEFAULTS[@]}" --noheader -S "$TEST_DIR/ssh-stub" uptime
check_status 0 '  [*] executing "uptime"'$'\n' \
	"$MPSSH" "${DEFAULTS[@]}" --dry-run -S "$TEST_DIR/ssh-stub" uptime
check_output "$(cat <<'EOF'
::1          -> rsync -- '[::1]:source' backup/::1/
fe80::2%eth0 -> rsync -- '[fe80::2%eth0]:source' backup/fe80::2%eth0/
atlas        -> rsync -- atlas:source backup/atlas/
EOF
)" "$MPSSH" "${DEFAULTS[@]}" --noheader -f "$TEST_DIR/ipv6-hosts" --dry-run pull -- source backup

function check_invalid_hosts() {
	local MESSAGE="Invalid host $1 in '$TEST_DIR/invalid-hosts'." DIRECTION
	local OPTIONS=("${COMMON[@]}" -f "$TEST_DIR/invalid-hosts")
	check_status 1 "$MESSAGE" "$MPSSH" "${OPTIONS[@]}" -S "$TEST_DIR/ssh-stub" uptime
	for DIRECTION in push pull; do
		check_status 1 "$MESSAGE" "$MPSSH" "${OPTIONS[@]}" "$DIRECTION" -- source backup
	done
}

for HOST in . .. a/b /etc .hidden -oProxyCommand=x '*STOP*' 'a b' a@b a:b \
	'[fe80::2]' '[atlas]:2222' 'fe80::1::2' 'fe80::1%a]:2222' 'fe80::1%eth 0' '1.2.3.4%eth0' \
	1.2.3 010.1.1.1 0x7f.0.0.1 2130706433; do
	printf '%s\n' atlas "$HOST" > "$TEST_DIR/invalid-hosts"
	TEST_CALL_LOG="$TEST_DIR/command-called" check_invalid_hosts "'$HOST'"
done
printf 'atlas\nbad\0host\n' > "$TEST_DIR/invalid-hosts"
TEST_CALL_LOG="$TEST_DIR/command-called" check_invalid_hosts "'bad\\x00host'"
if [[ -e "$TEST_DIR/command-called" ]]; then
	printf 'A command ran with an invalid host list\n' >&2
	exit 1
fi

printf '%s\n' my_alias web-01.example.com 1password.example 10.0.0.1 'fe80::1%enp3s0.100' '::ffff:10.0.0.1' \
	> "$TEST_DIR/valid-hosts"
check_output "$(cat <<'EOF'
my_alias           -> rsync -- s deploy@my_alias:d
web-01.example.com -> rsync -- s deploy@web-01.example.com:d
1password.example  -> rsync -- s deploy@1password.example:d
10.0.0.1           -> rsync -- s deploy@10.0.0.1:d
fe80::1%enp3s0.100 -> rsync -- s 'deploy@[fe80::1%enp3s0.100]:d'
::ffff:10.0.0.1    -> rsync -- s 'deploy@[::ffff:10.0.0.1]:d'
EOF
)" "$MPSSH" "${COMMON[@]}" -f "$TEST_DIR/valid-hosts" --dry-run push -- s d

ln -s "$MPSSH" "$TEST_DIR/custom-name"
check_output "atlas -> /missing/ssh '-o BatchMode=yes' deploy@atlas uptime" \
	"$TEST_DIR/custom-name" "${COMMON[@]}" -S /missing/ssh --dry-run uptime
check_output 'atlas -> rsync -- s atlas:d' \
	"$TEST_DIR/custom-name" "${DEFAULTS[@]}" --noheader --dry-run push -- s d

function check_real_rsync() (
	mkdir "$TEST_DIR/integration"
	cd "$TEST_DIR/integration"
	cat > ./local-rsh <<'EOF'
#!/bin/bash
set -eu
if [[ "$1" == -l ]]; then
	shift 2
fi
cd -- "remote/$1"
shift
# Interpret rsync's generated server command as a remote login shell would.
exec /bin/sh -c "$*"
EOF
	chmod +x ./local-rsh
	printf '%s\n' atlas ::1 > hosts
	PUSH_FILES=(plain 'with space' './with:colon')
	for FILE in "${PUSH_FILES[@]}"; do
		printf 'pushed %s\n' "$FILE" > "$FILE"
	done
	for HOST in atlas ::1; do
		mkdir -p "remote/$HOST/incoming" "remote/$HOST/outgoing"
		printf 'from %s\n' "$HOST" > "remote/$HOST/source:one"
		printf 'second file from %s\n' "$HOST" > "remote/$HOST/outgoing/two"
	done
	mkdir 'backup:files'
	REAL_OPTS=(--noheader --delay 0 -p 2 -u deploy -f hosts)
	TRANSFER_OPTS=(-a --rsh ./local-rsh)
	check_status 0 'atlas -> <f+++++++++ plain' \
		"$MPSSH" "${REAL_OPTS[@]}" push "${TRANSFER_OPTS[@]}" --itemize-changes -- "${PUSH_FILES[@]}" incoming/
	"$MPSSH" "${REAL_OPTS[@]}" pull "${TRANSFER_OPTS[@]}" -- './source:one' outgoing/two './backup:files/'
	for HOST in atlas ::1; do
		for FILE in "${PUSH_FILES[@]}"; do
			diff -u "$FILE" "remote/$HOST/incoming/$FILE"
		done
		diff -u "remote/$HOST/source:one" "backup:files/$HOST/source:one"
		diff -u "remote/$HOST/outgoing/two" "backup:files/$HOST/two"
	done
	check_status 1 'rsync exit code 11' \
		"$MPSSH" "${REAL_OPTS[@]}" pull "${TRANSFER_OPTS[@]}" -- './source:one' missing/
	if [[ "$(rsync --help)" == *--mkpath* ]]; then
		"$MPSSH" "${REAL_OPTS[@]}" pull "${TRANSFER_OPTS[@]}" --mkpath -- './source:one' missing/
		for HOST in atlas ::1; do
			diff -u "remote/$HOST/source:one" "missing/$HOST/source:one"
		done
	fi
)

export PATH="$ORIGINAL_PATH"
if command -v rsync >/dev/null; then
	check_real_rsync
else
	echo 'Skipping rsync integration tests (rsync unavailable)'
fi

echo 'rsync tests passed'
