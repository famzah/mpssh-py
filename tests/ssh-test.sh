#!/bin/bash
#
# Tests how mpssh reads the output of the executed commands and prints it.
#
# Runs locally without SSH: a fake SSH binary executes the command with bash.
# Set MPSSH to test another copy of mpssh.py.
#
set -u

REPO_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
if [[ -z "${MPSSH_START_METHOD+x}" ]]; then
	exec bash "$REPO_DIR/tests/run-start-methods.sh" "$0" "$@"
fi
MPSSH="${MPSSH:-$REPO_DIR/mpssh.py}"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_DIR"' EXIT
FAILED=0

cat > "$TEST_DIR/ssh" <<'EOF'
#!/bin/bash
# Called as: ssh [options] [user@]host COMMAND
export MPSSH_TEST_HOST="${@: -2:1}"
exec /bin/bash -c "${@: -1}"
EOF
chmod +x "$TEST_DIR/ssh"

printf '%s\n' atlas > "$TEST_DIR/one-host"
printf '%s\n' atlas betax gamma > "$TEST_DIR/three-hosts"
RUN=("$MPSSH" --noheader --delay 0 -p 1 -f "$TEST_DIR/one-host" -S "$TEST_DIR/ssh")

function lines() {
	printf '%s\n' "$@"
}

function now_ms() {
	date +%s%3N
}

function fail() {
	echo "FAIL: $*"
	FAILED=$(( FAILED + 1 ))
}

function pass() {
	echo "ok:   $*"
}

# check NAME EXPECTED_STATUS EXPECTED_OUTPUT COMMAND [MPSSH OPTIONS...]
function check() {
	local NAME="$1" EXPECTED_STATUS="$2" EXPECTED="$3" CMD="$4" STATUS=0
	shift 4
	"${RUN[@]}" "$@" "$CMD" > "$TEST_DIR/actual" 2>&1 || STATUS=$?
	printf '%s\n' "$EXPECTED" > "$TEST_DIR/expected"
	if ! cmp -s "$TEST_DIR/expected" "$TEST_DIR/actual"; then
		fail "$NAME: unexpected output"
		diff -u "$TEST_DIR/expected" "$TEST_DIR/actual" | head -n 30 | cat -A
	elif [ "$STATUS" -ne "$EXPECTED_STATUS" ]; then
		fail "$NAME: expected exit status $EXPECTED_STATUS, got $STATUS"
	else
		pass "$NAME"
	fi
}

# Runs the same check with the command output on stdout, and then on stderr.
function check_each_stream() {
	local NAME="$1" EXPECTED_STATUS="$2" EXPECTED="$3" CMD="$4"
	shift 4
	check "$NAME (stdout)" "$EXPECTED_STATUS" "$EXPECTED" "$CMD" "$@"
	# sed is much faster than ${EXPECTED//...} for the large outputs
	check "$NAME (stderr)" "$EXPECTED_STATUS" "$(printf '%s\n' "$EXPECTED" | LC_ALL=C sed 's/^atlas -> /atlas => /')" \
		"{ $CMD"$'\n'"} >&2" "$@"
}

echo '=== Output from only one stream'

check_each_stream 'lines' 0 "$(lines 'atlas -> one' 'atlas -> two')" \
	"printf 'one\ntwo\n'"
check_each_stream 'empty lines' 0 "$(lines 'atlas -> ' 'atlas -> ' 'atlas -> lala' 'atlas -> ' 'atlas -> ')" \
	"printf '\n\nlala\n\n\n'"
check_each_stream 'no trailing newline' 0 "$(lines 'atlas -> ' 'atlas -> ' 'atlas -> lala')" \
	"printf '\n\nlala'"
X40='xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
check_each_stream 'wrapped at default maxlen' 0 "$(lines "atlas -> $X40$X40" "atlas -> $X40$X40" "atlas -> $X40")" \
	"printf '%0200d\n' 0 | tr 0 x"
check_each_stream 'wrapped at maxlen 40' 0 "$(lines "atlas -> $X40" "atlas -> $X40" "atlas -> $X40" "atlas -> $X40" "atlas -> $X40")" \
	"printf '%0200d\n' 0 | tr 0 x" -l 40
check_each_stream 'wrapped at maxlen 1' 0 "$(lines 'atlas -> a' 'atlas -> b')" 'echo ab' -l 1
check_each_stream 'carriage returns' 0 "$(lines 'atlas -> a' 'atlas -> b' 'atlas -> c')" \
	"printf 'a\r\nb\rc\n'"
check_each_stream 'non-printable stripped with warning' 0 \
	"$(lines 'atlas -> test' 'atlas -> mest' 'atlas =: 4 non-printable characters were ignored')" \
	"printf 'test\001\r\n\002\177m\177est\n'"
check_each_stream 'non-printable stripped silently' 0 "$(lines 'atlas -> test' 'atlas -> mest')" \
	"printf 'test\001\r\n\002\177m\177est\n'" -B
check_each_stream 'non-printable kept' 0 "$(lines $'atlas -> test\001' $'atlas -> \002\177m\177est')" \
	"printf 'test\001\r\n\002\177m\177est\n'" -b
check_each_stream 'non-printable in slow lines' 0 \
	"$(lines 'atlas -> [1mx[0m' 'atlas -> [1mx[0m' 'atlas -> [1mx[0m' 'atlas =: 6 non-printable characters were ignored')" \
	"for i in 1 2 3; do printf '\033[1mx\033[0m\n'; sleep 0.1; done"
check_each_stream 'non-printable in many lines' 0 \
	"$(for i in $(seq 1 3000); do echo 'atlas -> x'; done; echo 'atlas =: 3000 non-printable characters were ignored')" \
	"for i in \$(seq 1 3000); do printf '\033x\n'; done"
check_each_stream 'non-printable before and after a pause' 0 \
	"$(lines 'atlas -> a' 'atlas =: 1 non-printable characters were ignored' 'atlas -> b' 'atlas =: 2 non-printable characters were ignored')" \
	"printf '\033a\n'; sleep 0.6; printf '\033\033b\n'"
check_each_stream 'invalid UTF-8 passed through' 0 "$(lines $'atlas -> caf\351 \377')" \
	"printf 'caf\351 \377\n'"
check_each_stream 'line written in pieces' 0 "$(lines 'atlas -> abcdef')" \
	"printf abc; sleep 0.05; printf de; sleep 0.05; printf 'f\n'"
check_each_stream 'partial line printed after a pause' 0 "$(lines 'atlas -> abc' 'atlas -> def')" \
	"printf abc; sleep 0.6; printf 'def\n'"
check_each_stream 'slow lines' 0 "$(lines 'atlas -> 1' 'atlas -> 2' 'atlas -> 3')" \
	'for i in 1 2 3; do echo $i; sleep 0.3; done'
check_each_stream 'large output' 0 "$(seq 1 100000 | sed 's/^/atlas -> /')" \
	'seq 1 100000'
check_each_stream 'large output right before exit' 1 \
	"$(seq 1 100000 | sed 's/^/atlas -> /'; echo 'atlas =: SSH exit code 3')" \
	'seq 1 100000; exit 3'

# The layout of a huge line without a newline may differ, but no characters may be lost.
for STREAM in stdout stderr; do
	NAME="huge line without a newline ($STREAM)"
	CMD="head -c 200000 /dev/zero | tr '\\0' x"
	[ "$STREAM" = stderr ] && CMD="{ $CMD; } >&2"
	"${RUN[@]}" "$CMD" > "$TEST_DIR/actual" 2>&1
	COUNT="$(sed -E 's/^atlas [-=]> //' "$TEST_DIR/actual" | tr -d '\n' | wc -c)"
	if grep -qvE '^atlas [-=]> x{1,80}$' "$TEST_DIR/actual"; then
		fail "$NAME: unexpected output lines"
	elif [ "$COUNT" -ne 200000 ]; then
		fail "$NAME: expected 200000 characters, got $COUNT"
	else
		pass "$NAME"
	fi
done

echo '=== Output from both streams'

check 'both streams with pauses keep their order' 0 \
	"$(lines 'atlas -> o1' 'atlas => e1' 'atlas -> o2' 'atlas => e2')" \
	'echo o1; sleep 1; echo e1 >&2; sleep 1; echo o2; sleep 1; echo e2 >&2'

NAME='both streams keep their own order'
"${RUN[@]}" 'for i in $(seq 1 20000); do echo out$i; echo err$i >&2; done' > "$TEST_DIR/actual" 2>&1
if ! cmp -s <(grep -v '^atlas -> ' "$TEST_DIR/actual") <(seq 1 20000 | sed 's/^/atlas => err/'); then
	fail "$NAME: stderr lines differ"
elif ! cmp -s <(grep -v '^atlas => ' "$TEST_DIR/actual") <(seq 1 20000 | sed 's/^/atlas -> out/'); then
	fail "$NAME: stdout lines differ"
else
	pass "$NAME"
fi

NAME='partial stdout line while stderr is busy'
"${RUN[@]}" 'printf partial; for i in $(seq 1 10); do echo e$i >&2; sleep 0.1; done; echo' > "$TEST_DIR/actual" 2>&1
if ! cmp -s <(grep -v '^atlas => ' "$TEST_DIR/actual") <(lines 'atlas -> partial' 'atlas -> '); then
	fail "$NAME: stdout lines differ"
elif ! cmp -s <(grep -v '^atlas -> ' "$TEST_DIR/actual") <(seq 1 10 | sed 's/^/atlas => e/'); then
	fail "$NAME: stderr lines differ"
elif [ "$(grep -n -m 1 'partial' "$TEST_DIR/actual" | cut -d: -f1)" -gt 5 ]; then
	fail "$NAME: the partial line was printed too late"
	cat "$TEST_DIR/actual"
else
	pass "$NAME"
fi

echo '=== Exit status'

check 'exit code 0 shown' 0 "$(lines 'atlas =: SSH exit code 0')" 'exit 0' --zeroexit
check 'exit code 3' 1 "$(lines 'atlas -> out' 'atlas =: SSH exit code 3')" 'echo out; exit 3'
check 'exit code 3 ignored' 0 "$(lines 'atlas -> out')" 'echo out; exit 3' --ignexit
check 'exit code 255' 1 "$(lines 'atlas =: SSH exit code 255 (possible SSH failure)')" 'exit 255'
check 'exit code 255 not ignored' 1 "$(lines 'atlas =: SSH exit code 255 (possible SSH failure)')" 'exit 255' --ignexit
check 'killed' 1 "$(lines 'atlas -> before' 'atlas =: SSH killed with signal 9')" 'echo before; kill -9 $$'
check 'exec failure' 1 "$(lines 'atlas =: exec(/missing) error(2): No such file or directory')" \
	'true' -S /missing
check 'output closed before exit' 1 "$(lines 'atlas -> out' 'atlas =: SSH exit code 4')" \
	'echo out; exec >&- 2>&-; sleep 1; exit 4'

NAME='background process keeps the output open'
START="$(now_ms)"
check "$NAME" 0 "$(lines 'atlas -> done')" 'sleep 5 & echo done'
ELAPSED=$(( $(now_ms) - START ))
if [ "$ELAPSED" -gt 3000 ]; then
	fail "$NAME: took $ELAPSED ms, expected not to wait for the background process"
fi

echo '=== Many hosts'

VERSION="$("$MPSSH" --version)"
VERSION="${VERSION#MPSSH.py }"
CMD=': > "$MPSSH_TEST_READY/${MPSSH_TEST_HOST#*@}"
for ((i = 0; i < 500; i++)); do
	if [[ -f "$MPSSH_TEST_READY/atlas" && -f "$MPSSH_TEST_READY/betax" && -f "$MPSSH_TEST_READY/gamma" ]]; then
		printf "hi %s\n" "$MPSSH_TEST_HOST"-{00001..10000}
		echo warn >&2
		case $MPSSH_TEST_HOST in *betax) exit 5;; *gamma) exit 255;; esac
		exit 0
	fi
	sleep 0.01
done
exit 99'
{
	lines "MPSSH.py - Mass parallel SSH in Python (Version $VERSION)" '(c) 2013 Ivan Zahariev <famzah>' '' \
		'  [*] read (3) hosts from the list' "  [*] executing \"$CMD\" as user \"tuser\"" \
		'  [*] spawning 3 parallel SSH sessions' ''
	for HOST in atlas betax gamma; do
		printf '%s\n' "$HOST -> hi tuser@$HOST"-{00001..10000}
		lines "$HOST => warn"
	done
	lines 'betax =: SSH exit code 5' 'gamma =: SSH exit code 255 (possible SSH failure)' \
		'' '  Done. 3 hosts processed (ok/non-ok/ssh-failed = 1/1/1).'
} > "$TEST_DIR/expected"

NAME='three hosts in parallel'
STATUS=0
mkdir "$TEST_DIR/ready"
MPSSH_TEST_READY="$TEST_DIR/ready" "$MPSSH" --delay 0 -p 3 -u tuser \
	-f "$TEST_DIR/three-hosts" -S "$TEST_DIR/ssh" "$CMD" > "$TEST_DIR/actual" 2>&1 || STATUS=$?
if ! cmp -s <(LC_ALL=C sort "$TEST_DIR/expected") <(LC_ALL=C sort "$TEST_DIR/actual"); then
	fail "$NAME: unexpected output"
	diff -u <(LC_ALL=C sort "$TEST_DIR/expected") <(LC_ALL=C sort "$TEST_DIR/actual") | head -n 30
elif ! awk '$2 == "->" && $1 != host { if (seen[$1]++) exit 1; host = $1 }' "$TEST_DIR/actual"; then
	fail "$NAME: multiline output blocks interleaved"
elif [ "$STATUS" -ne 1 ]; then
	fail "$NAME: expected exit status 1, got $STATUS"
else
	pass "$NAME"
fi

echo
if [ "$FAILED" -ne 0 ]; then
	echo "$FAILED test(s) failed"
	exit 1
fi
echo 'All tests passed'
