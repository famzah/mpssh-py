#!/bin/bash
set -eu

MPSSH_BIN='../mpssh.py'
DEF_OPT='--delay 0'

if [[ $# != 1 && ! ( $# == 2 && $2 == --rsync ) ]]; then
	echo "Usage: $0 login-username [--rsync]" >&2
	exit 1
fi

LUSER="$1" ; shift
CURRENT_TEST='suite setup'
TEST_DIR=''
function finish() {
	local STATUS=$?
	if (( STATUS != 0 )); then
		printf 'FAIL: %s (exit status %d)\n' "$CURRENT_TEST" "$STATUS" >&2
	fi
	if [[ -n "$TEST_DIR" ]]; then
		rm -rf -- "$TEST_DIR"
	fi
}
trap finish EXIT
if [[ $(tail -c 1 ./testhosts.txt | wc -l) -ne 1 ]]; then
	echo 'testhosts.txt must end with a newline.' >&2
	exit 1
fi
TEST_DIR="$(mktemp -d)"

function start_test() {
	CURRENT_TEST="$1"
	echo "Test: $CURRENT_TEST"
}

function utest_status() {
	local EXPECTED="$1"
	shift
	local STATUS=0

	start_test "exit status $EXPECTED ($*)"
	"$MPSSH_BIN" $DEF_OPT --noheader -f ./fakehosts.txt "$@" /bin/true >/dev/null || STATUS=$?
	if [ "$STATUS" -ne "$EXPECTED" ]; then
		echo "Expected exit status $EXPECTED, got $STATUS" >&2
		exit 1
	fi
}

utest_status 0 -S /bin/true
utest_status 1 -S /bin/false
utest_status 0 -S /bin/false --ignexit
utest_status 1 -S /
utest_status 1 -S / --ignexit

function utest() {
	local ID="$1"
	local MPSSH_OPT="$2"
	local SSH_CMD="$3"
	local FILTER="$4"

	local MPSSH_SSHOPT=''
	if [ "$#" -eq 5 ]; then
		MPSSH_SSHOPT="$5" # or else we can't properly pass it
	fi

	local TMPF="$TEST_DIR/actual"

	start_test "$ID"
	if [ "$MPSSH_SSHOPT" != '' ]; then
		"$MPSSH_BIN" $DEF_OPT $MPSSH_OPT -O "$MPSSH_SSHOPT" "$SSH_CMD" | eval "$FILTER" > "$TMPF"
	else
		"$MPSSH_BIN" $DEF_OPT $MPSSH_OPT "$SSH_CMD" | eval "$FILTER" > "$TMPF"
	fi

	# mask the username as "xxx"
	perl -pi -e 's/^(  \[\*\] executing ".+" as user ")[^"]+("\s*)$/$1xxx$2/' "$TMPF"
	# mask the version
	perl -pi -e 's/^(MPSSH.py - Mass parallel SSH in Python \(Version )\d\.\d(\).*)$/$1x.y$2/' "$TMPF"

	if [[ "$FILTER" == *sort* ]]; then
		# Compare multisets after masking, independent of the fixture author's locale.
		diff -u <(LC_ALL=C sort "r/$ID") <(LC_ALL=C sort "$TMPF")
	else
		diff -u "r/$ID" "$TMPF"
	fi
}

CMD='command1 arg1 arg2'
utest 'echo only header' '-S /bin/echo -u tuser -f ./fakehosts.txt' "$CMD" 'fgrep -v " tuser@"'
utest 'echo only server output' '-S /bin/echo -u tuser -f ./fakehosts.txt' "$CMD" 'fgrep " tuser@" | sort'
utest 'echo only header 2 procs' '-S /bin/echo -p 2 -u tuser -f ./fakehosts.txt' "$CMD" 'fgrep -v " tuser@"'
utest 'exec failed' '-S / --noheader -f ./fakehosts.txt' "$CMD" 'sort'
utest 'echo sshopt default' '--verbose -S /bin/echo -u tuser -f ./fakehosts.txt' "$CMD" 'grep "SSH options"'
utest 'echo sshopt custom'  '--verbose -S /bin/echo -u tuser -f ./fakehosts.txt' "$CMD" 'grep "SSH options"' 'o ConnectTimeout=3'
utest 'ssh killed' '-S ./die.sh -u tuser -f ./fakehosts.txt' "$CMD" 'sort'

CMD='[ -e mpssh-ok.flag ] && { echo test skipped; exit 0; } ; ulimit -t 1 && while [ 1 ]; do let COUNTER=COUNTER+1; done;'
utest 'killed due to cpu limit' "-u $LUSER -f ./testhosts.txt" "$CMD" 'sort'

CMD='[ -e mpssh-ok.flag ] && { exit 0; } ; sleep 1; exit 2'
utest 'exit value 2' "-u $LUSER -f ./testhosts.txt" "$CMD" 'sort'
utest 'exit value 2 verbose' "--zeroexit -u $LUSER -f ./testhosts.txt" "$CMD" 'sort'

CMD='[ -e mpssh-ok.flag ] && { echo skipping ; exit 0; } ; echo "some err string" 1>&2; exit 111'
utest 'exit 111 stderr no-stdout' "-u $LUSER -f ./testhosts.txt" "$CMD" 'sort'
utest 'exit 111 stderr no-stdout opt-ignexit' "--ignexit -u $LUSER -f ./testhosts.txt" "$CMD" 'sort'

CMD='[ -e mpssh-ok.flag ] && { echo skipping2 ; exit 0; } ; echo -e "some err\nerr-string v2" 1>&2; echo -e "sout-some\ngood-sout-text"; exit 0'
utest 'exit 0 stderr stdout' "-u $LUSER -f ./testhosts.txt" "$CMD" 'sort'
utest 'exit 0 stdout-only singlehost nosort' "--noheader -u $LUSER -f ./singlehost.txt" "$CMD" 'fgrep -- "->"'
utest 'exit 0 stderr-only singlehost nosort' "--noheader -u $LUSER -f ./singlehost.txt" "$CMD" 'fgrep -- "=>"'

for STREAM in stdout stderr; do
	start_test "large output right before exit ($STREAM)"
	CMD='seq 1 100000; exit 3'
	PREFIX='->'
	if [[ $STREAM == stderr ]]; then
		CMD='seq 1 100000 >&2; exit 3'
		PREFIX='=>'
	fi
	STATUS=0
	"$MPSSH_BIN" $DEF_OPT --noheader -u "$LUSER" -f ./singlehost.txt "$CMD" > "$TEST_DIR/actual" 2>&1 || STATUS=$?
	if [[ $STATUS -ne 1 ]]; then
		echo "Expected mpssh exit status 1, got $STATUS" >&2
		exit 1
	fi
	seq -f "test2.mpssh $PREFIX %.0f" 1 100000 > "$TEST_DIR/expected-output"
	echo 'test2.mpssh =: SSH exit code 3' >> "$TEST_DIR/expected-output"
	cmp "$TEST_DIR/expected-output" "$TEST_DIR/actual"
done

CMD='/bin/true    ' # empty space
utest 'exit 0 all empty nosort' "-u $LUSER -f ./testhosts.txt" "$CMD" 'cat'

CMD='echo test'
START="$(date +%s)"
utest 'ssh connection failures' "-u nobody -f ./failhosts.txt" "$CMD" \
	'sort | perl -p -e "s/ \d+\.\d+\.\d+\.\d+ / xxx /g"' 'o ConnectTimeout=3'
END="$(date +%s)"
TDIFF="$(( $END - $START ))"
if [ $TDIFF -gt 5 ]; then
	echo "Test took too much time ($TDIFF seconds) -- ConnectTimeout not working?" >&2
	exit 1
fi

CMD='/bin/true'
utest 'bad login user' "-u nobody -f ./testhosts.txt" "$CMD" 'sort | perl -p -e "s/(?:nobody@[^:]+: )?(Permission denied) .+/\$1 xxx/g"'

CMD='perl -e "print \"x\"x200"'
utest 'long text default' "-u $LUSER -f ./testhosts.txt" "$CMD" 'sort'
utest 'long text maxlen40' "-l 40 -u $LUSER -f ./testhosts.txt" "$CMD" 'sort'

CMD='echo -en "\n\nlala\n\n\n"'
utest 'newline split 1' "-u $LUSER -f ./singlehost.txt" "$CMD" 'cat'
CMD='echo -en "\n\nlala\n"'
utest 'newline split 2' "-u $LUSER -f ./singlehost.txt" "$CMD" 'cat'
CMD='echo -en "\n\nlala"'
utest 'newline split 3' "-u $LUSER -f ./singlehost.txt" "$CMD" 'cat'
CMD='echo -en "lala"'
utest 'newline split 4' "-u $LUSER -f ./singlehost.txt" "$CMD" 'cat'

CMD='echo -e "test\\x01\\r\\n\\x02\\x7Fm\\x7Fest"'
utest 'non printable strip warn'      "-u $LUSER -f ./singlehost.txt" "$CMD" 'cat'
utest 'non printable strip nowarn'    "-u $LUSER -f ./singlehost.txt -B" "$CMD" 'cat'
utest 'non printable nostrip nowarn1' "-u $LUSER -f ./singlehost.txt -b" "$CMD" 'cat'
utest 'non printable nostrip nowarn2' "-u $LUSER -f ./singlehost.txt -b -B" "$CMD" 'cat'

function check_mode() {
	local FILE_PATH="$1" EXPECTED="$2" ACTUAL
	ACTUAL=$(stat -c '%a' -- "$FILE_PATH")
	if [[ "$ACTUAL" != "$EXPECTED" ]]; then
		printf 'Expected mode %s on %s, got %s\n' "$EXPECTED" "$FILE_PATH" "$ACTUAL" >&2
		return 1
	fi
}

if [[ ${1:-} == --rsync ]]; then
	start_test 'real rsync push and pull with independent remote homes'

	TRANSFER=("$MPSSH_BIN" -H --delay 0 -u "$LUSER" -f ./testhosts.txt)

	FILE="mpssh-rsync-$(date +%s.%6N)"
	printf 'pushed by the runner\n' > "$TEST_DIR/$FILE"
	chmod 644 "$TEST_DIR/$FILE"
	mkdir "$TEST_DIR/pulled" "$TEST_DIR/expected"

	"${TRANSFER[@]}" push --perms --chmod=607 -- "$TEST_DIR/$FILE" ./

	while read -r HOST; do
		[[ -n "$HOST" && "$HOST" != \#* ]] || continue

		# Stamp the same remote path differently on each host to catch mixed-up pulls.
		printf '%s\n' "$HOST" | ssh -o BatchMode=yes "$LUSER@$HOST" "cat >> '$FILE'"
		mkdir "$TEST_DIR/expected/$HOST"
		{ cat "$TEST_DIR/$FILE"; echo "$HOST"; } > "$TEST_DIR/expected/$HOST/$FILE"
	done < ./testhosts.txt

	"${TRANSFER[@]}" pull --perms -- "$FILE" "$TEST_DIR/pulled/"
	"${TRANSFER[@]}" "rm -- '$FILE'"

	diff -ru "$TEST_DIR/expected" "$TEST_DIR/pulled"
	check_mode "$TEST_DIR/$FILE" 644
	for PULLED_FILE in "$TEST_DIR/pulled"/*/"$FILE"; do
		check_mode "$PULLED_FILE" 607
	done
fi

echo 'All tests passed'
