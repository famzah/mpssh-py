#!/bin/bash
# Run a local regression suite once per available multiprocessing start method.
set -eu

METHODS="$(/usr/bin/python3 -c '
import multiprocessing
import sys

for method in multiprocessing.get_all_start_methods():
    if method == "forkserver":
        # Some sandboxes deny the listener socket even when Python offers forkserver.
        probe = multiprocessing.get_context(method).Process(target=bool)
        try:
            probe.start()
        except PermissionError as error:
            print(f"Skipping {method} ({error})", file=sys.stderr)
            continue
        probe.join()
        if probe.exitcode != 0:
            sys.exit(f"{method} probe exited with status {probe.exitcode}")
    print(method)
')"

STATUS=0
for METHOD in $METHODS; do
	printf '\n=== Multiprocessing start method %s ===\n' "$METHOD"
	MPSSH_START_METHOD="$METHOD" bash "$@" || STATUS=1
done
exit "$STATUS"
