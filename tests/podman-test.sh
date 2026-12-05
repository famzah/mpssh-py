#!/bin/bash
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
IMAGE=localhost/mpssh-test
POD="mpssh-test-$(cat /proc/sys/kernel/random/uuid)"
RUNNER="$POD-runner"
USER_NAME=mpsshtest
run_as_tester() {
	podman exec --user "$USER_NAME" "$RUNNER" "$@"
}

if [[ $(tail -c 1 "$REPO_DIR/tests/testhosts.txt" | wc -l) -ne 1 ]]; then
	echo 'testhosts.txt must end with a newline.' >&2
	exit 1
fi
podman build -t "$IMAGE" "$REPO_DIR/tests/podman"
echo "Test pod: $POD (manual cleanup: podman pod rm -f $POD)"
trap 'podman pod rm --force --ignore "$POD" >/dev/null' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
podman pod create --name "$POD" --network none --share net \
	--infra-image registry.k8s.io/pause:3.10 >/dev/null
podman run -d --init --pod "$POD" --name "$RUNNER" -v "$REPO_DIR:/repo:ro" \
	-w /repo/tests "$IMAGE" sleep infinity >/dev/null

run_as_tester ssh-keygen -q -t ed25519 -N '' -f "/home/$USER_NAME/.ssh/id_ed25519"
CLIENT_KEY="$(run_as_tester cat "/home/$USER_NAME/.ssh/id_ed25519.pub")"

# Use the runner's SSH config as the source of the loopback addresses.
address() {
	run_as_tester ssh -G -T "$1" | awk '$1 == "hostname" {print $2}'
}

podman run --rm --pod "$POD" --cap-add NET_ADMIN "$IMAGE" \
	iptables -A OUTPUT -o lo -p tcp -d "$(address timeout.mpssh)" --dport 22 -j DROP

while read -r HOST; do
	[[ -n "$HOST" && "$HOST" != \#* ]] || continue
	IP="$(address "$HOST")"
	SERVER="$POD-$HOST"
	podman run -d --init --pod "$POD" --name "$SERVER" --hostname "$HOST" \
		"$IMAGE" sleep infinity >/dev/null
	# Collect the public host key through Podman before making any SSH connections.
	HOST_KEY="$(podman exec "$SERVER" sh -ec '
		umask 077
		printf "%s\n" "$1" > /home/mpsshtest/.ssh/authorized_keys
		chown mpsshtest:mpsshtest /home/mpsshtest/.ssh/authorized_keys
		ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
		/usr/sbin/sshd -f /dev/null -h /etc/ssh/ssh_host_ed25519_key \
			-o "ListenAddress=$2" -o AuthenticationMethods=publickey -o AllowUsers=mpsshtest
		cat /etc/ssh/ssh_host_ed25519_key.pub
	' sh "$CLIENT_KEY" "$IP")"
	printf '%s %s\n' "$IP" "$HOST_KEY" | podman exec -i --user "$USER_NAME" "$RUNNER" \
		sh -ec 'cat >> /home/mpsshtest/.ssh/known_hosts'
done < "$REPO_DIR/tests/testhosts.txt"

# init-hosts.sh asks for confirmation before setting up the flag files.
printf '\n' | podman exec -i --user "$USER_NAME" "$RUNNER" bash init-hosts.sh "$USER_NAME"
run_as_tester bash unit-test.sh "$USER_NAME" --rsync
