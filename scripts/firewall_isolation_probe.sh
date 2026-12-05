#!/bin/sh
# Experimental, disposable Docker network namespace; not a production worker.
set -eu
if [ "$#" -ne 1 ]; then
  echo "usage: sh scripts/firewall_isolation_probe.sh VERIFIED_PLAYWRIGHT_SECCOMP" >&2
  exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/uwa-firewall.XXXXXXXX")
container_id=
cleanup() {
  if [ -n "$container_id" ]; then docker rm -f "$container_id" >/dev/null 2>&1 || :; fi
  rm -rf -- "$work_dir"
}
trap cleanup EXIT HUP INT TERM
python3 "$script_dir/derive_probe_seccomp.py" "$1" "$work_dir/seccomp.json"
# This helper receives NET_ADMIN only in a fresh, networkless namespace; no host
# network, host mounts, Docker socket, or browser process is exposed to it.
container_id=$(docker run -d --rm --network none --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges uwa-firewall-probe sh -c '
    set -eu
    iptables -P OUTPUT DROP
    ip6tables -P OUTPUT DROP
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport 18881 -j ACCEPT
    iptables -A OUTPUT -p tcp -d 127.0.0.2 --dport 18881 -j REJECT
    iptables -A OUTPUT -j REJECT
    ip6tables -A OUTPUT -j REJECT
    touch /tmp/ready
    sleep 120
  ')
[ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$container_id")" = none ]
# The helper exits on setup errors; never start a browser without the ready marker.
attempt=0
until docker exec "$container_id" test -f /tmp/ready 2>/dev/null; do
  attempt=$((attempt + 1))
  [ "$attempt" -lt 10 ] || { echo "firewall setup failed" >&2; exit 1; }
  sleep 1
done
# The browser shares only the helper network namespace and receives no NET_ADMIN.
docker run --rm --network "container:$container_id" --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt "seccomp=$work_dir/seccomp.json" \
  -v "$script_dir:/probe:ro" uwa-browser-probe \
  python /probe/browser_isolation_probe.py --landlock --same-port-canary --fixture-port 18881
# The canary server being quiet alone is insufficient: ensure its rule saw traffic.
docker exec "$container_id" sh -c '
  set -eu
  rules=$(iptables -L OUTPUT -v -x -n)
  printf "%s\n" "$rules"
  printf "%s\n" "$rules" | awk '\''$3 == "REJECT" && $9 == "127.0.0.2" && $0 ~ /dpt:18881/ && $1 > 0 {found=1} END {exit !found}'\''
'
