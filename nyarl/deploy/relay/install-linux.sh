#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
if [ "$#" -gt 1 ]; then echo "Usage: sh install-linux.sh [path/to/nyarl-relay]" >&2; exit 2; fi
if [ "$#" -eq 1 ]; then
    binary=$1
else
    (cd "$root" && cargo build --locked --release --bin nyarl-relay)
    binary="$root/target/release/nyarl-relay"
fi
test -x "$binary" || { echo "Missing executable: $binary" >&2; exit 1; }
as_root() {
    if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}
as_root install -m 0755 "$binary" /usr/local/bin/nyarl-board-relay
as_root install -m 0644 "$here/nyarl-board-relay.service" /etc/systemd/system/nyarl-board-relay.service
as_root systemctl daemon-reload
as_root systemctl enable nyarl-board-relay.service
as_root systemctl restart nyarl-board-relay.service
as_root systemctl --no-pager status nyarl-board-relay.service
