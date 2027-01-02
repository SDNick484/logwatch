#!/bin/sh
# Add newly running services and new log files to logwatch's config, then restart it. It also offers
# read access to any log already in the config that logwatch cannot read (one added from a phone, say).
# Run as root on the logwatch host. It asks before each change, before writing the
# config, before each ACL, and before the restart. Safe to re-run.
#
# Preview what is not watched yet, changing nothing:  sh deploy/update-sources.sh --dry-run
set -eu

DRY_RUN=0
HERE=$(cd "$(dirname "$0")" && pwd)
CONF=/etc/logwatch/config.yaml
CONFD=/etc/conf.d/logwatch
LW=/opt/logwatch/venv/bin/logwatch
# On a host deployed by ha-deploy the program is the current release.
[ ! -e /opt/logwatch/current ] || LW=/opt/logwatch/current/venv/bin/logwatch

usage() {
	cat <<EOF
Usage: sh update-sources.sh [--dry-run] [--config FILE]

  --dry-run      list running services and log files the config does not cover;
                 asks nothing and changes nothing (no root needed)
  --config FILE  config to update (default: $CONF)
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--dry-run) DRY_RUN=1 ;;
		--config)
			[ $# -ge 2 ] || { echo "update-sources.sh: --config needs a file" >&2; exit 2; }
			CONF=$2
			shift
			;;
		-h | --help) usage; exit 0 ;;
		*) echo "update-sources.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
	esac
	shift
done

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
run() {
	printf '+ %s\n' "$*"
	"$@"
}
# confirm QUESTION DEFAULT(y|n): true on yes. Reads the terminal, not stdin, because it
# is called inside loops that read files on stdin.
confirm() {
	printf '%s ' "$1"
	read -r answer </dev/tty || answer=""
	case "${answer:-$2}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

[ -x "$LW" ] || { echo "update-sources.sh: logwatch is not installed at $LW; run install.sh first" >&2; exit 1; }
if ! "$LW" update-config --help >/dev/null 2>&1; then
	echo "update-sources.sh: the installed logwatch has no update-config; upgrade it first: sh $HERE/install.sh" >&2
	exit 1
fi
[ -f "$CONF" ] || { echo "update-sources.sh: no config at $CONF" >&2; exit 1; }

if [ "$DRY_RUN" -eq 1 ]; then
	exec "$LW" update-config --dry-run "$CONF"
fi
if [ "$(id -u)" -ne 0 ]; then
	echo "update-sources.sh: must run as root (or use --dry-run to preview)" >&2
	exit 1
fi
[ -t 0 ] || { echo "update-sources.sh: needs a terminal, it asks before each change" >&2; exit 1; }

. "$HERE/log-access.sh"
added=$(mktemp)
logs=
trap 'rm -f "$added" "$logs"' EXIT

say "Services and logs not watched yet"
before=$(cksum <"$CONF")
"$LW" update-config --added-logs "$added" "$CONF"
changed=1
[ "$(cksum <"$CONF")" != "$before" ] || changed=0
logs=$(mktemp)
"$LW" list-logs "$CONF" >"$logs"
while IFS= read -r f; do
	case "$f" in /var/log/logwatch/*) continue ;; esac
	case "$(log_state "$f")" in
		readable | missing) ;;
		*) grep -qxF -e "$f" "$added" || printf '%s\n' "$f" >>"$added" ;;
	esac
done <"$logs"
if [ "$changed" -eq 0 ] && [ ! -s "$added" ]; then
	echo
	echo "Config unchanged; nothing to restart."
	exit 0
fi

say "Log read access"
while IFS= read -r f; do
	state=$(log_state "$f")
	case "$state" in
		missing) note "missing (logwatch will start reading it once the app writes it): $f" ;;
		readable) note "readable: $f" ;;
		unreadable)
			if confirm "   logwatch cannot read $f. Add a read-only ACL for it? [y/N]" n; then
				grant_read "$f"
				[ "$(log_state "$f")" = readable ] || note "STILL not readable: $f (the filesystem may not support ACLs)"
			else
				note "left as is; logwatch reports an unreadable log as a low alert"
			fi
			;;
		*) note "logwatch cannot read $f, and no ACL is offered for it (${state#refused: })" ;;
	esac
done <"$added"

if [ "$changed" -eq 0 ]; then
	echo
	echo "Config unchanged; nothing to restart."
	exit 0
fi

say "Config check (as the logwatch user)"
# In a session of its own, without this terminal: it runs as another user.
sh -c "set -a; . $CONFD; set +a; out=\$(setsid su logwatch -s /bin/sh -c '$LW check-config $CONF' </dev/null 2>&1); rc=\$?; printf '%s\n' \"\$out\"; exit \$rc" ||
	note "check-config reported a problem (see above)"

say "Restart"
if rc-service logwatch status >/dev/null 2>&1; then
	if confirm "   Restart logwatch now so it watches the new entries? [Y/n]" y; then
		run rc-service logwatch restart
	else
		note "not restarted; the change takes effect at: rc-service logwatch restart"
	fi
else
	note "logwatch is not running; the change takes effect at: rc-service logwatch start"
fi
