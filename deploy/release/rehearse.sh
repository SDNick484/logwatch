#!/bin/sh
# CI: rehearse ha-deploy's release mode against this repo, with the real deployer, in a
# throwaway Alpine container of the deploy host's release.
#
#   docker run --rm -v "$PWD":/src:ro alpine:3.24 sh /src/deploy/release/rehearse.sh
#
# It installs ha-deploy (pinned below), installs logwatch the plain way (deploy/install.sh) with a
# marker in its settings (/etc/conf.d/logwatch), in its config (/etc/logwatch/config.yaml), and in its
# data (/var/lib/logwatch), and read access to another app's private log, and then:
#   1. adopts it into release mode at the commit under test (A): `ha-deploy manifest-check` passes,
#      the build runs unprivileged, the service restarts from /opt/logwatch/current, /healthz
#      reports A, and the markers survive
#   2. deploys a second commit (B) and sees /healthz report B, and the service running B
#   3. deploys a commit that cannot start (C) and sees the deployer put B back by itself
#   4. removes what install.sh left behind and checks that the service, the command line, and the
#      root-run helpers work from /opt/logwatch/current, and that install.sh leaves the release alone
# After each of 0 to 4 the service must read a line that the other app just wrote: the grant is on
# that app's file, so no deploy may lose it.
# Prints "ALL OK" last. It tests the commit that is checked out (HEAD), not uncommitted changes.
# What it cannot show: OpenRC as PID 1, the real network, and the real settings and data.
#
# Nothing is sent anywhere: the notification URL is a closed loopback port and no model key is set.
set -eu

# The ha-deploy commit this was written against (docs/contract.md, schema 1). Bump it with the contract.
HA_DEPLOY_REPO=https://github.com/SDNick484/ha-deploy
HA_DEPLOY_SHA=0937d9738b5f4f50d03361e2a17309cc462715c3

ID=logwatch
SERVICE=logwatch
SVC_USER=logwatch
DEST=/opt/logwatch
CONF=/etc/conf.d/logwatch
CONFIG=/etc/logwatch/config.yaml
DATA=/var/lib/logwatch
PORT=18999
HEALTH=http://127.0.0.1:$PORT/healthz
CHECKOUT=/srv/apps/logwatch
ORIGIN=/srv/origin/logwatch.git
WORK=/srv/origin/work
STATE=/var/lib/ha-deploy-status/$ID.json
APP_LOG=/var/log/other-app/app.log # another app's log, private to that app's user

step() { printf '\n==== %s\n' "$*"; }
dump() {
	# shellcheck disable=SC2012  # newest two by mtime; the deployer names these logs
	for f in $(ls -t /var/log/ha-deploy/$ID/*.log 2>/dev/null | head -n 2) /var/log/logwatch/error.log /var/log/logwatch/output.log "$STATE"; do
		[ -f "$f" ] && { printf '\n---- %s\n' "$f"; tail -n 60 "$f"; }
	done
	return 0
}
fail() {
	printf '\nFAIL: %s\n' "$*" >&2
	echo "::error title=Release rehearsal failed::$*"
	dump
	exit 1
}
ok() { printf 'ok: %s\n' "$*"; }
as_deploy() { su -s /bin/sh deploy -c "cd / && $*"; }
git_deploy() { as_deploy "git -c user.name=Rehearsal -c user.email=rehearsal@example.com $*"; }
as_service() { su -s /bin/sh $SVC_USER -c "cd / && $*"; }
health_commit() {
	curl -s -m 5 "$HEALTH" 2>/dev/null |
		python3 -c 'import json, sys; print(json.load(sys.stdin).get("commit", ""))' 2>/dev/null || true
}
wait_commit() {
	for _ in $(seq 150); do [ "$(health_commit)" = "$1" ] && return 0; sleep 0.2; done
	return 1
}
state() { python3 -c 'import json, sys; print(eval(sys.argv[2], {"s": json.load(open(sys.argv[1]))}))' "$STATE" "$1"; }
# The service's pid, from /proc: busybox ps cuts long command lines short. The supervisor's own
# command line also holds "-m logwatch run", so match from the interpreter.
service_pid() {
	for d in /proc/[0-9]*; do
		if tr '\0' ' ' <"$d/cmdline" 2>/dev/null | grep -q "^$DEST/[^ ]*python -m logwatch run "; then
			echo "${d#/proc/}"
			return 0
		fi
	done
	return 0
}
# runs_from ARGV0 [EXE]: the interpreter it was started as, and the file that really is. EXE is read
# as the service user: without CAP_SYS_PTRACE, root may not read another user's /proc/<pid>/exe.
runs_from() {
	pid=$(service_pid)
	[ -n "$pid" ] || fail "the service is not running"
	argv0=$(tr '\0' '\n' <"/proc/$pid/cmdline" | sed -n 1p)
	[ "$argv0" = "$1" ] || fail "the service was started as '$argv0', expected $1"
	[ $# -eq 1 ] || {
		exe=$(as_service "readlink /proc/$pid/exe")
		case $exe in "$2"/*) ;; *) fail "the service runs '$exe', expected it under $2" ;; esac
	}
}
runs_release() { runs_from $DEST/current/venv/bin/python "$DEST/releases/$1/venv/bin"; }
markers_intact() {
	grep -q '^# rehearsal marker$' $CONF || fail "$1 lost the marker in $CONF"
	grep -q '^# rehearsal marker$' $CONFIG || fail "$1 lost the marker in $CONFIG"
	[ "$(cat $DATA/marker)" = marker ] || fail "$1 lost the marker in $DATA"
	[ -s $DATA/logwatch.db ] || fail "$1 lost the database in $DATA"
}
# How far the service has read the other app's log, from its database (opened as the service user, so
# that root leaves no files behind in $DATA).
read_up_to() {
	as_service "python3 -c 'import sqlite3
for row in sqlite3.connect(\"$DATA/logwatch.db\", timeout=10).execute(\"SELECT offset FROM cursors WHERE path = ?\", (\"$APP_LOG\",)): print(row[0])'" 2>/dev/null || true
}
# Another line in the other app's log, a restart (logs are collected at start, then hourly), and the
# service must have read to the end of it.
reads_app_log() {
	echo "INFO a line written after $1" >>$APP_LOG
	rc-service $SERVICE restart >/dev/null 2>&1 || fail "the service did not restart after $1"
	size=$(stat -c %s $APP_LOG)
	for _ in $(seq 150); do [ "$(read_up_to)" = "$size" ] && return 0; sleep 0.2; done
	fail "after $1 the service has read '$(read_up_to)' of $size bytes of $APP_LOG"
}
# Everything about the releases that install.sh must not change.
releases_print() {
	readlink $DEST/current
	find $DEST/releases ! -name '*.pyc' ! -name __pycache__ -exec stat -c '%n %F %s %Y %a %U:%G' {} + | sort
}

step "What the host already has: OpenRC, git, curl"
apk add --no-cache openrc git curl python3 >/dev/null
# OpenRC in a container: it needs to believe it has booted, and that the network and the mounts
# (which the service `use`s and `need`s) are provided by the host
printf 'rc_sys="docker"\nrc_provide="loopback net localmount"\n' >>/etc/rc.conf
mkdir -p /run/openrc /etc/logrotate.d && touch /run/openrc/softlevel

step "ha-deploy at ${HA_DEPLOY_SHA%"${HA_DEPLOY_SHA#???????}"}"
git clone -q "$HA_DEPLOY_REPO" /tmp/ha-deploy
git -C /tmp/ha-deploy -c advice.detachedHead=false checkout -q "$HA_DEPLOY_SHA"
sh /tmp/ha-deploy/install.sh >/tmp/ha-deploy-install.log 2>&1 || { cat /tmp/ha-deploy-install.log; fail "ha-deploy's install.sh failed"; }

step "The repo: A is the commit under test, B is a good change, C cannot start"
A=$(git -c safe.directory=/src -C /src rev-parse HEAD)
install -d -o deploy -g deploy /srv/origin /srv/apps
git -c safe.directory='*' clone -q --bare file:///src "$ORIGIN"
chown -R deploy:deploy "$ORIGIN"
# The deployer's root helper fetches the pinned repo from GitHub itself, as its own user, and refuses
# a commit that is not on main there. Point that one URL at $ORIGIN, as ha-deploy's own tests do.
git config --system "url.file://$ORIGIN.insteadOf" https://github.com/SDNick484/logwatch.git
git config --system --add safe.directory "$ORIGIN"
git_deploy "clone -q $ORIGIN $WORK"
git_deploy "-C $WORK checkout -q -B main $A"
as_deploy "echo '# rehearsal: release B' >>$WORK/src/logwatch/__init__.py"
git_deploy "-C $WORK commit -q -am B"
B=$(as_deploy "git -C $WORK rev-parse HEAD")
as_deploy "echo 'raise SystemExit(\"rehearsal: release C cannot start\")' >$WORK/src/logwatch/__main__.py"
git_deploy "-C $WORK commit -q -am C"
C=$(as_deploy "git -C $WORK rev-parse HEAD")
git_deploy "-C $WORK push -q -f $ORIGIN $A:refs/heads/main"
git_deploy "clone -q -b main $ORIGIN $CHECKOUT"
echo "A=$A B=$B C=$C"

step "0. the plain install (deploy/install.sh), running, with a marker in the settings, the config, and the data"
adduser -S -D -H other-app
install -d -m 0700 -o other-app /var/log/other-app
install -m 0600 -o other-app /dev/null $APP_LOG
mkdir -p $DEST
cp -R /src $DEST/src # where deploy/install.md puts the checkout; pip builds beside the sources
sh $DEST/src/deploy/install.sh >/tmp/install-0.log 2>&1 || { cat /tmp/install-0.log; fail "install.sh failed"; }
[ "$(cat $DEST/COMMIT)" = "$(printf '%s\nSDNick484/logwatch' "$A")" ] || fail "install.sh wrote $DEST/COMMIT as: $(cat $DEST/COMMIT)"
sed -i -e 's/^export LOGWATCH_HA_TOKEN=.*/export LOGWATCH_HA_TOKEN="rehearsal"/' \
	-e "s/^export LOGWATCH_HEALTH_PORT=.*/export LOGWATCH_HEALTH_PORT=\"$PORT\"/" $CONF
sed -i 's#^  base_url: http://homeassistant.local.*#  base_url: http://127.0.0.1:9#' $CONFIG
cat >>$CONFIG <<YAML
  - name: other-app
    logs:
      - path: $APP_LOG
        format: plain
# rehearsal marker
YAML
echo '# rehearsal marker' >>$CONF
as_service "echo marker >$DATA/marker"
if as_service "cat $APP_LOG" 2>/dev/null; then fail "$APP_LOG is readable before the grant: it proves nothing"; fi
sh $DEST/src/deploy/install.sh --grant-log-access >/tmp/install-1.log 2>&1 || { cat /tmp/install-1.log; fail "install.sh --grant-log-access failed"; }
as_service "cat $APP_LOG" || { cat /tmp/install-1.log; fail "install.sh did not grant read access to $APP_LOG"; }
rc-update add $SERVICE default >/dev/null
start=$(date +%s)
rc-service $SERVICE start >/dev/null
wait_commit "$A" || fail "the plain install does not report A on $HEALTH"
echo "cold start to /healthz: $(($(date +%s) - start)) s"
runs_from $DEST/venv/bin/python
[ "$(curl -s $HEALTH)" = "{\"status\": \"ok\", \"commit\": \"$A\"}" ] || fail "/healthz says $(curl -s $HEALTH)"
[ "$(curl -s -o /dev/null -w '%{http_code}' "${HEALTH%/healthz}/")" = 404 ] || fail "/ is not a 404"
# 0A = LISTEN, 0100007F = 127.0.0.1: one listener on the port, on loopback, and none on IPv6
hex=$(printf '%04X' $PORT)
listeners=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v p=":$hex" '$4 == "0A" && substr($2, length($2) - 4) == p { print $2 }')
[ "$listeners" = "0100007F:$hex" ] || fail "port $PORT listens on: $listeners"
reads_app_log "the plain install"
markers_intact "install.sh"
# A host installed before this change has an older init script: adoption has to replace it.
echo '# rehearsal: an older init script' >>/etc/init.d/$SERVICE
ok "install.sh's service runs from $DEST/venv, reports A on loopback only, and reads $APP_LOG"

step "1. adopt at A, over the running plain install"
cat >/etc/ha-deploy/projects.conf <<REG
$ID name="Logwatch" mode=release repo=SDNick484/logwatch src=$CHECKOUT dest=$DEST service=$SERVICE user=$SVC_USER health=$HEALTH checks="release,alpine"
REG
/opt/ha-deploy/bin/ha-deploy-root sync-doas
as_deploy "ha-deploy manifest-check $CHECKOUT/deploy/app.toml" || fail "deploy/app.toml is not a valid manifest"
as_deploy "ha-deploy manifest-check $CHECKOUT/deploy/app.toml --project $ID" || fail "deploy/app.toml is outside the registry pins"
as_deploy "ha-deploy adopt $ID --sha $A" || fail "adopt failed"
wait_commit "$A" || fail "health reports '$(health_commit)' after adopt, expected A"
[ "$(readlink -f $DEST/current)" = "$DEST/releases/$A" ] || fail "current points at $(readlink -f $DEST/current)"
runs_release "$A"
[ "$(state 's["result"]')" = adopted ] || fail "state file result is $(state 's["result"]')"
[ "$(sed -n 1p $DEST/current/COMMIT)" = "$A" ] || fail "COMMIT in the release is not A"
cmp -s /etc/init.d/$SERVICE $DEST/current/deploy/logwatch.initd || fail "adopt did not install the release's init script"
rc-update show default | grep -q "$SERVICE" || fail "the service left the default runlevel"
markers_intact adopt
reads_app_log "adopt"
ok "adopted: the service runs releases/A, health reports A, the markers survive, and it still reads $APP_LOG"

step "2. deploy B"
git_deploy "-C $WORK push -q $ORIGIN $B:refs/heads/main"
as_deploy "ha-deploy run $ID deploy" >/dev/null || fail "deploy of B failed"
wait_commit "$B" || fail "health reports '$(health_commit)', expected B"
runs_release "$B"
[ "$(state '(s["result"], s["running"], s["previous"])')" = "('deployed', '$B', '$A')" ] || fail "state file after B: $(state 's')"
loose=$(find $DEST/releases $DEST/current ! -type l \( ! -user root -o -perm -0020 -o -perm -0002 \) | head -n 5)
[ -z "$loose" ] || fail "not root-owned, or writable by others, in a release: $loose"
markers_intact "the deploy of B"
reads_app_log "the deploy of B"
ok "deployed B: health reports B from releases/B, the markers survive, and it still reads $APP_LOG"

step "3. deploy C, which cannot start: the deployer must put B back"
git_deploy "-C $WORK push -q $ORIGIN $C:refs/heads/main"
if as_deploy "ha-deploy run $ID deploy" >/dev/null; then fail "deploy of C reported success"; fi
wait_commit "$B" || fail "health reports '$(health_commit)' after the rollback, expected B"
runs_release "$B"
[ "$(state 's["result"]')" = rolled_back ] || fail "state file result is $(state 's["result"]')"
[ "$(state '"'"$C"'" in s["bad"]')" = True ] || fail "C is not on the state file's bad list"
markers_intact "the rollback"
reads_app_log "the rollback"
ok "C was rolled back: health reports B, C is marked bad, the markers survive, and it still reads $APP_LOG"

step "4. without what install.sh left in $DEST"
rm -rf $DEST/venv $DEST/src $DEST/COMMIT
reads_app_log "removing the leftovers" # restarts the service
wait_commit "$B" || fail "after a restart health reports '$(health_commit)', expected B"
runs_release "$B"
out=$(as_service "$DEST/current/venv/bin/logwatch check-config $CONFIG") || fail "check-config failed: $out"
printf '%s\n' "$out" | grep -q '^ok: ' || fail "check-config said: $out"
sh $DEST/current/deploy/update-sources.sh --dry-run || fail "update-sources.sh does not run from current"
# The grant from the README, for a log added after adoption
install -m 0600 -o other-app /dev/null /var/log/other-app/second.log
(
	run() { "$@"; }
	note() { echo "$*"; }
	. $DEST/current/deploy/log-access.sh
	grant_read /var/log/other-app/second.log
)
as_service "cat /var/log/other-app/second.log" || fail "log-access.sh from current did not grant read access"
ok "the service, the command line, and the root-run helpers need only $DEST/current"

before=$(releases_print)
pid=$(service_pid)
cp -R /src /tmp/checkout
sh /tmp/checkout/deploy/install.sh >/tmp/install-4.log 2>&1 || { cat /tmp/install-4.log; fail "install.sh failed on an adopted host"; }
[ "$(releases_print)" = "$before" ] || fail "install.sh changed $DEST/releases or $DEST/current"
[ "$(find $DEST -mindepth 1 -maxdepth 1 | sort | tr '\n' ' ')" = "$DEST/current $DEST/releases " ] || fail "install.sh put files in $DEST: $(ls $DEST)"
cmp -s /etc/init.d/$SERVICE $DEST/current/deploy/logwatch.initd || fail "install.sh replaced the init script"
[ "$(service_pid)" = "$pid" ] || fail "install.sh restarted the service"
markers_intact "install.sh on an adopted host"
ok "install.sh on an adopted host leaves the release, the init script, and the service alone"

rc-service $SERVICE stop >/dev/null
printf '\nALL OK\n'
