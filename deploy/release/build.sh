#!/bin/sh
# Build one release for ha-deploy's release mode (deploy/app.toml names this as `build`).
#
# ha-deploy runs it as an unprivileged build user, in a read-only export of the commit (no .git),
# with only PATH, HOME, HADEPLOY_OUT, and HADEPLOY_SHA set. Everything logwatch needs to run goes
# into $HADEPLOY_OUT, which ha-deploy then installs as /opt/logwatch/releases/<sha> and stamps with
# COMMIT (what /healthz reports). This script writes no COMMIT and starts nothing.
#
# The release has to work from a different path than it was built in:
#   - `venv --copies`: a default venv links bin/python3 to /usr/bin/python3, a link that leaves
#     the tree, which ha-deploy refuses.
#   - the service runs `python -m logwatch`, never a console script: pip writes the interpreter's
#     build-time path into the first line of those.
set -eu
: "${HADEPLOY_OUT:?run by ha-deploy, or set HADEPLOY_OUT to an empty directory}"

# setuptools writes build/ and *.egg-info beside the sources, and the export is read-only: build
# from a copy.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp -R pyproject.toml src "$work/src/"
chmod -R u+w "$work/src"

python3 -m venv --copies "$HADEPLOY_OUT/venv"
"$HADEPLOY_OUT/venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-cache-dir "$work/src"

# pip's console script would not start from the release path. Replace it with one that finds the
# python beside it, so the commands typed by hand keep the name they have in a plain install.
cat >"$HADEPLOY_OUT/venv/bin/logwatch" <<'EOF'
#!/bin/sh
exec "${0%/*}/python" -m logwatch "$@"
EOF
chmod 0755 "$HADEPLOY_OUT/venv/bin/logwatch"

# The root-run helpers the owner uses after adding an app, and the default rules to compare
# /etc/logwatch/rules.yaml with. Nothing here is run by a deploy.
mkdir "$HADEPLOY_OUT/deploy" "$HADEPLOY_OUT/rules"
cp deploy/update-sources.sh deploy/log-access.sh "$HADEPLOY_OUT/deploy/"
cp rules/default.yaml "$HADEPLOY_OUT/rules/"
