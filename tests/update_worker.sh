#!/bin/bash
# Real Python worker, isolated files and a stand-in for the service manager.
set -eu
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
export WORKER_TEST="$tmpdir"
cp netifay.py "$tmpdir/netifay.py.bak"
echo broken > "$tmpdir/netifay.py"
echo old-menu > "$tmpdir/install.sh.bak"
echo broken-menu > "$tmpdir/install.sh"
echo '{"version":"0.0.0","menu":true,"had_menu":true}' > "$tmpdir/netifay.py.update.json"
cat > "$tmpdir/systemctl" <<'STUB'
#!/bin/sh
set -eu
cd "$WORKER_TEST"
case "$1" in
    restart)
        echo restart >> attempts
        cmp -s netifay.py netifay.py.bak && cmp -s install.sh install.sh.bak ;;
    is-active) test "$(wc -l < attempts)" -eq 2 ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$tmpdir/systemctl"
PATH="$tmpdir:$PATH" python3 "$tmpdir/netifay.py.bak" --finish-update
cmp "$tmpdir/netifay.py" netifay.py
cmp "$tmpdir/install.sh" "$tmpdir/install.sh.bak"
[[ ! -e "$tmpdir/netifay.py.update.json" && $(cat "$tmpdir/netifay.py.update-result") == rolled_back ]]
echo 'Independent update recovery OK'
