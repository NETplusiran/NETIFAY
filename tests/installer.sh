#!/bin/bash
# Exercise only installer functions with a temporary destination and mocked services.
set -eu
bash -n install.sh
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
source <(sed -n '/^uninstall_panel() /,/^}/p; /^install_files() /,/^)/p; /^install_panel() /,/^}/p; /^install_and_start() /,/^}/p; /^toggle_https() /,/^}/p; /^toggle_external() /,/^}/p' install.sh)
APP_DIR="$tmpdir/app"
APP="$APP_DIR/netifay.py"
CONF="$tmpdir/config"
SHORTCUT="$tmpdir/netifay"
REPO=test
C= N= G= B= R= Y=
echo '{"hash":"test"}' > "$CONF"
fetch(){
    case "$1" in
      netifay.py) cp netifay.py "$2";;
      install.sh) [[ "$menu_available" == yes ]] && cp install.sh "$2";;
    esac
}
menu_available=no
if install_files; then exit 1; fi
[[ ! -e "$SHORTCUT" && ! -e "$APP" ]]
menu_available=yes
install_files
cmp netifay.py "$APP"
cmp install.sh "$APP_DIR/install.sh"
[[ -x "$SHORTCUT" ]]
# Inject a failure after the new menu was moved, then after both updates.
for failure in "$APP" "$SHORTCUT"; do
    echo old-panel > "$APP"
    echo old-menu > "$APP_DIR/install.sh"
    echo old-shortcut > "$SHORTCUT"
    mv(){ if [[ "$3" == "$failure" ]]; then return 1; fi; command mv "$@"; }
    if install_files; then exit 1; fi
    [[ $(cat "$APP") == old-panel ]]
    [[ $(cat "$APP_DIR/install.sh") == old-menu ]]
    [[ $(cat "$SHORTCUT") == old-shortcut ]]
    unset -f mv
done
UNIT="$tmpdir/panel.service"
CONF_DIR="$tmpdir"
RP_NGINX_DIR="$tmpdir/nginx"
export TMPDIR="$tmpdir"
echo fixture > "$UNIT"
systemctl(){ echo called >> "$tmpdir/systemctl"; return 1; }
conf_get(){ echo 8800; }
need_deps(){ :; }
migrate_old(){ :; }
write_unit(){ :; }
is_public(){ return 1; }
show_url(){ echo "unexpected success"; }
open_firewall(){ :; }
if (uninstall_panel <<<y); then exit 1; fi
[[ -s "$APP" && -s "$UNIT" && -s "$CONF" && -s "$SHORTCUT" ]]
rm -f "$tmpdir/systemctl"
python3(){ if [[ "$1" == -c ]]; then command python3 "$@"; else return 1; fi; }
if install_and_start > "$tmpdir/log"; then exit 1; fi
[[ ! -f "$tmpdir/systemctl" ]]
if toggle_external > "$tmpdir/log"; then exit 1; fi
[[ ! -s "$tmpdir/log" ]]
python3(){ return 0; }
if toggle_external > "$tmpdir/log"; then exit 1; fi
[[ ! -s "$tmpdir/log" ]]
sleep(){ :; }
if toggle_https > "$tmpdir/log"; then exit 1; fi
[[ ! -s "$tmpdir/log" ]]
systemctl(){ [[ "$1" != is-active ]]; }
if toggle_https > "$tmpdir/log"; then exit 1; fi
[[ ! -s "$tmpdir/log" ]]
systemctl(){ return 0; }
toggle_https > "$tmpdir/log"
grep -q "HTTPS is now OFF" "$tmpdir/log"
unset -f python3
python3(){
    if [[ "$1" == "$APP" ]]; then
        echo '{"hash":"changed"}' > "$CONF"
        return 0
    fi
    command python3 "$@"
}
write_unit(){ echo new-unit > "$UNIT"; }
journalctl(){ :; }
systemctl(){
    case "$1" in
      show) if [[ "$3" == ActiveState ]]; then echo active; else echo enabled; fi ;;
      restart)
        echo restart >> "$tmpdir/systemctl"
        if [[ "$failure" == restart && $(head -n1 "$APP") != old-panel ]]; then return 1; fi ;;
      is-active)
        if [[ "$failure" == health && $(head -n1 "$APP") != old-panel ]]; then return 1; fi ;;
    esac
    return 0
}
for failure in restart health; do
    rm -f "$tmpdir/systemctl"
    if install_panel > "$tmpdir/log"; then exit 1; fi
    [[ $(cat "$APP") == old-panel && $(cat "$SHORTCUT") == old-shortcut ]]
    [[ $(cat "$APP_DIR/install.sh") == old-menu && $(cat "$UNIT") == fixture ]]
    [[ $(cat "$CONF") == '{"hash":"test"}' ]]
    [[ $(wc -l < "$tmpdir/systemctl") == 2 ]]
done
failure=none
# Source the real local install function from a regular file, as in the ZIP.
mkdir "$tmpdir/package"
cp netifay.py install.sh "$tmpdir/package/"
sed -n '/^install_files() /,/^)/p' install.sh > "$tmpdir/package/local.sh"
source "$tmpdir/package/local.sh"
NETIFAY_LOCAL=1 install_panel > "$tmpdir/log"
cmp netifay.py "$APP"
cmp install.sh "$APP_DIR/install.sh"
[[ $(cat "$UNIT") == new-unit ]]
echo "Installer OK: staging, restoration after startup failures, HTTPS, stop, config and successful upgrade"
# Uninstall must restore both independent flags on a failed manager reload.
systemctl(){
    case "$1" in
      show) if [[ "$3" == ActiveState ]]; then cat "$tmpdir/active"; else cat "$tmpdir/enabled"; fi;;
      disable) echo disabled > "$tmpdir/enabled"; echo inactive > "$tmpdir/active";;
      enable) echo enabled > "$tmpdir/enabled";;
      start) echo active > "$tmpdir/active";;
      daemon-reload) [[ -f "$UNIT" ]];;
      *) return 1;;
    esac
}
for boot in enabled disabled; do
    for runtime in active inactive; do
        echo "$runtime" > "$tmpdir/active"
        echo "$boot" > "$tmpdir/enabled"
        if (uninstall_panel <<<y); then exit 1; fi
        [[ $(cat "$tmpdir/active") == "$runtime" && $(cat "$tmpdir/enabled") == "$boot" ]]
        [[ $(cat "$UNIT") == new-unit && -s "$APP" && -s "$CONF" ]]
    done
done
echo "Uninstall OK: unit restored in all four service states"
# Fail after daemon reload and then halfway through the very last deletion.
for phase in config app; do
    echo active > "$tmpdir/active"
    echo enabled > "$tmpdir/enabled"
    echo cert > "$CONF_DIR/panel.crt"
    echo key > "$CONF_DIR/panel.key"
    cp "$CONF" "$tmpdir/expected"
    rm(){
        if [[ "$phase" == config && "${2:-}" == "$CONF" ]]; then return 1; fi
        if [[ "$phase" == app && "${2:-}" == "$APP_DIR" ]]; then
            command rm -rf "$APP_DIR"; return 1
        fi
        command rm "$@"
    }
    if (uninstall_panel <<<y); then exit 1; fi
    unset -f rm
    cmp "$CONF" "$tmpdir/expected"
    cmp "$APP" netifay.py
    [[ $(cat "$tmpdir/active") == active && $(cat "$tmpdir/enabled") == enabled ]]
    [[ -s "$UNIT" && -s "$SHORTCUT" && -s "$CONF_DIR/panel.key" && -s "$CONF_DIR/panel.crt" ]]
done
echo "Late uninstall failures OK"
# Restore the settings, certificate, key and nginx file if the new service fails.
mkdir -p "$RP_NGINX_DIR"
echo 'old-nginx' > "$RP_NGINX_DIR/netifay-panel.conf"
nginx(){ return 0; }
python3(){
    echo changed > "$CONF"
    echo changed > "$CONF_DIR/panel.key"
    rm -f "$RP_NGINX_DIR/netifay-panel.conf"
}
systemctl(){
    if [[ "$1" == restart ]]; then echo restart >> "$tmpdir/retries"; fi
    [[ "$1" != is-active || $(cat "$CONF") != changed ]]
}
if toggle_https; then exit 1; fi
cmp "$CONF" "$tmpdir/expected"
[[ $(cat "$CONF_DIR/panel.key") == key && $(cat "$RP_NGINX_DIR/netifay-panel.conf") == old-nginx ]]
[[ $(wc -l < "$tmpdir/retries") == 2 ]]
echo "HTTPS restart rollback OK"
