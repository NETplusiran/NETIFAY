#!/bin/bash
# =====================================================================
#  NETIFAY - tunnel management panel
#  Install / update:
#    bash <(curl -fsSL https://raw.githubusercontent.com/NETplusiran/NETIFAY/main/install.sh)
#  After install, open this menu any time with:  netifay
# =====================================================================

REPO="NETplusiran/NETIFAY"     # <-- your GitHub user/repo
BRANCH="main"

APP_DIR="/opt/netifay"
APP="${APP_DIR}/netifay.py"
CONF_DIR="/etc/netifay"
CONF="${CONF_DIR}/config.json"
UNIT="/etc/systemd/system/netifay.service"
SHORTCUT="/usr/local/bin/netifay"
G="\033[32m"; R="\033[31m"; Y="\033[33m"; C="\033[36m"; B="\033[1m"; N="\033[0m"

if [[ $EUID -ne 0 ]]; then echo "Run as root (sudo -i)"; exit 1; fi

banner() {
    echo -e "${C}${B}"
    echo "  _   _ _____ _____ ___ _____ _____   __"
    echo " | \\ | | ____|_   _|_ _|  ___/ \\ \\ / /"
    echo " |  \\| |  _|   | |  | || |_ / _ \\ V / "
    echo " | |\\  | |___  | |  | ||  _/ ___ \\| |  "
    echo " |_| \\_|_____| |_| |___|_|/_/   \\_\\_|  "
    echo -e "${N}        Tunnel management panel"
    echo -e "        ${Y}github.com/${REPO}${N}"
    echo
}

fetch() {   # fetch <path-in-repo> <dest>
    local p="$1" d="$2"
    curl -fsSL --connect-timeout 15 "https://raw.githubusercontent.com/${REPO}/${BRANCH}/${p}" -o "$d" 2>/dev/null && return 0
    curl -fsSL --connect-timeout 15 "https://github.com/${REPO}/raw/${BRANCH}/${p}" -o "$d" 2>/dev/null && return 0
    return 1
}

need_deps() {
    local pkgs=()
    command -v python3 >/dev/null 2>&1 || pkgs+=(python3)
    command -v curl    >/dev/null 2>&1 || pkgs+=(curl)
    command -v dig     >/dev/null 2>&1 || pkgs+=(dnsutils)
    command -v crontab >/dev/null 2>&1 || pkgs+=(cron)
    command -v openssl >/dev/null 2>&1 || pkgs+=(openssl)
    command -v ip      >/dev/null 2>&1 || pkgs+=(iproute2)
    command -v iptables >/dev/null 2>&1 || pkgs+=(iptables)
    if ((${#pkgs[@]})); then
        echo -e "${Y}Installing: ${pkgs[*]}${N}"
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null || return 1
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}" >/dev/null || return 1
        else
            echo -e "${R}Please install manually: ${pkgs[*]}${N}"; return 1
        fi
    fi
    command -v python3 >/dev/null 2>&1 || { echo -e "${R}python3 is required${N}"; exit 1; }
    systemctl enable --now cron || return 1
}

server_ip() { ip route get 8.8.8.8 2>/dev/null | grep -oP 'src \K[0-9.]+' | head -n1; }

conf_get() {
    python3 -c "import json;c=json.load(open('$CONF'));v=c.get('$1');print(v if v is not None else '$2')" 2>/dev/null || echo "$2"
}

is_public() { [[ "$(conf_get listen 0.0.0.0)" != "127.0.0.1" ]]; }

open_firewall() {
    local port="$1"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${port}/tcp" >/dev/null && echo -e "${G}ufw: port ${port}/tcp opened${N}"
    fi
}

show_url() {
    local port base ip scheme="http"
    port=$(conf_get port 8800); base=$(conf_get base ""); ip=$(server_ip)
    [[ -n "$base" ]] && base="${base}/"
    [[ -n "$(conf_get cert '')" ]] && scheme="https"
    echo
    echo -e "${G}${B}Panel URL:${N}  ${scheme}://${ip:-SERVER_IP}:${port}/${base}"
    [[ "$scheme" == "http" ]] && echo -e "${Y}Tip: turn on HTTPS (option 8) so your password is encrypted.${N}"
    return 0
}

# ---- migrate an old "rathole-panel" install (same author, previous name)
migrate_old() {
    if [[ -f /etc/rathole-panel/config.json && ! -f "$CONF" ]]; then
        echo -e "${C}Migrating previous rathole-panel install to NETIFAY...${N}"
        mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR" || return 1
        cp -a /etc/rathole-panel/. "$CONF_DIR/" || return 1
        python3 - "$CONF" <<'PY' || return 1
import json, sys
p = sys.argv[1]
c = json.load(open(p))
for k in ("cert", "key"):
    if c.get(k):
        c[k] = c[k].replace("/etc/rathole-panel/", "/etc/netifay/")
json.dump(c, open(p, "w"), indent=2)
PY
        chmod 600 "$CONF" || return 1
    fi
    if systemctl list-unit-files 2>/dev/null | grep -q '^rathole-panel.service'; then
        systemctl disable --now rathole-panel.service || return 1
        rm -f /etc/systemd/system/rathole-panel.service
        systemctl daemon-reload || return 1
    fi
    rm -rf /opt/rathole-panel /usr/local/bin/rathole-panel
    if [[ -d /root/rathole-backups && ! -d /root/netifay-backups ]]; then
        mv /root/rathole-backups /root/netifay-backups
    fi
}

write_unit() {
    cat > "$UNIT" <<EOF || return 1
[Unit]
Description=NETIFAY tunnel panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 ${APP}
Restart=always
RestartSec=3
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

install_files() (
    set -u
    local tmp here
    mkdir -p "$APP_DIR" && chmod 700 "$APP_DIR" || return 1
    tmp=$(mktemp -d "$APP_DIR/.stage.XXXXXX") || return 1
    trap 'rm -rf "$tmp"' EXIT
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return 1
    if [[ "${NETIFAY_LOCAL:-0}" == 1 ]]; then
        cp "$here/netifay.py" "$tmp/netifay.py" && cp "$here/install.sh" "$tmp/install.sh" || return 1
    else
        echo "Downloading NETIFAY from github.com/${REPO} ..."
        if ! fetch netifay.py "$tmp/netifay.py"; then
            echo "Download failed. Checking local copy."
            cp "$here/netifay.py" "$tmp/netifay.py" || return 1
        fi
        if ! fetch install.sh "$tmp/install.sh"; then
            if [[ -f "${BASH_SOURCE[0]}" ]]; then
                cp "${BASH_SOURCE[0]}" "$tmp/install.sh" || return 1
            elif [[ -s "$APP_DIR/install.sh" ]]; then
                cp "$APP_DIR/install.sh" "$tmp/install.sh" || return 1
            else
                echo "Menu download failed. Existing installation unchanged." >&2
                return 1
            fi
        fi
    fi
    [[ -s "$tmp/install.sh" && -s "$tmp/netifay.py" ]] || return 1
    bash -n "$tmp/install.sh" && python3 -m py_compile "$tmp/netifay.py" || return 1
    chmod 700 "$tmp/netifay.py" "$tmp/install.sh" || return 1
    printf '#!/bin/bash\nexec bash "%s" "$@"\n' "$APP_DIR/install.sh" > "$tmp/shortcut" || return 1
    chmod 755 "$tmp/shortcut" || return 1
    local -a targets=("$APP_DIR/install.sh" "$APP" "$SHORTCUT")
    local -a staged=("$tmp/install.sh" "$tmp/netifay.py" "$tmp/shortcut")
    local i j
    for i in 0 1 2; do
        if [[ -e "${targets[i]}" || -L "${targets[i]}" ]]; then
            [[ -f "${targets[i]}" ]] || return 1
            cp -a "${targets[i]}" "$tmp/previous-$i" || return 1
        fi
    done
    for i in 0 1 2; do
        if ! mv -f "${staged[i]}" "${targets[i]}"; then
            for ((j=i; j>=0; j--)); do
                if [[ -e "$tmp/previous-$j" || -L "$tmp/previous-$j" ]]; then
                    cp -a --remove-destination "$tmp/previous-$j" "${targets[j]}" || {
                        trap - EXIT
                        echo "Rollback incomplete. Previous files are in $tmp" >&2
                        return 1
                    }
                else
                    rm -f "${targets[j]}" || return 1
                fi
            done
            return 1
        fi
    done
)

configure_new() {
    local def_port def_base user pass pass2 port base
    def_port=$(( (RANDOM % 20000) + 20000 ))
    def_base=$(tr -dc 'a-z0-9' </dev/urandom | head -c 10)
    read -p "Panel port [${def_port}]: " port; port=${port:-$def_port}
    read -p "Secret path (empty = none) [${def_base}]: " base; base=${base:-$def_base}
    read -p "Username [admin]: " user; user=${user:-admin}
    while true; do
        read -s -p "Password (min 8 chars): " pass || return 1; echo
        read -s -p "Repeat password: " pass2 || return 1; echo
        [[ "$pass" == "$pass2" && ${#pass} -ge 8 ]] && break
        echo -e "${R}Passwords do not match or too short.${N}"
    done
    RP_USER="$user" RP_PASS="$pass" RP_PORT="$port" RP_BASE="$base" \
        RATHOLE_PANEL_CONF="$CONF" python3 "$APP" --setup || return 1
}

install_panel() {
    if [[ -e "$CONF" ]]; then
        python3 -c 'import json,sys; sys.exit(0 if isinstance(json.load(open(sys.argv[1])),dict) else 1)' "$CONF" || {
            echo "Cannot read existing panel settings. Installation stopped." >&2
            return 1
        }
    fi
    need_deps || return 1
    if [[ ! -f "$APP" ]]; then
        install_files || return 1
        install_and_start
        return $?
    fi
    # Keep the complete previous installation until the replacement is running.
    local saved i enabled=disabled active=inactive failed=0
    local -a paths=("$APP" "$APP_DIR/install.sh" "$SHORTCUT" "$UNIT" "$CONF")
    if [[ -f "$UNIT" ]]; then
        enabled=$(systemctl show -p UnitFileState --value netifay.service) || return 1
        active=$(systemctl show -p ActiveState --value netifay.service) || return 1
        [[ "$enabled" == enabled || "$enabled" == disabled ]] || return 1
        [[ "$active" == active || "$active" == inactive || "$active" == failed ]] || return 1
    fi
    saved=$(mktemp -d) || return 1
    for i in "${!paths[@]}"; do
        if [[ -e "${paths[i]}" || -L "${paths[i]}" ]]; then
            cp -a "${paths[i]}" "$saved/$i" || { rm -rf "$saved"; return 1; }
        fi
    done
    if ! install_files; then
        # The staging step already rolls back its own replacements.
        rm -rf "$saved"
        return 1
    fi
    if install_and_start; then
        rm -rf "$saved"
        return 0
    fi
    echo "Update failed. Restoring previous installation." >&2
    if [[ "$enabled" == disabled && -f "$UNIT" ]]; then
        systemctl disable netifay.service || failed=1
    fi
    if [[ "$active" != active && -f "$UNIT" ]]; then
        systemctl stop netifay.service || failed=1
    fi
    for i in "${!paths[@]}"; do
        if [[ -e "$saved/$i" || -L "$saved/$i" ]]; then
            cp -a --remove-destination "$saved/$i" "${paths[i]}" || failed=1
        else
            rm -f "${paths[i]}" || failed=1
        fi
    done
    systemctl daemon-reload || failed=1
    if [[ "$enabled" == enabled ]]; then systemctl enable netifay.service || failed=1; fi
    if [[ "$active" == active ]]; then
        systemctl restart netifay.service && systemctl is-active --quiet netifay.service || failed=1
    fi
    if ((failed)); then
        echo "Recovery incomplete. Previous files retained in $saved" >&2
    else
        rm -rf "$saved"
    fi
    return 1
}

install_and_start() {
    migrate_old || return 1
    if [[ -f "$CONF" ]] && grep -q '"hash"' "$CONF"; then
        echo -e "${C}Existing settings found - updating (users, port and tunnels kept).${N}"
    else
        configure_new || return 1
    fi
    python3 "$APP" --repo "$REPO" >/dev/null || return 1
    write_unit || return 1
    systemctl enable netifay.service || return 1
    systemctl restart netifay.service || return 1
    sleep 1.5
    if systemctl is-active --quiet netifay.service; then
        echo -e "${G}${B}NETIFAY is running.${N}"
        if is_public; then open_firewall "$(conf_get port 8800)"; show_url
        else echo -e "${Y}Web access from outside is OFF (local only). Use option 7 to turn it on.${N}"; fi
        echo -e "Open this menu any time with: ${C}netifay${N}"
    else
        echo -e "${R}Panel failed to start:${N}"
        journalctl -u netifay.service -n 20 --no-pager
        return 1
    fi
}

reset_password() {
    [[ -f "$APP" ]] || { echo -e "${R}Not installed${N}"; return; }
    local user pass
    read -p "Username [admin]: " user; user=${user:-admin}
    read -s -p "New password (min 8 chars): " pass; echo
    RP_USER="$user" RP_PASS="$pass" python3 "$APP" --setup && \
        systemctl restart netifay.service && echo -e "${G}Password changed.${N}"
}

toggle_external() {
    [[ -f "$CONF" ]] || { echo -e "${R}Not installed${N}"; return; }
    local port; port=$(conf_get port 8800)
    if is_public; then
        python3 "$APP" --listen local >/dev/null || return 1
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw delete allow "${port}/tcp" >/dev/null 2>&1
        fi
        systemctl restart netifay.service && systemctl is-active --quiet netifay.service || return 1
        echo -e "${G}Web access from outside is now OFF.${N} Panel listens on 127.0.0.1:${port} only; tunnels are not affected."
        echo -e "To use it anyway, on YOUR computer run:  ${C}ssh -L ${port}:127.0.0.1:${port} root@$(server_ip)${N}"
    else
        python3 "$APP" --listen public >/dev/null || return 1
        open_firewall "$port"
        systemctl restart netifay.service && systemctl is-active --quiet netifay.service || return 1
        echo -e "${G}Web access from outside is now ON.${N}"; show_url
    fi
}

toggle_https() {
    [[ -f "$CONF" ]] || { echo -e "${R}Not installed${N}"; return 1; }
    local mode=on
    if [[ -n "$(conf_get cert '')" ]]; then mode=off; fi
    local saved i failed=0 reload=0
    local -a paths=("$CONF" "$CONF_DIR/panel.crt" "$CONF_DIR/panel.key"
                    "${RP_NGINX_DIR:-/etc/nginx/conf.d}/netifay-panel.conf")
    saved=$(mktemp -d) || return 1
    for i in "${!paths[@]}"; do
        if [[ -e "${paths[i]}" ]]; then
            cp -a "${paths[i]}" "$saved/$i" || { rm -rf "$saved"; return 1; }
        fi
    done
    if ! RATHOLE_PANEL_CONF="$CONF" python3 "$APP" --https "$mode" ||
       ! systemctl restart netifay.service || ! sleep 1.5 ||
       ! systemctl is-active --quiet netifay.service; then
        for i in "${!paths[@]}"; do
            if [[ -e "$saved/$i" ]]; then
                if ! cmp -s "$saved/$i" "${paths[i]}"; then
                    cp -a --remove-destination "$saved/$i" "${paths[i]}" || failed=1
                    if [[ "$i" == 3 ]]; then reload=1; fi
                fi
            elif [[ "$i" != 3 ]]; then
                rm -f "${paths[i]}" || failed=1
            fi
        done
        if ((reload)); then
            nginx -t && systemctl reload nginx || failed=1
        fi
        systemctl restart netifay.service && sleep 1.5 && systemctl is-active --quiet netifay.service || failed=1
        if ((failed)); then
            echo "HTTPS recovery incomplete. Previous files retained in $saved" >&2
        else
            rm -rf "$saved"
            echo "HTTPS change failed. Previous configuration restored." >&2
        fi
        return 1
    fi
    rm -rf "$saved"
    if [[ "$mode" == off ]]; then
        echo -e "${Y}HTTPS is now OFF.${N}"
    else
        echo -e "${G}HTTPS is now ON${N} (self-signed certificate)."
    fi
    show_url
}

uninstall_panel() {
    read -p "Remove the NETIFAY panel? Tunnels, clients and SSL sites keep running. (y/n): " a
    [[ "$a" == [yY] ]] || return 0
    local saved enabled active state failed=0
    enabled=$(systemctl show -p UnitFileState --value netifay.service) || return 1
    active=$(systemctl show -p ActiveState --value netifay.service) || return 1
    [[ "$enabled" == enabled || "$enabled" == disabled ]] || return 1
    [[ "$active" == active || "$active" == inactive || "$active" == failed ]] || return 1
    local i
    local -a paths=("$UNIT" "$CONF" "$CONF_DIR/panel.crt" "$CONF_DIR/panel.key" "$SHORTCUT" "$APP_DIR")
    saved=$(mktemp -d) || return 1
    for i in "${!paths[@]}"; do
        if [[ -e "${paths[i]}" || -L "${paths[i]}" ]]; then
            cp -a "${paths[i]}" "$saved/$i" || { rm -rf "$saved"; return 1; }
        fi
    done
    [[ -f "$saved/0" ]] || { rm -rf "$saved"; return 1; }
    # Keep the complete snapshot until the final removal has succeeded.
    if ! systemctl disable --now netifay.service ||
       ! state=$(systemctl show -p ActiveState --value netifay.service) ||
       [[ "$state" != inactive && "$state" != failed ]] ||
       ! rm -f "$UNIT" || ! systemctl daemon-reload ||
       ! rm -f "$CONF" "$CONF_DIR/panel.crt" "$CONF_DIR/panel.key" ||
       ! rm -rf "$APP_DIR" "$SHORTCUT"; then
        echo "Panel removal failed. Restoring service." >&2
        for i in "${!paths[@]}"; do
            if [[ -d "$saved/$i" && ! -L "$saved/$i" ]]; then
                mkdir -p "${paths[i]}" && cp -a "$saved/$i/." "${paths[i]}/" || failed=1
            elif [[ -e "$saved/$i" || -L "$saved/$i" ]]; then
                if [[ ! -e "${paths[i]}" && ! -L "${paths[i]}" ]]; then
                    cp -a "$saved/$i" "${paths[i]}" || failed=1
                fi
            fi
        done
        systemctl daemon-reload || failed=1
        if [[ "$enabled" == enabled ]]; then systemctl enable netifay.service || failed=1; fi
        if [[ "$active" == active ]]; then systemctl start netifay.service || failed=1; fi
        [[ $(systemctl show -p UnitFileState --value netifay.service) == "$enabled" ]] || failed=1
        state=$(systemctl show -p ActiveState --value netifay.service) || failed=1
        if [[ "$active" == active ]]; then
            [[ "$state" == active ]] || failed=1
        else
            [[ "$state" == inactive || "$state" == failed ]] || failed=1
        fi
        if ((failed)); then
            echo "Recovery incomplete. Previous files retained in $saved" >&2
        else
            rm -rf "$saved"
        fi
        return 1
    fi
    rm -rf "$saved"
    echo -e "${G}NETIFAY panel removed. Your tunnels, clients and SSL sites keep running.${N}"
    exit 0
}

menu() {
    while true; do
        clear; banner
        if systemctl is-active --quiet netifay.service 2>/dev/null; then
            echo -e " Panel: ${G}running${N}  ($(python3 "$APP" --version 2>/dev/null || echo installed))"
        elif [[ -f "$APP" ]]; then echo -e " Panel: ${R}stopped${N}"
        else echo -e " Panel: ${Y}not installed${N}"; fi
        if [[ -f "$CONF" ]]; then
            is_public && echo -e " Web access from outside: ${Y}ON${N}" || echo -e " Web access from outside: ${G}OFF${N}"
            [[ -n "$(conf_get cert '')" ]] && echo -e " HTTPS: ${G}ON${N}" || echo -e " HTTPS: ${R}OFF${N}"
        fi
        echo
        echo " 1) Install / Update from GitHub"
        echo " 2) Show panel URL"
        echo " 3) Reset username / password"
        echo " 4) Restart panel"
        echo " 5) Panel logs"
        echo " 6) Uninstall panel"
        echo " 7) Web access from outside ON/OFF"
        echo " 8) HTTPS ON/OFF"
        echo " 0) Exit"
        echo
        read -p " Choice: " c || return 0
        case "$c" in
            1) install_panel || echo "Installation or update failed." >&2 ;;
            2) [[ -f "$CONF" ]] && show_url || echo "Not installed" ;;
            3) reset_password ;;
            4) systemctl restart netifay.service && echo -e "${G}Restarted${N}" ;;
            5) journalctl -u netifay.service -n 40 --no-pager ;;
            6) uninstall_panel || echo "Uninstall did not finish." >&2 ;;
            7) toggle_external || echo "Could not verify access change." >&2 ;;
            8) toggle_https || echo "HTTPS change could not be verified." >&2 ;;
            0) exit 0 ;;
            *) echo "Invalid" ;;
        esac
        echo; read -p " Press Enter to continue..." _
    done
}

# First run (not installed yet): install straight away, then show the menu.
if [[ ! -f "$APP" ]]; then
    banner
    install_panel || { echo "Installation failed." >&2; exit 1; }
    echo; read -p " Press Enter to open the menu..." _
fi
menu
