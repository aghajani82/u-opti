#!/usr/bin/env bash

# U-OPTI - 3x-UI Docker Nginx / SSL Integration
# v0.13.0
#
# This module configures public HTTPS access for a Sanaei 3x-UI Docker
# instance managed by docker-3xui.sh.
#
# Sanaei uses the configured hostname for Nginx and HTTPS certificates.
# Custom Domain and explicit repair of U-OPTI sites can add www / non-www names.

DOCKER_3XUI_NGINX_CONTAINER="3xui"
DOCKER_3XUI_NGINX_DIR="/opt/3x-ui"
DOCKER_3XUI_NGINX_COMPAT_ENV="$DOCKER_3XUI_NGINX_DIR/compat.env"

DOCKER_3XUI_NGINX_SITES_AVAILABLE="/etc/nginx/sites-available"
DOCKER_3XUI_NGINX_SITES_ENABLED="/etc/nginx/sites-enabled"

DOCKER_3XUI_NGINX_ACME_ROOT="/var/www/u-opti-acme"
DOCKER_3XUI_NGINX_DEFAULT_ROOT="${DOCKER_3XUI_NGINX_DEFAULT_ROOT:-/var/www/u-opti-default}"
DOCKER_3XUI_NGINX_ACME_CONF_DIR="/etc/nginx/conf.d"
DOCKER_3XUI_NGINX_SHARED_BACKUP_ROOT="${DOCKER_3XUI_NGINX_SHARED_BACKUP_ROOT:-/root/u-opti-backups}"

DOCKER_3XUI_NGINX_CERTBOT_BIN=""
DOCKER_3XUI_NGINX_DOMAIN=""
DOCKER_3XUI_NGINX_PANEL_PORT=""
DOCKER_3XUI_NGINX_SUB_PORT=""
DOCKER_3XUI_NGINX_METRICS_PORT=""
DOCKER_3XUI_NGINX_WEB_BASE_PATH="/"

DOCKER_3XUI_NGINX_MARKER="# U-OPTI-MANAGED-3XUI-NGINX"
DOCKER_3XUI_NGINX_CUSTOM_MARKER="# U-OPTI-MANAGED-CUSTOM-NGINX"

DOCKER_3XUI_NGINX_AUTO_MODE=0

# Result of the most recent repair operation: repaired / skipped.
DOCKER_3XUI_NGINX_REPAIR_STATUS="skipped"

DOCKER_3XUI_CUSTOM_DOMAIN=""
DOCKER_3XUI_CUSTOM_MODE=""
DOCKER_3XUI_CUSTOM_TARGET_PORT=""
DOCKER_3XUI_CUSTOM_SUB_PORT=""
DOCKER_3XUI_CUSTOM_WEB_BASE_PATH="/"
DOCKER_3XUI_CUSTOM_PROXY_PATH="/app/"


# ---------------------------------------------------------------------------
# Server name alias builder
# ---------------------------------------------------------------------------
# Given a domain entered by the user, produce the list of server_name
# values that Nginx should answer to, and that Certbot should request
# a certificate for.
#
# Rules:
#   apex.example.com   -> "apex.example.com www.apex.example.com"
#   www.example.com    -> "www.example.com example.com"
#   sub.example.com    -> "sub.example.com" (no www alias)
#   example.co.uk      -> "example.co.uk"   (treated as subdomain-like)
# ---------------------------------------------------------------------------
docker_3xui_nginx_build_server_names() {
    local domain="${1:-}"

    if [[ -z "$domain" ]]; then
        printf '\n'
        return 0
    fi

    case "$domain" in
        www.*)
            # www.example.com -> www.example.com example.com
            printf '%s %s\n' "$domain" "${domain#www.}"
            ;;
        *.*.*)
            # Contains three or more labels. Treated as a subdomain
            # (or a two-part public suffix like example.co.uk).
            # No automatic www alias is added.
            printf '%s\n' "$domain"
            ;;
        *.*)
            # Simple apex domain (example.com).
            printf '%s www.%s\n' "$domain" "$domain"
            ;;
        *)
            # Single label. Return as-is.
            printf '%s\n' "$domain"
            ;;
    esac
}


docker_3xui_nginx_pause() {
    echo
    printf '%s\n' "Press Enter to return..."
    read -r _
}


docker_3xui_nginx_valid_domain() {
    [[ "$1" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]
}


docker_3xui_nginx_get_certbot() {
    if command -v certbot >/dev/null 2>&1; then
        DOCKER_3XUI_NGINX_CERTBOT_BIN="$(command -v certbot)"
        return 0
    fi

    DOCKER_3XUI_NGINX_CERTBOT_BIN=""
    return 1
}


# Render the HTTP/2 syntax supported by the installed Nginx version.
# The standalone "http2 on" directive was added in Nginx 1.25.1; older
# releases (including Ubuntu 24.04's 1.24.x package) require the listen
# parameter. Unknown versions use the backwards-compatible listen syntax.
docker_3xui_nginx_http2_directives_for_version() {
    local version="${1:-}"
    local major="" minor="" patch=""

    if [[ "$version" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        patch="${BASH_REMATCH[3]}"
    else
        version=""
    fi

    if [[ -n "$version" ]] &&
       (( major > 1 || (major == 1 && (minor > 25 || (minor == 25 && patch >= 1)) ) )); then
        printf '%s\n' \
            '    listen 443 ssl;' \
            '    listen [::]:443 ssl;' \
            '    http2 on;'
    else
        printf '%s\n' \
            '    listen 443 ssl http2;' \
            '    listen [::]:443 ssl http2;'
    fi
}

docker_3xui_nginx_http2_directives() {
    local version=""

    if command -v nginx >/dev/null 2>&1; then
        version="$(
            nginx -v 2>&1 |
                sed -nE 's#.*(nginx|openresty)/([0-9]+\.[0-9]+\.[0-9]+).*#\2#p'
        )"
    fi

    docker_3xui_nginx_http2_directives_for_version "$version"
}

# Ensure the central FakeSite document root is usable on a fresh host.
# Preserve any existing user-installed site; the minimal page is only a
# fallback until the operator installs a FakeSite template.
docker_3xui_nginx_ensure_default_site() {
    local default_root="${1:-$DOCKER_3XUI_NGINX_DEFAULT_ROOT}"
    local index_path="$default_root/index.html"
    local temp_path=""

    if [[ ! -d "$default_root" ]]; then
        install -d -m 0755 "$default_root" || {
            echo "ERROR: Failed to create the U-OPTI default website root:"
            echo "$default_root"
            return 1
        }
    fi

    if [[ -e "$index_path" || -L "$index_path" ]]; then
        if [[ ! -f "$index_path" ]]; then
            echo "ERROR: Existing default website index is not a regular file:"
            echo "$index_path"
            return 1
        fi
        return 0
    fi

    temp_path="$(mktemp "$default_root/.index.html.u-opti.XXXXXX")" || return 1
    if ! cat > "$temp_path" <<'EOF_HTML'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Welcome</title>
</head>
<body>
</body>
</html>
EOF_HTML
    then
        rm -f "$temp_path"
        return 1
    fi

    chmod 0644 "$temp_path" || {
        rm -f "$temp_path"
        return 1
    }

    if [[ -e "$index_path" || -L "$index_path" ]]; then
        rm -f "$temp_path"
        [[ -f "$index_path" ]] || {
            echo "ERROR: Default website index appeared but is not a regular file."
            return 1
        }
        return 0
    fi

    mv "$temp_path" "$index_path" || {
        rm -f "$temp_path"
        return 1
    }
}

docker_3xui_nginx_load_compat() {
    local domain=""
    local panel_port=""
    local sub_port=""
    local metrics_port=""
    local web_base_path="/"
    local compat_env="${DOCKER_3XUI_COMPAT_ENV:-${DOCKER_3XUI_NGINX_COMPAT_ENV:-}}"

    if [[ -z "$compat_env" ]]; then
        compat_env="/opt/3x-ui/compat.env"
    fi

    if [[ ! -f "$compat_env" ]]; then
        echo "Error: 3x-UI compatibility state was not found:"
        echo "$compat_env"
        echo
        echo "Install Sanaei 3x-UI through U-OPTI first."
        return 1
    fi

    DOCKER_3XUI_NGINX_COMPAT_ENV="$compat_env"

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_NGINX_COMPAT_ENV"

    domain="${DOMAIN:-}"
    panel_port="${PANEL_PORT:-2053}"
    sub_port="${SUBSCRIPTION_PORT:-}"
    metrics_port="${METRICS_PORT:-}"
    web_base_path="${WEB_BASE_PATH:-/}"

    if ! docker_3xui_nginx_valid_domain "$domain"; then
        echo "Error: Invalid or missing domain in compatibility state."
        return 1
    fi

    if [[ ! "$panel_port" =~ ^[0-9]+$ ]] ||
       (( panel_port < 1 || panel_port > 65535 )); then
        echo "Error: Invalid panel port in compatibility state: $panel_port"
        return 1
    fi

    if [[ -z "$sub_port" || ! "$sub_port" =~ ^[0-9]+$ ]] ||
       (( sub_port < 1 || sub_port > 65535 )); then
        echo "Error: Invalid subscription port in compatibility state: ${sub_port:-missing}"
        return 1
    fi

    if [ "$web_base_path" = "/" ]; then
        echo "Error: Web Base Path '/' is incompatible with the central FakeSite."
        echo "A dedicated Web Base Path is required."
        return 1
    fi

    if [[ ! "$web_base_path" =~ ^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*/$ ]]; then
        echo "Error: Invalid Web Base Path in compatibility state: $web_base_path"
        return 1
    fi

    DOCKER_3XUI_NGINX_DOMAIN="$domain"
    DOCKER_3XUI_NGINX_PANEL_PORT="$panel_port"
    DOCKER_3XUI_NGINX_SUB_PORT="$sub_port"
    DOCKER_3XUI_NGINX_METRICS_PORT="$metrics_port"
    DOCKER_3XUI_NGINX_WEB_BASE_PATH="$web_base_path"

    return 0
}


docker_3xui_nginx_check_prerequisites() {
    if [[ "$EUID" -ne 0 ]]; then
        echo "Error: Root privileges are required."
        return 1
    fi

    if ! command -v systemctl >/dev/null 2>&1; then
        echo "Error: systemd/systemctl is required."
        return 1
    fi

    return 0
}


docker_3xui_nginx_install_packages() {
    local missing_packages=()

    command -v nginx >/dev/null 2>&1 || missing_packages+=("nginx")
    command -v certbot >/dev/null 2>&1 || missing_packages+=("certbot")
    command -v curl >/dev/null 2>&1 || missing_packages+=("curl")
    command -v openssl >/dev/null 2>&1 || missing_packages+=("openssl")

    if [[ "${#missing_packages[@]}" -eq 0 ]]; then
        DOCKER_3XUI_NGINX_CERTBOT_BIN="$(command -v certbot)"
        return 0
    fi

    echo "Installing required packages..."
    echo
    echo "Missing: ${missing_packages[*]}"
    echo

    if ! apt update; then
        echo "Error: Failed to update APT package lists."
        return 1
    fi

    if ! apt install -y "${missing_packages[@]}"; then
        echo "Error: Failed to install required packages."
        return 1
    fi

    if ! docker_3xui_nginx_get_certbot; then
        echo "Error: Certbot installation could not be verified."
        return 1
    fi

    if ! command -v nginx >/dev/null 2>&1; then
        echo "Error: Nginx is required but was not found."
        return 1
    fi

    if ! command -v curl >/dev/null 2>&1; then
        echo "Error: curl is required but was not found."
        return 1
    fi

    if ! command -v openssl >/dev/null 2>&1; then
        echo "Error: openssl is required but was not found."
        return 1
    fi

    return 0
}


docker_3xui_nginx_ensure_service() {
    if ! systemctl enable --now nginx >/dev/null 2>&1; then
        echo "Error: Failed to start/enable Nginx."
        return 1
    fi

    if ! systemctl is-active --quiet nginx; then
        echo "Error: Nginx is not running."
        return 1
    fi

    return 0
}


docker_3xui_nginx_acme_conf_path() {
    echo "$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-3xui-acme-${DOCKER_3XUI_NGINX_DOMAIN}.conf"
}


docker_3xui_nginx_site_path() {
    echo "$DOCKER_3XUI_NGINX_SITES_AVAILABLE/3xui-${DOCKER_3XUI_NGINX_DOMAIN}"
}


docker_3xui_nginx_enable_site() {
    local site_path="$1"
    local site_name

    site_name="$(basename "$site_path")"

    mkdir -p "$DOCKER_3XUI_NGINX_SITES_ENABLED" || return 1

    ln -sfn \
        "$site_path" \
        "$DOCKER_3XUI_NGINX_SITES_ENABLED/$site_name" || return 1

    return 0
}


docker_3xui_nginx_site_is_managed() {
    local site_path="$1"

    [[ -f "$site_path" ]] &&
        grep -Fq "$DOCKER_3XUI_NGINX_MARKER" "$site_path"
}



# Source-of-truth order: an already shared Sanaei vhost, then the
# existing U-OPTI Smite Foreign standalone vhost (enabled or disabled).
# Never import untrusted or non-U-OPTI locations.
docker_3xui_nginx_foreign_smite_source() {
    local existing_site standalone
    existing_site="$(docker_3xui_nginx_site_path)"
    standalone="$DOCKER_3XUI_NGINX_SITES_AVAILABLE/$DOCKER_3XUI_NGINX_DOMAIN"

    if [[ -f "$existing_site" ]] &&
       grep -Fq '# BEGIN U-OPTI SMITE FOREIGN CONTROL' "$existing_site"; then
        printf '%s\n' "$existing_site"
        return 0
    fi
    if [[ -f "$standalone" ]] &&
       grep -Fq '# Managed by U-OPTI - Smite Foreign HTTPS/443 gateway' "$standalone"; then
        printf '%s\n' "$standalone"
        return 0
    fi
    return 1
}

# The Sanaei generator remains authoritative for its own login,
# subscription and Xray locations; only the restricted Smite control
# location is carried into the newly generated shared HTTPS vhost.
docker_3xui_nginx_import_smite_control() {
    python3 - "$1" "$2" <<'PY_SMITE_MERGE'
from pathlib import Path
import re
import sys

generated, source = map(Path, sys.argv[1:])
new = generated.read_text()
old = source.read_text()

begin = '# BEGIN U-OPTI SMITE FOREIGN CONTROL'
end = '# END U-OPTI SMITE FOREIGN CONTROL'
if old.count(begin) != 1 or old.count(end) != 1:
    raise SystemExit('ERROR: Foreign gateway control markers missing or duplicated')
pattern = re.compile(
    r'(?ms)^[ \t]*# BEGIN U-OPTI SMITE FOREIGN CONTROL[^\n]*\n'
    r'.*?^[ \t]*# END U-OPTI SMITE FOREIGN CONTROL[^\n]*(?:\n|$)'
)
blocks = pattern.findall(old)
if len(blocks) != 1:
    raise SystemExit('ERROR: Cannot isolate one Foreign Smite control block')
block = blocks[0]

control = re.findall(
    r'(?m)^\s*location\s+\^~\s+(/smite-node/[A-Za-z0-9_-]+/)\s*\{',
    block,
)
if len(control) != 1:
    raise SystemExit('ERROR: Smite control route missing')
if not re.search(r'(?m)^\s*deny\s+all\s*;', block):
    raise SystemExit('ERROR: Smite control allowlist must deny all by default')
if not re.search(r'(?m)^\s*allow\s+(?:127\.0\.0\.1|::1)\s*;', block):
    raise SystemExit('ERROR: Smite control localhost allow missing')
if not re.search(r'(?m)^\s*proxy_pass\s+http://127\.0\.0\.1:8888/\s*;', block):
    raise SystemExit('ERROR: Smite control local upstream missing')

if begin in new or end in new or control[0] in new:
    raise SystemExit('ERROR: Generated Sanaei site already contains Smite control')
anchor = '    # Sanaei Panel'
if new.count(anchor) != 1:
    raise SystemExit('ERROR: Unexpected generated Sanaei Nginx layout')
updated = new.replace(anchor, '    ' + block.lstrip() + '\n' + anchor, 1)
generated.write_text(updated)
print('Imported protected Smite control path into Sanaei Nginx candidate')
PY_SMITE_MERGE
}

docker_3xui_nginx_existing_domain_conflict() {
    local site_path
    local output=""

    site_path="$(docker_3xui_nginx_site_path)"

    if [[ -f "$site_path" ]] &&
       ! docker_3xui_nginx_site_is_managed "$site_path"; then

        echo "Error: A non-U-OPTI Nginx site already exists:"
        echo "$site_path"
        echo
        echo "U-OPTI will not overwrite an existing configuration."
        return 1
    fi

    output="$(nginx -T 2>/dev/null || true)"

    # Smite Foreign is a verified U-OPTI-managed existing HTTPS owner.
    # The final Nginx writer must converge both services into one vhost.
    local foreign_smite_source=""
    foreign_smite_source="$(docker_3xui_nginx_foreign_smite_source || true)"
    if [[ -n "$foreign_smite_source" ]]; then
        return 0
    fi

    if grep -Eq \
        "server_name[[:space:]]+[^;]*(^|[[:space:]])${DOCKER_3XUI_NGINX_DOMAIN}([[:space:]]|;)" \
        <<< "$output"; then

        if [[ ! -f "$site_path" ]] ||
           ! docker_3xui_nginx_site_is_managed "$site_path"; then

            echo "Error: The domain '$DOCKER_3XUI_NGINX_DOMAIN' is already configured in Nginx."
            echo
            echo "U-OPTI will not overwrite an existing non-U-OPTI site."
            return 1
        fi
    fi

    return 0
}


docker_3xui_nginx_prepare_acme() {
    local conf_path
    local previous=""
    local had_previous=0

    conf_path="$(docker_3xui_nginx_acme_conf_path)"

    # Reuse the verified Smite HTTP-01 webroot when the two panels
    # intentionally share one public domain. Never create two :80 vhosts.
    local smite_acme="$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-acme-${DOCKER_3XUI_NGINX_DOMAIN}.conf"
    if [[ -f "$smite_acme" ]]; then
        if [[ -f "$conf_path" ]]; then
            echo "ERROR: Both Smite and Sanaei ACME sites exist for this domain."
            echo "Consolidate the duplicate HTTP/80 vhosts before Nginx/SSL Repair."
            return 1
        fi
        if ! grep -Fq '# U-OPTI Smite Foreign ACME webroot' "$smite_acme" ||
           ! grep -Fq "root $DOCKER_3XUI_NGINX_ACME_ROOT;" "$smite_acme" ||
           ! grep -Fq "server_name $DOCKER_3XUI_NGINX_DOMAIN;" "$smite_acme"; then
            echo "ERROR: Existing Smite ACME vhost cannot be verified as compatible."
            return 1
        fi
        echo "Reusing existing Smite ACME HTTP/80 vhost: $smite_acme"
        return 0
    fi

    mkdir -p \
        "$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known/acme-challenge" ||
        return 1

    chmod 755 \
        "$DOCKER_3XUI_NGINX_ACME_ROOT" \
        "$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known" \
        "$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known/acme-challenge" ||
        return 1

    if [[ -f "$conf_path" ]]; then
        had_previous=1
        previous="$(cat "$conf_path")"
    fi

    cat > "$conf_path" <<EOF_CONF
# U-OPTI - Let's Encrypt ACME Challenge
# Domain: $DOCKER_3XUI_NGINX_DOMAIN
# Server Names: $DOCKER_3XUI_NGINX_DOMAIN

server {
    listen 80;
    listen [::]:80;

    server_name $DOCKER_3XUI_NGINX_DOMAIN;

    location ^~ /.well-known/acme-challenge/ {
        root $DOCKER_3XUI_NGINX_ACME_ROOT;
        default_type text/plain;
        try_files \$uri =404;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF_CONF

    if ! nginx -t >/dev/null 2>&1; then
        if [[ "$had_previous" -eq 1 ]]; then
            printf '%s\n' "$previous" > "$conf_path"
        else
            rm -f "$conf_path"
        fi

        return 1
    fi

    if ! systemctl reload nginx; then
        if [[ "$had_previous" -eq 1 ]]; then
            printf '%s\n' "$previous" > "$conf_path"
        else
            rm -f "$conf_path"
        fi

        nginx -t >/dev/null 2>&1 &&
            systemctl reload nginx >/dev/null 2>&1 || true

        return 1
    fi

    return 0
}


docker_3xui_nginx_test_acme() {
    local test_file
    local response=""
    local curl_status=0
    local attempt

    test_file="$(mktemp "$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known/acme-challenge/u-opti-test-XXXXXXXX")" || return 1

    printf '%s\n' "u-opti-test" > "$test_file" || { rm -f "$test_file"; return 1; }
    chmod 0644 "$test_file" || { rm -f "$test_file"; return 1; }

    for attempt in {1..20}; do
        response="$(
            curl -fsS \
                --max-time 10 \
                --noproxy '*' \
                -H "Host: $DOCKER_3XUI_NGINX_DOMAIN" \
                "http://127.0.0.1/.well-known/acme-challenge/$(basename "$test_file")" \
                2>/dev/null
        )"
        curl_status=$?

        if [[ "$curl_status" -eq 0 && "$response" == "u-opti-test" ]]; then
            rm -f "$test_file"
            return 0
        fi

        sleep 0.5
    done

    rm -f "$test_file"

    echo "Error: ACME challenge path did not become reachable for:"
    echo "$DOCKER_3XUI_NGINX_DOMAIN"
    echo "Last curl status: $curl_status"
    echo "Last response: ${response:-<empty>}"

    return 1
}


docker_3xui_nginx_issue_certificate() {
    local cert_file

    cert_file="/etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/fullchain.pem"

    if [[ -f "$cert_file" ]]; then
        echo "Certificate already exists for:"
        echo "$DOCKER_3XUI_NGINX_DOMAIN"
        return 0
    fi

    echo "Testing ACME challenge path..."

    if ! docker_3xui_nginx_test_acme; then
        echo "Error: ACME challenge path is not reachable through Nginx."
        return 1
    fi

    echo
    echo "Requesting Let's Encrypt certificate..."
    echo "Domains: $DOCKER_3XUI_NGINX_DOMAIN"
    echo

    if ! "$DOCKER_3XUI_NGINX_CERTBOT_BIN" certonly \
        --webroot \
        -w "$DOCKER_3XUI_NGINX_ACME_ROOT" \
        --non-interactive \
        --agree-tos \
        --register-unsafely-without-email \
        --cert-name "$DOCKER_3XUI_NGINX_DOMAIN" \
        -d "$DOCKER_3XUI_NGINX_DOMAIN"; then

        echo "Error: Let's Encrypt certificate issuance failed."
        return 1
    fi

    if [[ ! -f "/etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/fullchain.pem" ]]; then
        echo "Error: Certificate was not found after issuance."
        return 1
    fi

    if [[ ! -f "/etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/privkey.pem" ]]; then
        echo "Error: Private key was not found after issuance."
        return 1
    fi

    return 0
}



# When Sanaei is installed on the existing Foreign Smite domain, it owns
# the single HTTPS server{} and carries the restricted Smite control block.
# Never remove Smite data, its Docker container, or the certificate.
docker_3xui_nginx_activate_shared_smite() {
    local candidate="$1" target="$2"
    local smite_site="$DOCKER_3XUI_NGINX_SITES_AVAILABLE/$DOCKER_3XUI_NGINX_DOMAIN"
    local smite_link="$DOCKER_3XUI_NGINX_SITES_ENABLED/$DOCKER_3XUI_NGINX_DOMAIN"
    local sanaei_link="$DOCKER_3XUI_NGINX_SITES_ENABLED/$(basename "$target")"
    local backup="$DOCKER_3XUI_NGINX_SHARED_BACKUP_ROOT/3xui-smite-shared-$(date -u +%Y%m%d-%H%M%S)"
    local had_smite_link=0 had_site=0 had_sanaei_link=0 failed=0
    local nginx_result="" control="" sanaei_http="" smite_http="" attempt

    if [[ -e "$smite_link" || -L "$smite_link" ]]; then
        if [[ ! -L "$smite_link" ||
              "$(readlink -f "$smite_link")" != "$smite_site" ]] ||
           ! grep -Fq '# Managed by U-OPTI - Smite Foreign HTTPS/443 gateway' "$smite_site"; then
            echo "ERROR: Foreign Smite HTTPS site is not managed; refusing to change it."
            return 1
        fi
        had_smite_link=1
    fi
    if [[ -e "$sanaei_link" || -L "$sanaei_link" ]]; then
        if [[ ! -L "$sanaei_link" || "$(readlink -f "$sanaei_link")" != "$target" ]]; then
            echo "ERROR: Unexpected Sanaei enabled site; refusing to change it."
            return 1
        fi
        had_sanaei_link=1
    fi
    if [[ -f "$target" ]]; then
        docker_3xui_nginx_site_is_managed "$target" || {
            echo "ERROR: Existing Sanaei site is not U-OPTI-managed."
            return 1
        }
        had_site=1
    fi
    mkdir -p -m 700 "$backup" || return 1
    if [[ "$had_site" -eq 1 ]]; then cp -a "$target" "$backup/sanaei.conf" || return 1; fi
    if [[ "$had_smite_link" -eq 1 ]]; then cp -a "$smite_site" "$backup/smite.conf" || return 1; fi

    mv -f "$candidate" "$target" || return 1
    if [[ "$had_smite_link" -eq 1 ]]; then rm -f "$smite_link"; fi
    docker_3xui_nginx_enable_site "$target" || failed=1
    nginx_result="$(nginx -t 2>&1)" || failed=1
    if grep -Eq 'conflicting server name .*on .*:443' <<< "$nginx_result"; then failed=1; fi
    if [[ "$failed" -eq 0 ]]; then systemctl reload nginx || failed=1; fi

    if [[ "$failed" -eq 0 ]]; then
        control="$(sed -nE 's@^[[:space:]]*location[[:space:]]+\^~[[:space:]]+(/smite-node/[A-Za-z0-9_-]+/)[[:space:]]*\{.*@\1@p' "$target" | head -n1)"
        if [[ -z "$control" ]]; then
            failed=1
        else
            for attempt in {1..10}; do
                sanaei_http="$(curl --noproxy '*' -sS --max-time 8 \
                    --resolve "$DOCKER_3XUI_NGINX_DOMAIN:443:127.0.0.1" \
                    -o /dev/null -w '%{http_code}' \
                    "https://$DOCKER_3XUI_NGINX_DOMAIN$DOCKER_3XUI_NGINX_WEB_BASE_PATH" 2>/dev/null || true)"
                smite_http="$(curl --noproxy '*' -sS --max-time 8 \
                    --resolve "$DOCKER_3XUI_NGINX_DOMAIN:443:127.0.0.1" \
                    -o /dev/null -w '%{http_code}' \
                    "https://$DOCKER_3XUI_NGINX_DOMAIN${control}api/agent/status" 2>/dev/null || true)"
                if [[ "$sanaei_http" = 200 && "$smite_http" = 200 ]]; then break; fi
                sleep 2
            done
            if [[ "$sanaei_http" != 200 || "$smite_http" != 200 ]]; then failed=1; fi
        fi
    fi

    if [[ "$failed" -ne 0 ]]; then
        echo "ERROR: Shared 443 activation failed: Sanaei=${sanaei_http:-none} Smite=${smite_http:-none}"
        echo "$nginx_result"
        if [[ "$had_site" -eq 1 ]]; then cp -a "$backup/sanaei.conf" "$target"; else rm -f "$target"; fi
        if [[ "$had_sanaei_link" -eq 0 ]]; then rm -f "$sanaei_link"; fi
        if [[ "$had_smite_link" -eq 1 ]]; then ln -sfn "$smite_site" "$smite_link"; fi
        nginx -t >/dev/null 2>&1 && systemctl reload nginx || true
        echo "Restored Nginx configuration; backup retained: $backup"
        return 1
    fi
    echo "Shared Smite/Sanaei HTTPS/443 ready; rollback backup: $backup"
    return 0
}

docker_3xui_nginx_write_site() {
    local site_path
    local temp_path

    site_path="$(docker_3xui_nginx_site_path)"
    temp_path="${site_path}.u-opti-new"

    cat > "$temp_path" <<EOF_CONF
$DOCKER_3XUI_NGINX_MARKER
# U-OPTI - Sanaei 3x-UI Docker Public Access
# Domain: $DOCKER_3XUI_NGINX_DOMAIN
# Server Names: $DOCKER_3XUI_NGINX_DOMAIN
# Panel: $DOCKER_3XUI_NGINX_PANEL_PORT
# Subscription: $DOCKER_3XUI_NGINX_SUB_PORT
# Web Base Path: $DOCKER_3XUI_NGINX_WEB_BASE_PATH

server {
    server_tokens off;

$(docker_3xui_nginx_http2_directives)

    server_name $DOCKER_3XUI_NGINX_DOMAIN;

    ssl_certificate /etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;
EOF_CONF

    if [ "$DOCKER_3XUI_NGINX_WEB_BASE_PATH" = "/" ]; then
        echo "Error: Web Base Path '/' is incompatible with the central FakeSite."
        echo "A dedicated Web Base Path is required."
        rm -f "$temp_path"
        return 1
    fi

    if ! docker_3xui_nginx_ensure_default_site; then
        rm -f "$temp_path"
        return 1
    fi

    cat >> "$temp_path" <<EOF_PANEL_PATH

    # U-OPTI Central FakeSite
    root $DOCKER_3XUI_NGINX_DEFAULT_ROOT;
    index index.html;

    location / {
        try_files \$uri \$uri/ =404;
    }

    # Sanaei Panel
    location = ${DOCKER_3XUI_NGINX_WEB_BASE_PATH%/} {
        return 301 $DOCKER_3XUI_NGINX_WEB_BASE_PATH;
    }

    location ^~ $DOCKER_3XUI_NGINX_WEB_BASE_PATH {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_NGINX_PANEL_PORT;

        proxy_http_version 1.1;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;

        proxy_buffering off;
        proxy_redirect off;
    }
EOF_PANEL_PATH

    cat >> "$temp_path" <<EOF_CONF

    include /etc/nginx/u-opti-3xui-subscription-$DOCKER_3XUI_NGINX_DOMAIN/*.conf;

    # Sanaei Subscription
    location ^~ /sub/ {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_NGINX_SUB_PORT/sub/;

        proxy_http_version 1.1;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;

        proxy_buffering off;
        proxy_request_buffering off;

        proxy_redirect off;
    }

    # Subscription path using the selected subscription port.
    location ~ ^/$DOCKER_3XUI_NGINX_SUB_PORT/sub/(?<subpath>.*)$ {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_NGINX_SUB_PORT/sub/\$subpath\$is_args\$args;

        proxy_http_version 1.1;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;

        proxy_buffering off;
        proxy_request_buffering off;

        proxy_redirect off;
    }

    # Xray WebSocket / XHTTP / HTTP forwarding paths.
    #
    # Path format:
    #   /PORT/PATH
    #
    # gRPC traffic is forwarded directly with grpc_pass.
    # U-OPTI secure XHTTP routing: only reviewed active loopback inbounds.
    include /etc/nginx/u-opti-3xui-xhttp-$DOCKER_3XUI_NGINX_DOMAIN/*.conf;
    location ~ ^/[0-9]+/ { return 404; }
}
EOF_CONF

    local smite_source=""
    smite_source="$(docker_3xui_nginx_foreign_smite_source || true)"
    if [[ -n "$smite_source" ]]; then
        if ! docker_3xui_nginx_import_smite_control "$temp_path" "$smite_source"; then
            rm -f "$temp_path"
            return 1
        fi
        docker_3xui_nginx_activate_shared_smite "$temp_path" "$site_path"
        return $?
    fi

    if ! nginx -t >/dev/null 2>&1; then
        rm -f "$temp_path"

        echo "Error: Generated Nginx configuration failed validation."
        nginx -t 2>&1 || true

        return 1
    fi

    mkdir -p "$DOCKER_3XUI_NGINX_SITES_AVAILABLE" || {
        rm -f "$temp_path"
        return 1
    }

    mv -f "$temp_path" "$site_path" || return 1

    if ! docker_3xui_nginx_enable_site "$site_path"; then
        echo "Error: Failed to enable Nginx site."
        return 1
    fi

    if ! nginx -t >/dev/null 2>&1; then
        echo "Error: Nginx configuration failed after enabling the site."
        nginx -t 2>&1 || true
        return 1
    fi

    if ! systemctl reload nginx; then
        echo "Error: Failed to reload Nginx."
        return 1
    fi

    return 0
}


docker_3xui_nginx_install_renewal_hook() {
    local hook_dir="/etc/letsencrypt/renewal-hooks/deploy"
    local hook_path

    hook_path="$hook_dir/u-opti-3xui-nginx-${DOCKER_3XUI_NGINX_DOMAIN}.sh"

    mkdir -p "$hook_dir" || return 1

    cat > "$hook_path" <<EOF_HOOK
#!/usr/bin/env bash
set -u

DOMAIN="$DOCKER_3XUI_NGINX_DOMAIN"

if [[ ! -f "/etc/letsencrypt/live/\$DOMAIN/fullchain.pem" ||
      ! -f "/etc/letsencrypt/live/\$DOMAIN/privkey.pem" ]]; then
    exit 1
fi

if ! nginx -t >/dev/null 2>&1; then
    exit 1
fi

systemctl reload nginx >/dev/null 2>&1
EOF_HOOK

    chmod 700 "$hook_path" || return 1

    return 0
}


docker_3xui_nginx_show_result() {
    echo
    echo "======================================"
    echo "     Sanaei Nginx / SSL Completed"
    echo "======================================"
    echo

    echo "Domain       : $DOCKER_3XUI_NGINX_DOMAIN"
    echo "Server Names : $DOCKER_3XUI_NGINX_DOMAIN"
    echo
    if [[ "$DOCKER_3XUI_NGINX_WEB_BASE_PATH" = "/" ]]; then
        echo "Panel        : https://$DOCKER_3XUI_NGINX_DOMAIN/"
    else
        echo "Panel        : https://$DOCKER_3XUI_NGINX_DOMAIN$DOCKER_3XUI_NGINX_WEB_BASE_PATH"
    fi
    echo "Web Base Path: $DOCKER_3XUI_NGINX_WEB_BASE_PATH"
    echo "Subscription : https://$DOCKER_3XUI_NGINX_DOMAIN/sub/"
    echo

    echo "Panel Port   : $DOCKER_3XUI_NGINX_PANEL_PORT"
    echo "Sub Port     : $DOCKER_3XUI_NGINX_SUB_PORT"

    if [[ -n "${DOCKER_3XUI_NGINX_METRICS_PORT:-}" ]]; then
        echo "Metrics      : 127.0.0.1:$DOCKER_3XUI_NGINX_METRICS_PORT"
    fi

    echo
    echo "Nginx Site   : $(docker_3xui_nginx_site_path)"
    echo "Certificate  : /etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN/"
    local acme_display="$(docker_3xui_nginx_acme_conf_path)"
    if [[ ! -f "$acme_display" && -f "$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-acme-${DOCKER_3XUI_NGINX_DOMAIN}.conf" ]]; then
        acme_display="$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-acme-${DOCKER_3XUI_NGINX_DOMAIN}.conf"
    fi
    echo "ACME Config  : $acme_display"
    echo "Renew Hook   : /etc/letsencrypt/renewal-hooks/deploy/u-opti-3xui-nginx-${DOCKER_3XUI_NGINX_DOMAIN}.sh"
    echo
    echo "Xray paths   : /PORT/PATH"
}


docker_3xui_nginx_pause_if_needed() {
    if [[ "${DOCKER_3XUI_NGINX_AUTO_MODE:-0}" == "1" ]]; then
        return 0
    fi

    docker_3xui_nginx_pause
}


docker_3xui_nginx_setup() {
    local auto_mode="${1:-0}"

    if [[ "$auto_mode" == "1" ]]; then
        DOCKER_3XUI_NGINX_AUTO_MODE=1
    else
        DOCKER_3XUI_NGINX_AUTO_MODE=0
    fi

    clear

    echo "======================================"
    echo "   Sanaei Nginx / SSL Configuration"
    echo "======================================"
    echo

    if ! docker_3xui_nginx_check_prerequisites; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    if ! docker_3xui_nginx_load_compat; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    echo "Domain       : $DOCKER_3XUI_NGINX_DOMAIN"
    echo "Server Names : $DOCKER_3XUI_NGINX_DOMAIN"
    echo "Panel        : 127.0.0.1:$DOCKER_3XUI_NGINX_PANEL_PORT"
    echo "Subscription : 127.0.0.1:$DOCKER_3XUI_NGINX_SUB_PORT"

    if [[ -n "${DOCKER_3XUI_NGINX_METRICS_PORT:-}" ]]; then
        echo "Metrics      : 127.0.0.1:$DOCKER_3XUI_NGINX_METRICS_PORT"
    fi

    echo

    if ! docker_3xui_nginx_install_packages; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    if ! docker_3xui_nginx_ensure_service; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    if ! docker_3xui_nginx_existing_domain_conflict; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    echo "Preparing Let's Encrypt challenge..."

    if ! docker_3xui_nginx_prepare_acme; then
        echo "Error: Failed to prepare Nginx ACME configuration."
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    if ! docker_3xui_nginx_issue_certificate; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    echo
    echo "Writing HTTPS Nginx configuration..."

    if ! docker_3xui_nginx_write_site; then
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    echo "Installing automatic certificate renewal hook..."

    if ! docker_3xui_nginx_install_renewal_hook; then
        echo "Error: Failed to install certificate renewal hook."
        docker_3xui_nginx_pause_if_needed
        return 1
    fi

    if ! nginx -t >/dev/null 2>&1; then
        echo "Warning: Nginx configuration test failed after setup."
    else
        systemctl reload nginx >/dev/null 2>&1 || true
    fi

    docker_3xui_sync_subscription_formats "$DOCKER_3XUI_INSTANCE_ID" ||
        echo "WARNING: Could not synchronize HTTPS subscription formats."

    docker_3xui_nginx_show_result
    docker_3xui_nginx_pause_if_needed
}


docker_3xui_nginx_status() {
    clear

    echo "======================================"
    echo "    Sanaei Nginx / SSL Status"
    echo "======================================"
    echo

    if ! docker_3xui_nginx_load_compat; then
        docker_3xui_nginx_pause
        return 1
    fi

    local site_path
    local cert_dir
    local acme_conf
    local cert_expiry=""

    site_path="$(docker_3xui_nginx_site_path)"
    cert_dir="/etc/letsencrypt/live/$DOCKER_3XUI_NGINX_DOMAIN"
    acme_conf="$(docker_3xui_nginx_acme_conf_path)"

    echo "Domain       : $DOCKER_3XUI_NGINX_DOMAIN"
    echo "Server Names : $DOCKER_3XUI_NGINX_DOMAIN"
    echo "Panel Port   : $DOCKER_3XUI_NGINX_PANEL_PORT"
    echo "Sub Port     : $DOCKER_3XUI_NGINX_SUB_PORT"
    echo "Web Base Path: $DOCKER_3XUI_NGINX_WEB_BASE_PATH"

    if [[ -n "${DOCKER_3XUI_NGINX_METRICS_PORT:-}" ]]; then
        echo "Metrics      : 127.0.0.1:$DOCKER_3XUI_NGINX_METRICS_PORT"
    fi

    echo

    if systemctl is-active --quiet nginx; then
        echo "Nginx        : Active"
    else
        echo "Nginx        : Inactive"
    fi

    if [[ -f "$site_path" ]] &&
       docker_3xui_nginx_site_is_managed "$site_path"; then
        echo "Nginx Site   : Configured"
    else
        echo "Nginx Site   : Not configured"
    fi

    if [[ -f "$acme_conf" || -f "$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-acme-${DOCKER_3XUI_NGINX_DOMAIN}.conf" ]]; then
        echo "ACME         : Configured"
    else
        echo "ACME         : Not configured"
    fi

    if [[ -f "$cert_dir/cert.pem" ]]; then
        cert_expiry="$(
            openssl x509 \
                -in "$cert_dir/cert.pem" \
                -noout \
                -enddate 2>/dev/null |
            sed 's/^notAfter=//'
        )"

        echo "SSL          : Installed"
        echo "Expires      : ${cert_expiry:-Unknown}"
    else
        echo "SSL          : Not installed"
    fi

    echo

    docker_3xui_nginx_pause
}

# ---------------------------------------------------------------------------
# U-OPTI Custom Domain / Nginx / SSL
# ---------------------------------------------------------------------------

docker_3xui_nginx_custom_domain_valid() {
    docker_3xui_nginx_valid_domain "$1"
}

docker_3xui_nginx_custom_domain_site_path() {
    echo "$DOCKER_3XUI_NGINX_SITES_AVAILABLE/u-opti-custom-${DOCKER_3XUI_CUSTOM_DOMAIN}"
}

docker_3xui_nginx_custom_domain_acme_path() {
    echo "$DOCKER_3XUI_NGINX_ACME_CONF_DIR/u-opti-custom-acme-${DOCKER_3XUI_CUSTOM_DOMAIN}.conf"
}

docker_3xui_nginx_custom_domain_conflict() {
    local server_names
    local site_path
    local output=""
    local name

    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"
    site_path="$(docker_3xui_nginx_custom_domain_site_path)"

    if [[ -f "$site_path" ]] &&
       ! grep -Fq "$DOCKER_3XUI_NGINX_CUSTOM_MARKER" "$site_path"; then
        echo "Error: A non-U-OPTI custom Nginx site already exists:"
        echo "$site_path"
        return 1
    fi

    output="$(nginx -T 2>/dev/null || true)"

    for name in $server_names; do
        if grep -Eq \
            "server_name[[:space:]]+[^;]*(^|[[:space:]])${name}([[:space:]]|;)" \
            <<< "$output"; then

            if [[ ! -f "$site_path" ]] ||
               ! grep -Fq "$DOCKER_3XUI_NGINX_CUSTOM_MARKER" "$site_path"; then
                echo "Error: The domain '$name' is already configured in Nginx."
                echo
                echo "U-OPTI will not overwrite an existing non-U-OPTI site."
                return 1
            fi
        fi
    done

    return 0
}

docker_3xui_nginx_custom_domain_prepare_acme() {
    local conf_path
    local previous=""
    local had_previous=0
    local server_names

    conf_path="$(docker_3xui_nginx_custom_domain_acme_path)"
    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"

    if [[ -f "$conf_path" ]]; then
        had_previous=1
        previous="$(cat "$conf_path")"
    fi

    mkdir -p "$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known/acme-challenge" || return 1

    cat > "$conf_path" <<EOF_CONF
# U-OPTI - Let's Encrypt ACME Challenge
# Custom Domain: $DOCKER_3XUI_CUSTOM_DOMAIN
# Server Names: $server_names

server {
    listen 80;
    listen [::]:80;

    server_name $server_names;

    location ^~ /.well-known/acme-challenge/ {
        root $DOCKER_3XUI_NGINX_ACME_ROOT;
        default_type text/plain;
        try_files \$uri =404;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF_CONF

    if ! nginx -t >/dev/null 2>&1; then
        if [[ "$had_previous" -eq 1 ]]; then
            printf '%s\n' "$previous" > "$conf_path"
        else
            rm -f "$conf_path"
        fi
        return 1
    fi

    systemctl reload nginx || {
        if [[ "$had_previous" -eq 1 ]]; then
            printf '%s\n' "$previous" > "$conf_path"
        else
            rm -f "$conf_path"
        fi
        nginx -t >/dev/null 2>&1 &&
            systemctl reload nginx >/dev/null 2>&1 || true
        return 1
    }

    return 0
}

docker_3xui_nginx_custom_domain_test_acme() {
    local test_file
    local response=""
    local curl_status=0
    local attempt
    local name

    test_file="$DOCKER_3XUI_NGINX_ACME_ROOT/.well-known/acme-challenge/u-opti-custom-test"

    printf '%s\n' "u-opti-custom-test" > "$test_file" || return 1

    for name in $(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN"); do
        local ok=0

        for attempt in {1..20}; do
            response="$(
                curl -fsS \
                    --max-time 10 \
                    -H "Host: $name" \
                    "http://127.0.0.1/.well-known/acme-challenge/u-opti-custom-test" \
                    2>/dev/null
            )"
            curl_status=$?

            if [[ "$curl_status" -eq 0 && "$response" == "u-opti-custom-test" ]]; then
                ok=1
                break
            fi

            sleep 0.5
        done

        if [[ "$ok" -ne 1 ]]; then
            rm -f "$test_file"

            echo "Error: Custom domain ACME challenge path is not reachable for:"
            echo "$name"
            echo "Last curl status: $curl_status"
            echo "Last response: ${response:-<empty>}"

            return 1
        fi
    done

    rm -f "$test_file"
    return 0
}

docker_3xui_nginx_custom_domain_issue_certificate() {
    local cert_file
    local server_names
    local -a server_names_arr
    local -a cert_domains
    local name

    cert_file="/etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/fullchain.pem"

    if [[ -f "$cert_file" ]]; then
        echo "Certificate already exists for:"
        echo "$DOCKER_3XUI_CUSTOM_DOMAIN"
        return 0
    fi

    echo "Testing ACME challenge path..."

    if ! docker_3xui_nginx_custom_domain_test_acme; then
        return 1
    fi

    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"
    read -ra server_names_arr <<< "$server_names"

    cert_domains=()
    for name in "${server_names_arr[@]}"; do
        cert_domains+=("-d" "$name")
    done

    echo
    echo "Requesting Let's Encrypt certificate..."
    echo "Domains: $server_names"
    echo

    if ! "$DOCKER_3XUI_NGINX_CERTBOT_BIN" certonly \
        --webroot \
        -w "$DOCKER_3XUI_NGINX_ACME_ROOT" \
        --non-interactive \
        --agree-tos \
        --register-unsafely-without-email \
        --cert-name "$DOCKER_3XUI_CUSTOM_DOMAIN" \
        "${cert_domains[@]}"; then

        echo "Error: Let's Encrypt certificate issuance failed."
        return 1
    fi

    [[ -f "/etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/fullchain.pem" ]] &&
    [[ -f "/etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/privkey.pem" ]]
}

docker_3xui_nginx_custom_domain_write_hook() {
    local hook_path

    hook_path="/etc/letsencrypt/renewal-hooks/deploy/u-opti-custom-nginx-${DOCKER_3XUI_CUSTOM_DOMAIN}.sh"

    mkdir -p "/etc/letsencrypt/renewal-hooks/deploy" || return 1

    cat > "$hook_path" <<EOF_HOOK
#!/usr/bin/env bash
set -u

DOMAIN="$DOCKER_3XUI_CUSTOM_DOMAIN"

if [[ ! -f "/etc/letsencrypt/live/\$DOMAIN/fullchain.pem" ||
      ! -f "/etc/letsencrypt/live/\$DOMAIN/privkey.pem" ]]; then
    exit 1
fi

if ! nginx -t >/dev/null 2>&1; then
    exit 1
fi

systemctl reload nginx >/dev/null 2>&1
EOF_HOOK

    chmod 700 "$hook_path"
}

docker_3xui_nginx_custom_domain_write_site() {
    local site_path
    local temp_path
    local server_names

    site_path="$(docker_3xui_nginx_custom_domain_site_path)"
    temp_path="${site_path}.u-opti-new"
    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"

    docker_3xui_nginx_ensure_default_site || return 1

    case "$DOCKER_3XUI_CUSTOM_MODE" in
        proxy_instance)
            cat > "$temp_path" <<EOF_CONF
$DOCKER_3XUI_NGINX_CUSTOM_MARKER
# Custom Domain: $DOCKER_3XUI_CUSTOM_DOMAIN
# Server Names: $server_names
# Target Instance: $DOCKER_3XUI_INSTANCE_ID

server {
    server_tokens off;

$(docker_3xui_nginx_http2_directives)

    server_name $server_names;

    ssl_certificate /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    root $DOCKER_3XUI_NGINX_DEFAULT_ROOT;
    index index.html;

    location / {
        try_files \$uri \$uri/ =404;
    }

    location = ${DOCKER_3XUI_CUSTOM_WEB_BASE_PATH%/} {
        return 301 $DOCKER_3XUI_CUSTOM_WEB_BASE_PATH;
    }

    location ^~ $DOCKER_3XUI_CUSTOM_WEB_BASE_PATH {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_CUSTOM_TARGET_PORT;

        proxy_http_version 1.1;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;
        proxy_buffering off;
        proxy_redirect off;
    }

    location ^~ /sub/ {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_CUSTOM_SUB_PORT/sub/;

        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_redirect off;
    }

    # U-OPTI secure XHTTP routing: only reviewed active loopback inbounds.
    include /etc/nginx/u-opti-3xui-xhttp-$DOCKER_3XUI_CUSTOM_DOMAIN/*.conf;
    location ~ ^/[0-9]+/ { return 404; }
}
EOF_CONF
            ;;
        custom_port)
            cat > "$temp_path" <<EOF_CONF
$DOCKER_3XUI_NGINX_CUSTOM_MARKER
# Custom Domain: $DOCKER_3XUI_CUSTOM_DOMAIN
# Server Names: $server_names
# Local Target: 127.0.0.1:$DOCKER_3XUI_CUSTOM_TARGET_PORT
# Proxy Path: $DOCKER_3XUI_CUSTOM_PROXY_PATH

server {
    server_tokens off;

$(docker_3xui_nginx_http2_directives)

    server_name $server_names;

    ssl_certificate /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    root $DOCKER_3XUI_NGINX_DEFAULT_ROOT;
    index index.html;

    location / {
        try_files \$uri \$uri/ =404;
    }

    location ^~ $DOCKER_3XUI_CUSTOM_PROXY_PATH {
        proxy_pass http://127.0.0.1:$DOCKER_3XUI_CUSTOM_TARGET_PORT/;

        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_read_timeout 1d;
        proxy_send_timeout 1d;
        proxy_buffering off;
        proxy_redirect off;
    }
}
EOF_CONF
            ;;
        *)
            echo "Error: Unsupported custom domain mode."
            return 1
            ;;
    esac

    if ! nginx -t >/dev/null 2>&1; then
        rm -f "$temp_path"
        nginx -t 2>&1 || true
        return 1
    fi

    mkdir -p "$DOCKER_3XUI_NGINX_SITES_AVAILABLE" || {
        rm -f "$temp_path"
        return 1
    }

    mv -f "$temp_path" "$site_path" || return 1

    ln -sfn \
        "$site_path" \
        "$DOCKER_3XUI_NGINX_SITES_ENABLED/$(basename "$site_path")" || return 1

    nginx -t || return 1
    systemctl reload nginx || return 1

    return 0
}

docker_3xui_nginx_custom_domain_show_result() {
    local server_names
    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"

    echo
    echo "======================================"
    echo "   Custom Domain / SSL Completed"
    echo "======================================"
    echo
    echo "Domain       : $DOCKER_3XUI_CUSTOM_DOMAIN"
    echo "Server Names : $server_names"

    case "$DOCKER_3XUI_CUSTOM_MODE" in
        proxy_instance)
            echo "Target       : 3x-UI Instance $DOCKER_3XUI_INSTANCE_ID"
            echo "Panel Port   : $DOCKER_3XUI_CUSTOM_TARGET_PORT"
            echo "Sub Port     : $DOCKER_3XUI_CUSTOM_SUB_PORT"
            echo "Panel        : https://$DOCKER_3XUI_CUSTOM_DOMAIN$DOCKER_3XUI_CUSTOM_WEB_BASE_PATH"
            echo "Subscription : https://$DOCKER_3XUI_CUSTOM_DOMAIN/sub/"
            ;;
        custom_port)
            echo "Target       : 127.0.0.1:$DOCKER_3XUI_CUSTOM_TARGET_PORT"
            echo "Proxy        : https://$DOCKER_3XUI_CUSTOM_DOMAIN$DOCKER_3XUI_CUSTOM_PROXY_PATH"
            ;;
        ssl_only)
            echo "Mode         : SSL Certificate Only"
            echo "Certificate  : /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/"
            ;;
    esac

    echo
    echo "Nginx Site   : $(docker_3xui_nginx_custom_domain_site_path)"
    echo "Certificate  : /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/"
    echo "Renew Hook   : /etc/letsencrypt/renewal-hooks/deploy/u-opti-custom-nginx-${DOCKER_3XUI_CUSTOM_DOMAIN}.sh"
}

docker_3xui_nginx_custom_domain_ssl_only() {
    local site_path
    local temp_path
    local server_names

    site_path="$(docker_3xui_nginx_custom_domain_site_path)"
    temp_path="${site_path}.u-opti-new"
    server_names="$(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"

    echo
    echo "Preparing default website root..."

    docker_3xui_nginx_ensure_default_site || return 1

    docker_3xui_nginx_custom_domain_prepare_acme || return 1

    docker_3xui_nginx_custom_domain_issue_certificate || return 1

    echo
    echo "Writing HTTPS Nginx configuration..."

    cat > "$temp_path" <<EOF_CONF
$DOCKER_3XUI_NGINX_CUSTOM_MARKER
# Custom Domain: $DOCKER_3XUI_CUSTOM_DOMAIN
# Server Names: $server_names
# Mode: SSL Certificate Only

server {
    server_tokens off;

$(docker_3xui_nginx_http2_directives)

    server_name $server_names;

    ssl_certificate /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOCKER_3XUI_CUSTOM_DOMAIN/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    root $DOCKER_3XUI_NGINX_DEFAULT_ROOT;
    index index.html;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF_CONF

    if ! nginx -t >/dev/null 2>&1; then
        rm -f "$temp_path"
        echo "ERROR: Generated Nginx configuration failed validation."
        nginx -t 2>&1 || true
        return 1
    fi

    mkdir -p "$DOCKER_3XUI_NGINX_SITES_AVAILABLE" || {
        rm -f "$temp_path"
        return 1
    }

    mv -f "$temp_path" "$site_path" || return 1

    ln -sfn \
        "$site_path" \
        "$DOCKER_3XUI_NGINX_SITES_ENABLED/$(basename "$site_path")" || return 1

    if ! nginx -t; then
        return 1
    fi

    if ! systemctl reload nginx; then
        return 1
    fi

    docker_3xui_nginx_custom_domain_write_hook || return 1

    echo
    echo "SSL certificate and HTTPS site successfully configured."
}

docker_3xui_nginx_custom_domain_menu() {
    while true; do
        clear

        echo "======================================"
        echo "      Custom Domain / Nginx / SSL"
        echo "======================================"
        echo
        echo "1) Attach Custom Domain to 3x-UI"
        echo "2) Domain + Custom Local Port"
        echo "3) SSL Certificate Only"
        echo
        echo "0) Back"
        echo

        read -r -p "Please enter your selection [0-3]: " choice

        case "$choice" in
            1)
                if ! docker_3xui_load_nginx; then
                    echo
                    echo "ERROR: Sanaei Nginx / SSL module could not be loaded."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                if ! docker_3xui_select_instance; then
                    continue
                fi

                local compat_env="/opt/3x-ui/instances/${DOCKER_3XUI_INSTANCE_ID}/compat.env"

                if [[ ! -f "$compat_env" ]]; then
                    echo
                    echo "ERROR: Instance compatibility state not found:"
                    echo "$compat_env"
                    read -r -p "Press Enter to return..."
                    continue
                fi

                local target_domain=""
                local panel_port=""
                local sub_port=""
                local web_base_path="/"

                target_domain="$(
                    sed -n 's/^DOMAIN=//p' "$compat_env" | head -n1
                )"

                panel_port="$(
                    sed -n 's/^PANEL_PORT=//p' "$compat_env" | head -n1
                )"

                sub_port="$(
                    sed -n 's/^SUBSCRIPTION_PORT=//p' "$compat_env" | head -n1
                )"

                web_base_path="$(
                    sed -n 's/^WEB_BASE_PATH=//p' "$compat_env" | head -n1
                )"

                [[ -n "$web_base_path" ]] || web_base_path="/"

                if [[ "$web_base_path" == "/" ]]; then
                    echo
                    echo "ERROR: This 3x-UI instance uses Web Base Path '/'."
                    echo "A dedicated Web Base Path is required when the root URL is reserved for FakeSite."
                    echo "Change the instance Web Base Path first, then attach the custom domain."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "Selected Instance:"
                echo "  Instance        : $DOCKER_3XUI_INSTANCE_ID"
                echo "  Original Domain : ${target_domain:-Unknown}"
                echo "  Panel Port      : ${panel_port:-Unknown}"
                echo "  Subscription    : ${sub_port:-Unknown}"
                echo "  Web Base Path   : $web_base_path"
                echo

                read -r -p "Enter custom domain: " DOCKER_3XUI_CUSTOM_DOMAIN

                if ! docker_3xui_nginx_custom_domain_valid "$DOCKER_3XUI_CUSTOM_DOMAIN"; then
                    echo
                    echo "ERROR: Invalid domain."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                if [[ "$DOCKER_3XUI_CUSTOM_DOMAIN" == "$target_domain" ]]; then
                    echo
                    echo "ERROR: This is already the Instance's primary domain."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                DOCKER_3XUI_CUSTOM_MODE="proxy_instance"
                DOCKER_3XUI_CUSTOM_TARGET_PORT="$panel_port"
                DOCKER_3XUI_CUSTOM_SUB_PORT="$sub_port"
                DOCKER_3XUI_CUSTOM_WEB_BASE_PATH="$web_base_path"

                if ! docker_3xui_nginx_check_prerequisites ||
                   ! docker_3xui_nginx_install_packages ||
                   ! docker_3xui_nginx_ensure_service ||
                   ! docker_3xui_nginx_custom_domain_conflict; then
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "Custom Domain : $DOCKER_3XUI_CUSTOM_DOMAIN"
                echo "Server Names  : $(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"
                echo "Target        : Instance $DOCKER_3XUI_INSTANCE_ID"
                echo "Panel Port    : $DOCKER_3XUI_CUSTOM_TARGET_PORT"
                echo "Sub Port      : $DOCKER_3XUI_CUSTOM_SUB_PORT"
                echo "Web Base Path : $DOCKER_3XUI_CUSTOM_WEB_BASE_PATH"
                echo

                read -r -p "Continue? [y/N]: " confirm

                case "$confirm" in
                    y|Y|yes|YES)
                        if docker_3xui_nginx_custom_domain_prepare_acme &&
                           docker_3xui_nginx_custom_domain_issue_certificate &&
                           docker_3xui_nginx_custom_domain_write_site &&
                           docker_3xui_nginx_custom_domain_write_hook; then

                            docker_3xui_nginx_custom_domain_show_result
                        else
                            echo
                            echo "ERROR: Custom Domain / Nginx / SSL setup failed."
                        fi

                        read -r -p "Press Enter to return..."
                        ;;

                    *)
                        echo
                        echo "Custom Domain setup cancelled."
                        sleep 1
                        ;;
                esac
                ;;

            2)
                if ! docker_3xui_load_nginx; then
                    echo
                    echo "ERROR: Sanaei Nginx / SSL module could not be loaded."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "Custom Domain / Local Port"
                echo

                read -r -p "Enter custom domain: " DOCKER_3XUI_CUSTOM_DOMAIN

                if ! docker_3xui_nginx_custom_domain_valid "$DOCKER_3XUI_CUSTOM_DOMAIN"; then
                    echo
                    echo "ERROR: Invalid domain."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                read -r -p "Enter local port [127.0.0.1]: " DOCKER_3XUI_CUSTOM_TARGET_PORT

                if [[ ! "$DOCKER_3XUI_CUSTOM_TARGET_PORT" =~ ^[0-9]+$ ]] ||
                   (( DOCKER_3XUI_CUSTOM_TARGET_PORT < 1 ||
                      DOCKER_3XUI_CUSTOM_TARGET_PORT > 65535 )); then
                    echo
                    echo "ERROR: Invalid local port."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                read -r -p "Enter proxy path [/app/]: " DOCKER_3XUI_CUSTOM_PROXY_PATH
                [[ -n "$DOCKER_3XUI_CUSTOM_PROXY_PATH" ]] || DOCKER_3XUI_CUSTOM_PROXY_PATH="/app/"

                if [[ "$DOCKER_3XUI_CUSTOM_PROXY_PATH" != /* ]]; then
                    DOCKER_3XUI_CUSTOM_PROXY_PATH="/$DOCKER_3XUI_CUSTOM_PROXY_PATH"
                fi
                [[ "$DOCKER_3XUI_CUSTOM_PROXY_PATH" == */ ]] ||
                    DOCKER_3XUI_CUSTOM_PROXY_PATH="${DOCKER_3XUI_CUSTOM_PROXY_PATH}/"

                case "$DOCKER_3XUI_CUSTOM_PROXY_PATH" in
                    /|/sub/|/$DOCKER_3XUI_CUSTOM_TARGET_PORT/*)
                        echo
                        echo "ERROR: Reserved proxy path."
                        read -r -p "Press Enter to return..."
                        continue
                        ;;
                esac

                DOCKER_3XUI_CUSTOM_MODE="custom_port"

                if ! docker_3xui_nginx_check_prerequisites ||
                   ! docker_3xui_nginx_install_packages ||
                   ! docker_3xui_nginx_ensure_service ||
                   ! docker_3xui_nginx_custom_domain_conflict; then
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "Custom Domain : $DOCKER_3XUI_CUSTOM_DOMAIN"
                echo "Server Names  : $(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"
                echo "Local Target  : 127.0.0.1:$DOCKER_3XUI_CUSTOM_TARGET_PORT"
                echo "Proxy Path    : $DOCKER_3XUI_CUSTOM_PROXY_PATH"
                echo

                read -r -p "Continue? [y/N]: " confirm

                case "$confirm" in
                    y|Y|yes|YES)
                        if docker_3xui_nginx_custom_domain_prepare_acme &&
                           docker_3xui_nginx_custom_domain_issue_certificate &&
                           docker_3xui_nginx_custom_domain_write_site &&
                           docker_3xui_nginx_custom_domain_write_hook; then

                            docker_3xui_nginx_custom_domain_show_result
                        else
                            echo
                            echo "ERROR: Custom Domain / Nginx / SSL setup failed."
                        fi

                        read -r -p "Press Enter to return..."
                        ;;

                    *)
                        echo
                        echo "Custom Domain setup cancelled."
                        sleep 1
                        ;;
                esac
                ;;

            3)
                if ! docker_3xui_load_nginx; then
                    echo
                    echo "ERROR: Sanaei Nginx / SSL module could not be loaded."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "SSL Certificate Only"
                echo

                read -r -p "Enter domain for SSL certificate: " DOCKER_3XUI_CUSTOM_DOMAIN

                if ! docker_3xui_nginx_custom_domain_valid "$DOCKER_3XUI_CUSTOM_DOMAIN"; then
                    echo
                    echo "ERROR: Invalid domain."
                    read -r -p "Press Enter to return..."
                    continue
                fi

                DOCKER_3XUI_CUSTOM_MODE="ssl_only"

                if ! docker_3xui_nginx_check_prerequisites ||
                   ! docker_3xui_nginx_install_packages ||
                   ! docker_3xui_nginx_ensure_service; then
                    read -r -p "Press Enter to return..."
                    continue
                fi

                echo
                echo "Domain       : $DOCKER_3XUI_CUSTOM_DOMAIN"
                echo "Server Names : $(docker_3xui_nginx_build_server_names "$DOCKER_3XUI_CUSTOM_DOMAIN")"
                echo "Mode         : SSL Certificate Only"
                echo

                read -r -p "Continue? [y/N]: " confirm

                case "$confirm" in
                    y|Y|yes|YES)
                        if docker_3xui_nginx_custom_domain_ssl_only; then
                            docker_3xui_nginx_custom_domain_show_result
                        else
                            echo
                            echo "ERROR: SSL certificate and HTTPS site setup failed."
                        fi

                        read -r -p "Press Enter to return..."
                        ;;

                    *)
                        echo
                        echo "SSL setup cancelled."
                        sleep 1
                        ;;
                esac
                ;;

            0)
                return
                ;;

            *)
                echo
                echo "Invalid selection!"
                sleep 2
                ;;
        esac
    done
}
# ---------------------------------------------------------------------------
# Repair existing Nginx sites
# ---------------------------------------------------------------------------
# Scans U-OPTI-managed Nginx sites and ensures each one answers on the
# correct www / non-www variants using the same rules as
# docker_3xui_nginx_build_server_names.
# ---------------------------------------------------------------------------

docker_3xui_nginx_extract_site_domain() {
    local site_path="$1"
    local filename

    filename="$(basename "$site_path")"

    case "$filename" in
        3xui-*)          printf '%s\n' "${filename#3xui-}" ;;
        u-opti-custom-*) printf '%s\n' "${filename#u-opti-custom-}" ;;
        *)               return 1 ;;
    esac
}


docker_3xui_nginx_is_managed_site() {
    local site_path="$1"

    [[ -f "$site_path" ]] || return 1

    grep -Fq "$DOCKER_3XUI_NGINX_MARKER" "$site_path" 2>/dev/null && return 0
    grep -Fq "$DOCKER_3XUI_NGINX_CUSTOM_MARKER" "$site_path" 2>/dev/null && return 0

    return 1
}


docker_3xui_nginx_cert_exists() {
    local cert_name="$1"

    [[ -f "/etc/letsencrypt/live/$cert_name/cert.pem" ]]
}


docker_3xui_nginx_cert_covers_name() {
    local cert_name="$1"
    local check_name="$2"
    local cert_file

    cert_file="/etc/letsencrypt/live/$cert_name/cert.pem"
    [[ -f "$cert_file" ]] || return 1

    openssl x509 -in "$cert_file" -noout -text 2>/dev/null |
        grep -oE 'DNS:[^,[:space:]]+' |
        sed 's/^DNS://' |
        grep -Fxq "$check_name"
}


docker_3xui_nginx_repair_single_site() {
    local site_link="$1"
    local domain="$2"
    local cert_name="$3"

    local site_path
    local site_name
    local available_path
    local current_server_names
    local expected_server_names
    local -a expected_arr=()
    local name
    local needs_cert_expand=0
    local backup

    # Prefer the file under sites-available as the source of truth.
    # This keeps symlinks intact and ensures backups are never placed
    # inside sites-enabled, where Nginx would try to load them.
    site_name="$(basename "$site_link")"
    available_path="$DOCKER_3XUI_NGINX_SITES_AVAILABLE/$site_name"

    if [[ -f "$available_path" ]]; then
        site_path="$available_path"
    elif [[ -L "$site_link" ]]; then
        site_path="$(readlink -f "$site_link" 2>/dev/null || echo "$site_link")"
    else
        site_path="$site_link"
    fi

    echo
    echo "======================================"
    echo "      Repairing Site"
    echo "======================================"
    echo
    echo "Site   : $(basename "$site_path")"
    echo "Domain : $domain"
    echo

    # 1. Current server_name line.
    current_server_names="$(
        sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^;]*\);.*/\1/p' \
            "$site_path" | head -n1
    )"

    # 2. Expected server names.
    expected_server_names="$(docker_3xui_nginx_build_server_names "$domain")"

    echo "Current  server_name: ${current_server_names:-<none>}"
    echo "Expected server_name: $expected_server_names"
    echo

    DOCKER_3XUI_NGINX_REPAIR_STATUS="skipped"

    read -ra expected_arr <<< "$expected_server_names"

    # 3. Certificate coverage check.
    # This runs even when server_name already matches so Repair can also
    # fix a certificate that is missing one or more required names.
    for name in "${expected_arr[@]}"; do
        if ! docker_3xui_nginx_cert_covers_name "$cert_name" "$name"; then
            needs_cert_expand=1
            echo "Certificate is missing: $name"
        fi
    done

    # If both the Nginx server_name and certificate are already correct,
    # nothing needs to be changed.
    if [[ "$current_server_names" == "$expected_server_names" &&
          "$needs_cert_expand" -eq 0 ]]; then
        echo "server_name already matches. No change needed."
        echo "Certificate already covers all required names."
        DOCKER_3XUI_NGINX_REPAIR_STATUS="skipped"
        return 0
    fi

    # 4. Expand or issue certificate.
    if [[ "$needs_cert_expand" -eq 1 ]]; then
        local -a cert_domains=()
        for name in "${expected_arr[@]}"; do
            cert_domains+=("-d" "$name")
        done

        echo
        echo "Updating certificate to cover all server names..."
        echo "Domains: $expected_server_names"
        echo

        if docker_3xui_nginx_cert_exists "$cert_name"; then
            if ! "$DOCKER_3XUI_NGINX_CERTBOT_BIN" certonly \
                --webroot \
                -w "$DOCKER_3XUI_NGINX_ACME_ROOT" \
                --non-interactive \
                --agree-tos \
                --register-unsafely-without-email \
                --cert-name "$cert_name" \
                "${cert_domains[@]}" \
                --expand; then

                echo
                echo "ERROR: Certificate expansion failed."
                echo "The site configuration was NOT modified."
                return 1
            fi
        else
            if ! "$DOCKER_3XUI_NGINX_CERTBOT_BIN" certonly \
                --webroot \
                -w "$DOCKER_3XUI_NGINX_ACME_ROOT" \
                --non-interactive \
                --agree-tos \
                --register-unsafely-without-email \
                --cert-name "$cert_name" \
                "${cert_domains[@]}"; then

                echo
                echo "ERROR: Certificate issuance failed."
                echo "The site configuration was NOT modified."
                return 1
            fi
        fi

        echo "Certificate updated successfully."

        # If server_name was already correct, the certificate was the only
        # repaired item. Reload Nginx so the updated certificate is active.
        if [[ "$current_server_names" == "$expected_server_names" ]]; then
            if ! systemctl reload nginx; then
                echo "ERROR: Certificate was updated but Nginx reload failed."
                return 1
            fi

            echo "Certificate repaired successfully."
            DOCKER_3XUI_NGINX_REPAIR_STATUS="repaired"
            return 0
        fi
    else
        echo "Certificate already covers all required names."
    fi

    # 5. Backup and update server_name.
    backup="${site_path}.bak-$(date +%Y%m%d-%H%M%S)"
    cp -f "$site_path" "$backup" || {
        echo "ERROR: Failed to create site backup."
        return 1
    }

    echo
    echo "Updating server_name in site configuration..."
    echo "Backup: $backup"

    if ! sed -i \
        "s|^\([[:space:]]*server_name[[:space:]]\+\)[^;]*;|\1${expected_server_names};|" \
        "$site_path"; then

        echo "ERROR: Failed to update server_name."
        cp -f "$backup" "$site_path"
        return 1
    fi

    # 6. Test and reload.
    if ! nginx -t >/dev/null 2>&1; then
        echo "ERROR: Nginx configuration test failed. Restoring backup."
        nginx -t 2>&1 || true
        cp -f "$backup" "$site_path"
        return 1
    fi

    if ! systemctl reload nginx; then
        echo "ERROR: Failed to reload Nginx. Restoring backup."
        cp -f "$backup" "$site_path"
        systemctl reload nginx >/dev/null 2>&1 || true
        return 1
    fi

    echo
    echo "Site repaired successfully."
    echo "New server_name: $expected_server_names"
    echo "Backup: $backup"

    DOCKER_3XUI_NGINX_REPAIR_STATUS="repaired"
    return 0
}


docker_3xui_nginx_repair_all_sites() {
    local repaired=0
    local failed=0
    local skipped=0
    local site_path
    local domain
    local cert_name

    echo
    echo "Scanning U-OPTI-managed Nginx sites..."
    echo

    shopt -s nullglob
    for site_path in \
        "$DOCKER_3XUI_NGINX_SITES_ENABLED"/3xui-* \
        "$DOCKER_3XUI_NGINX_SITES_ENABLED"/u-opti-custom-*; do

        [[ -f "$site_path" ]] || continue

        if ! docker_3xui_nginx_is_managed_site "$site_path"; then
            echo "Skipping non-U-OPTI site: $(basename "$site_path")"
            skipped=$((skipped + 1))
            continue
        fi

        if ! domain="$(docker_3xui_nginx_extract_site_domain "$site_path")"; then
            echo "Skipping unparseable site: $(basename "$site_path")"
            skipped=$((skipped + 1))
            continue
        fi

        # In U-OPTI, the certificate name is the primary domain used
        # when the site was created. This is true for both 3xui-* and
        # u-opti-custom-* sites.
        cert_name="$domain"

        if docker_3xui_nginx_repair_single_site "$site_path" "$domain" "$cert_name"; then
            case "$DOCKER_3XUI_NGINX_REPAIR_STATUS" in
                repaired)
                    repaired=$((repaired + 1))
                    ;;
                skipped)
                    skipped=$((skipped + 1))
                    ;;
                *)
                    skipped=$((skipped + 1))
                    ;;
            esac
        else
            failed=$((failed + 1))
        fi
    done
    shopt -u nullglob

    echo
    echo "======================================"
    echo "         Repair Summary"
    echo "======================================"
    echo
    echo "Repaired : $repaired"
    echo "Failed   : $failed"
    echo "Skipped  : $skipped"
    echo
}


docker_3xui_nginx_repair_menu() {
    while true; do
        clear

        echo "======================================"
        echo "  Repair U-OPTI Nginx Domains"
        echo "======================================"
        echo
        echo "This scans U-OPTI-managed Nginx sites and repairs only"
        echo "their Nginx server_name aliases and required SSL coverage"
        echo "using the same rules as the Nginx / SSL module."
        echo
        echo "For each site, U-OPTI will:"
        echo "  1. Read the current server_name line."
        echo "  2. Compute the expected www / non-www aliases."
        echo "  3. Expand or issue the Let's Encrypt certificate when needed."
        echo "  4. Update the site configuration when needed."
        echo "  5. Test and reload Nginx when a change is made."
        echo
        echo "A timestamped backup is created before any site is changed."
        echo
        echo "1) Repair all U-OPTI-managed Nginx sites"
        echo "2) Repair a specific U-OPTI Nginx site"
        echo
        echo "0) Back"
        echo

        read -r -p "Please enter your selection [0-2]: " repair_choice

        case "$repair_choice" in
            1)
                if ! docker_3xui_nginx_check_prerequisites ||
                   ! docker_3xui_nginx_install_packages ||
                   ! docker_3xui_nginx_ensure_service; then
                    echo
                    read -r -p "Press Enter to return..." _
                    continue
                fi

                docker_3xui_nginx_repair_all_sites
                read -r -p "Press Enter to return..." _
                ;;

            2)
                if ! docker_3xui_nginx_check_prerequisites ||
                   ! docker_3xui_nginx_install_packages ||
                   ! docker_3xui_nginx_ensure_service; then
                    echo
                    read -r -p "Press Enter to return..." _
                    continue
                fi

                local -a sites=()
                local site_path
                local domain
                local i=1
                local pick

                shopt -s nullglob
                for site_path in \
                    "$DOCKER_3XUI_NGINX_SITES_ENABLED"/3xui-* \
                    "$DOCKER_3XUI_NGINX_SITES_ENABLED"/u-opti-custom-*; do

                    [[ -f "$site_path" ]] || continue
                    docker_3xui_nginx_is_managed_site "$site_path" || continue
                    sites+=("$site_path")
                done
                shopt -u nullglob

                if [[ "${#sites[@]}" -eq 0 ]]; then
                    echo
                    echo "No U-OPTI-managed Nginx sites were found."
                    read -r -p "Press Enter to return..." _
                    continue
                fi

                echo
                echo "Available U-OPTI-managed sites:"
                echo
                for site_path in "${sites[@]}"; do
                    echo "  $i) $(basename "$site_path")"
                    i=$((i + 1))
                done
                echo "  0) Cancel"
                echo

                read -r -p "Select site [0-${#sites[@]}]: " pick

                if [[ "$pick" == "0" ]]; then
                    continue
                fi

                if ! [[ "$pick" =~ ^[0-9]+$ ]] ||
                   (( pick < 1 || pick > ${#sites[@]} )); then
                    echo
                    echo "Invalid selection."
                    sleep 1
                    continue
                fi

                site_path="${sites[$((pick - 1))]}"
                domain="$(docker_3xui_nginx_extract_site_domain "$site_path")"

                echo
                echo "Selected: $(basename "$site_path")"
                echo "Domain  : $domain"
                echo
                read -r -p "Continue with repair? [y/N]: " confirm

                case "$confirm" in
                    y|Y|yes|YES)
                        if docker_3xui_nginx_repair_single_site \
                            "$site_path" "$domain" "$domain"; then
                            echo
                            case "$DOCKER_3XUI_NGINX_REPAIR_STATUS" in
                                repaired)
                                    echo "Repair completed: changes were applied."
                                    ;;
                                skipped)
                                    echo "No repair needed: Nginx and SSL are already correct."
                                    ;;
                                *)
                                    echo "Repair check completed."
                                    ;;
                            esac
                        else
                            echo
                            echo "Repair failed."
                        fi
                        ;;

                    *)
                        echo
                        echo "Repair cancelled."
                        sleep 1
                        ;;
                esac

                read -r -p "Press Enter to return..." _
                ;;

            0)
                return 0
                ;;

            *)
                echo
                echo "Invalid selection!"
                sleep 2
                ;;
        esac
    done
}
