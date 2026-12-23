#!/bin/bash

# U-OPTI - 3x-UI Docker Management
# v0.13.0

DOCKER_3XUI_IMAGE="ghcr.io/aghajani82/3x-ui:main"
DOCKER_3XUI_CONTAINER="3xui"
DOCKER_3XUI_DIR="/opt/3x-ui"
DOCKER_3XUI_COMPOSE_FILE="$DOCKER_3XUI_DIR/docker-compose.yml"
DOCKER_3XUI_PANEL_PORT="2053"

DOCKER_3XUI_COMPAT_ENV="$DOCKER_3XUI_DIR/compat.env"
DOCKER_3XUI_COMPAT_HELPER=""
DOCKER_3XUI_NGINX_MODULE=""
DOCKER_3XUI_INSTANCE_MODULE=""
DOCKER_3XUI_FAKESITE_MODULE=""

docker_3xui_load_instance() {
    local SCRIPT_DIR

    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || return 1

    DOCKER_3XUI_INSTANCE_MODULE="$SCRIPT_DIR/docker-3xui-instance.sh"

    if [ ! -f "$DOCKER_3XUI_INSTANCE_MODULE" ]; then
        echo
        echo "ERROR: 3x-UI Instance module was not found:"
        echo "$DOCKER_3XUI_INSTANCE_MODULE"
        return 1
    fi

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_INSTANCE_MODULE"
}


docker_3xui_select_instance() {
    local CHOICE=""
    local INSTANCE_ID=""
    local INDEX=1
    local -a INSTANCE_IDS=()

    if ! docker_3xui_load_instance >/dev/null 2>&1; then
        echo "ERROR: 3x-UI Instance module could not be loaded."
        return 1
    fi

    mapfile -t INSTANCE_IDS < <(docker_3xui_instance_registered_ids 2>/dev/null || true)

    if [ "${#INSTANCE_IDS[@]}" -eq 0 ]; then
        echo "No registered Docker 3x-UI Instances were found."
        return 1
    fi

    while true; do
        echo
        echo "======================================"
        echo "       Select 3x-UI Instance"
        echo "======================================"
        echo

        for INSTANCE_ID in "${INSTANCE_IDS[@]}"; do
            if docker_3xui_instance_load_state "$INSTANCE_ID" >/dev/null 2>&1; then
                echo "${INDEX}) ${INSTANCE_ID} - ${DOCKER_3XUI_INSTANCE_DOMAIN:-Unknown} - ${DOCKER_3XUI_INSTANCE_CONTAINER:-Unknown}"
            else
                echo "${INDEX}) ${INSTANCE_ID} - State unavailable"
            fi
            INDEX=$((INDEX + 1))
        done

        echo "0) Back"
        echo
        echo "Select Instance [0-${#INSTANCE_IDS[@]}]:"
        read -r CHOICE || return 1
        CHOICE="${CHOICE#"${CHOICE%%[![:space:]]*}"}"
        CHOICE="${CHOICE%"${CHOICE##*[![:space:]]}"}"

        if [ "$CHOICE" = "0" ]; then
            return 1
        fi

        if [[ "$CHOICE" =~ ^[0-9]+$ ]] &&
            [ "$CHOICE" -ge 1 ] && [ "$CHOICE" -le "${#INSTANCE_IDS[@]}" ]; then
            DOCKER_3XUI_SELECTED_INSTANCE_ID="${INSTANCE_IDS[$((CHOICE - 1))]}"

            if ! docker_3xui_instance_apply_runtime_context "$DOCKER_3XUI_SELECTED_INSTANCE_ID" >/dev/null 2>&1; then
                echo "ERROR: Failed to load selected Instance context."
                unset DOCKER_3XUI_SELECTED_INSTANCE_ID
                return 1
            fi

            return 0
        fi

        echo "Invalid selection. Please try again."
        INDEX=1
    done
}

docker_3xui_load_nginx() {
    local SCRIPT_DIR

    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || return 1

    DOCKER_3XUI_NGINX_MODULE="$SCRIPT_DIR/docker-3xui-nginx.sh"

    if [ ! -f "$DOCKER_3XUI_NGINX_MODULE" ]; then
        echo
        echo "ERROR: 3x-UI Nginx module was not found:"
        echo "$DOCKER_3XUI_NGINX_MODULE"
        return 1
    fi

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_NGINX_MODULE"
}

docker_3xui_load_fakesite() {
    local SCRIPT_DIR

    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || return 1

    DOCKER_3XUI_FAKESITE_MODULE="$SCRIPT_DIR/fakesite.sh"

    if [ ! -f "$DOCKER_3XUI_FAKESITE_MODULE" ]; then
        echo
        echo "ERROR: FakeSite module was not found:"
        echo "$DOCKER_3XUI_FAKESITE_MODULE"
        return 1
    fi

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_FAKESITE_MODULE"
}


docker_3xui_load_compat() {
    local SCRIPT_DIR

    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || return 1
    DOCKER_3XUI_COMPAT_HELPER="$SCRIPT_DIR/docker-3xui-compat.sh"

    if [ ! -f "$DOCKER_3XUI_COMPAT_HELPER" ]; then
        echo
        echo "ERROR: 3x-UI compatibility helper was not found:"
        echo "$DOCKER_3XUI_COMPAT_HELPER"
        return 1
    fi

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_COMPAT_HELPER"
}

docker_3xui_valid_domain() {
    [[ "$1" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]
}

docker_3xui_generate_random_web_base_path() {
    local random_part=""

    if ! command -v openssl >/dev/null 2>&1; then
        echo "ERROR: openssl is required to generate a random Web Base Path."
        return 1
    fi

    while [ "${#random_part}" -lt 18 ]; do
        random_part="$(
            openssl rand -base64 36 2>/dev/null |
                tr -dc 'a-zA-Z0-9' |
                head -c 18
        )"
    done

    printf '/%s/\n' "$random_part"
}


docker_3xui_normalize_web_base_path() {
    local INPUT_PATH="$1"
    local NORMALIZED_PATH="$INPUT_PATH"
    local FIRST_SEGMENT=""

    if [ "$NORMALIZED_PATH" = "/" ]; then
        printf '/\n'
        return 0
    fi

    NORMALIZED_PATH="${NORMALIZED_PATH#/}"
    NORMALIZED_PATH="${NORMALIZED_PATH%/}"

    if [ -z "$NORMALIZED_PATH" ]; then
        printf '/\n'
        return 0
    fi

    if [[ ! "$NORMALIZED_PATH" =~ ^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$ ]]; then
        echo "ERROR: Invalid Web Base Path."
        echo "Allowed characters: A-Z, a-z, 0-9, _ and -."
        echo "Examples: /panel/ or /secret/panel/"
        return 1
    fi

    FIRST_SEGMENT="${NORMALIZED_PATH%%/*}"

    if [ "$FIRST_SEGMENT" = "sub" ] || [[ "$FIRST_SEGMENT" =~ ^[0-9]+$ ]]; then
        echo "ERROR: This Web Base Path conflicts with a reserved U-OPTI path."
        echo "Do not use a path whose first segment is 'sub' or only digits."
        return 1
    fi

    printf '/%s/\n' "$NORMALIZED_PATH"
}


docker_3xui_select_web_base_path() {
    local CHOICE=""
    local CUSTOM_PATH=""

    while true; do
        echo
        echo "======================================"
        echo "        Web Base Path"
        echo "======================================"
        echo
        echo "1) Random (Recommended)"
        echo "2) Custom"
        echo "0) Cancel installation"
        echo

        echo "Select Web Base Path option [0-2]:"
        read -r CHOICE
        CHOICE="${CHOICE#"${CHOICE%%[![:space:]]*}"}"
        CHOICE="${CHOICE%"${CHOICE##*[![:space:]]}"}"

        case "$CHOICE" in
            1)
                DOCKER_3XUI_WEB_BASE_PATH="$(
                    docker_3xui_generate_random_web_base_path
                )" || return 1
                echo
                echo "Selected Web Base Path:"
                echo "$DOCKER_3XUI_WEB_BASE_PATH"
                return 0
                ;;
            2)
                echo
                echo "Enter custom Web Base Path (example: /panel/):"
                read -r CUSTOM_PATH

                if DOCKER_3XUI_WEB_BASE_PATH="$(
                    docker_3xui_normalize_web_base_path "$CUSTOM_PATH"
                )"; then
                    echo
                    echo "Selected Web Base Path:"
                    echo "$DOCKER_3XUI_WEB_BASE_PATH"
                    return 0
                fi
                ;;
            0)
                return 1
                ;;
            *)
                echo
                echo "Invalid selection."
                ;;
        esac
    done
}


docker_3xui_save_compat_state() {
    local DOMAIN="$1"
    local SUB_PORT="$2"
    local METRICS_PORT="$3"
    local API_PORT="${4:-$DOCKER_3XUI_API_PORT}"
    local WEB_BASE_PATH="${5:-${DOCKER_3XUI_WEB_BASE_PATH:-/}}"

    if [ -z "$DOMAIN" ] || [ -z "$SUB_PORT" ] ||
       [ -z "$METRICS_PORT" ] || [ -z "$API_PORT" ] ||
       [ -z "$WEB_BASE_PATH" ]; then
        echo "ERROR: Missing compatibility state information."
        return 1
    fi

    mkdir -p "$DOCKER_3XUI_DIR" || return 1

    cat > "$DOCKER_3XUI_COMPAT_ENV" <<EOF
DOMAIN=$DOMAIN
PANEL_PORT=$DOCKER_3XUI_PANEL_PORT
API_PORT=$API_PORT
SUBSCRIPTION_PORT=$SUB_PORT
METRICS_PORT=$METRICS_PORT
WEB_BASE_PATH=$WEB_BASE_PATH
EOF

    chmod 600 "$DOCKER_3XUI_COMPAT_ENV"
}

docker_3xui_load_compat_state() {
    if [ ! -f "$DOCKER_3XUI_COMPAT_ENV" ]; then
        return 1
    fi

    # shellcheck disable=SC1090
    source "$DOCKER_3XUI_COMPAT_ENV"
}

docker_3xui_is_installed() {
    docker ps -a --format '{{.Names}}' 2>/dev/null |
        grep -Fxq "$DOCKER_3XUI_CONTAINER"
}

docker_3xui_is_running() {
    docker ps --format '{{.Names}}' 2>/dev/null |
        grep -Fxq "$DOCKER_3XUI_CONTAINER"
}

docker_3xui_port_is_in_use() {
    local PORT="$1"

    ss -lntp 2>/dev/null |
        awk -v port=":$PORT" '
            NR > 1 && $4 ~ port"$" {
                found=1
            }
            END {
                exit(found ? 0 : 1)
            }
        '
}

docker_3xui_install() {
    clear

    echo "======================================"
    echo "       Install 3x-UI in Docker"
    echo "======================================"
    echo

    if [ "$EUID" -ne 0 ]; then
        echo "Error: Root privileges are required."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        echo "Please install Docker first from:"
        echo "Docker Management > Install Docker"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker compose version >/dev/null 2>&1; then
        echo "Error: Docker Compose plugin is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    local INSTANCE_ID=""
    local INSTANCE_DOMAIN=""
    local DOCKER_3XUI_WEB_BASE_PATH="/"
    local NEXT_INSTANCE_ID=""
    local USED_INSTANCE_IDS=""

    if ! docker_3xui_load_instance; then
        echo
        echo "Installation cancelled because the Instance module"
        echo "could not be loaded."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if NEXT_INSTANCE_ID="$(docker_3xui_instance_next_id 2>/dev/null)"; then
        :
    else
        NEXT_INSTANCE_ID="N/A"
    fi

    USED_INSTANCE_IDS="$(docker_3xui_instance_registered_ids 2>/dev/null | paste -sd ', ' - || true)"

    echo
    echo "======================================"
    echo "       3x-UI Instance ID"
    echo "======================================"
    echo
    if [ -n "$USED_INSTANCE_IDS" ]; then
        echo "Used Instance IDs : $USED_INSTANCE_IDS"
    else
        echo "Used Instance IDs : None"
    fi
    echo "Next Available ID : $NEXT_INSTANCE_ID"
    echo
    echo "Enter 3x-UI Instance ID [01-99]"
    if [ "$NEXT_INSTANCE_ID" != "N/A" ]; then
        echo "Suggested          : $NEXT_INSTANCE_ID"
    fi
    echo "0) Cancel installation"
    echo
    read -r INSTANCE_ID

    if [ "$INSTANCE_ID" = "0" ]; then
        return
    fi

    if ! docker_3xui_instance_validate_id "$INSTANCE_ID"; then
        echo
        echo "Error: Invalid Instance ID."
        echo "Expected format: 01, 02, 03 ..."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if docker_3xui_instance_is_registered "$INSTANCE_ID"; then
        echo
        echo "Error: Instance ID $INSTANCE_ID is already registered."
        echo "Please choose an unused Instance ID."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Enter the domain for this Sanaei 3x-UI instance (or 0 to go back):"
    read -r INSTANCE_DOMAIN

    if [ "$INSTANCE_DOMAIN" = "0" ]; then
        return
    fi

    if ! docker_3xui_valid_domain "$INSTANCE_DOMAIN"; then
        echo
        echo "Error: Invalid domain format."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_web_base_path; then
        echo
        echo "Installation cancelled because Web Base Path configuration was cancelled."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Preparing Instance $INSTANCE_ID..."

    if ! docker_3xui_instance_prepare_for_install         "$INSTANCE_ID"         "$INSTANCE_DOMAIN"; then

        echo
        echo "Installation cancelled because the Instance could not be prepared."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Instance $INSTANCE_ID is ready."
    echo "Domain : $DOCKER_3XUI_DOMAIN"
    echo "Panel  : $DOCKER_3XUI_PANEL_PORT"
    echo "API    : $DOCKER_3XUI_API_PORT"
    echo "Sub    : $DOCKER_3XUI_SUBSCRIPTION_PORT"
    echo "Metrics: $DOCKER_3XUI_METRICS_PORT"
    echo "Web Base Path: $DOCKER_3XUI_WEB_BASE_PATH"
    echo

    # Re-apply the Instance runtime context explicitly before any
    # installation-state checks. This prevents the legacy "3xui"
    # container name from being used for a new Instance.
    if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID"; then
        echo
        echo "ERROR: Failed to restore Instance $INSTANCE_ID runtime context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if docker_3xui_is_installed; then
        echo "3x-UI Docker is already installed."
        echo
        echo "Container: $DOCKER_3XUI_CONTAINER"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_load_compat; then
        echo
        echo "Installation cancelled because the compatibility helper"
        echo "could not be loaded."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    # Instance context was prepared above.
    # Port allocation and domain validation are handled by the instance layer.
    if ! docker_3xui_instance_load_state "$INSTANCE_ID"; then
        echo
        echo "Error: Failed to load Instance $INSTANCE_ID state."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID"; then
        echo
        echo "Error: Failed to apply Instance $INSTANCE_ID runtime context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Using Instance $DOCKER_3XUI_INSTANCE_ID:"
    echo "  Domain        : $DOCKER_3XUI_DOMAIN"
    echo "  Container     : $DOCKER_3XUI_CONTAINER"
    echo "  Panel Port    : $DOCKER_3XUI_PANEL_PORT"
    echo "  API Port      : $DOCKER_3XUI_API_PORT"
    echo "  Subscription  : $DOCKER_3XUI_SUBSCRIPTION_PORT"
    echo "  Metrics       : $DOCKER_3XUI_METRICS_PORT"
    echo "  Data Dir      : $DOCKER_3XUI_DIR"
    echo

    echo
    echo "3x-UI installation plan:"
    echo
    echo "Image        : $DOCKER_3XUI_IMAGE"
    echo "Container    : $DOCKER_3XUI_CONTAINER"
    echo "Network      : host"
    echo "Panel Port   : $DOCKER_3XUI_PANEL_PORT"
    echo "Subscription: $DOCKER_3XUI_SUBSCRIPTION_PORT"
    echo "Metrics      : $DOCKER_3XUI_METRICS_PORT"
    echo "Web Base Path: $DOCKER_3XUI_WEB_BASE_PATH"
    echo "Domain       : $DOCKER_3XUI_DOMAIN"
    echo "Data Dir     : $DOCKER_3XUI_DIR"
    echo "Database     : $DOCKER_3XUI_DIR/db"
    echo "Certificates : $DOCKER_3XUI_DIR/cert"
    echo
    echo "Note:"
    echo "  - Existing X-UI/PRO ports are not changed."
    echo "  - Subscription and Metrics are kept on localhost."
    echo "  - Nginx and SSL are configured automatically after installation."
    echo

    echo
    echo "======================================"
    echo "   Continue with installation?"
    echo "======================================"
    echo
    echo "Press Enter or type y to continue."
    echo "Type n to cancel."
    echo

    echo "Continue [Y/n]:"
    read -r CONFIRM

    case "$CONFIRM" in
        ""|y|Y|yes|YES)
            ;;
        n|N|no|NO)
            echo
            echo "Installation cancelled."
            sleep 1
            return
            ;;
        *)
            echo
            echo "Invalid selection."
            echo "Installation cancelled."
            sleep 1
            return
            ;;
    esac

    echo
    echo "Creating 3x-UI directories..."

    mkdir -p \
        "$DOCKER_3XUI_DIR/db" \
        "$DOCKER_3XUI_DIR/cert" || {
        echo "Error: Failed to create 3x-UI directories."
        read -rp "Press Enter to return..."
        return
    }

    echo "Creating Docker Compose file..."

    cat > "$DOCKER_3XUI_COMPOSE_FILE" <<EOF
services:
  3xui:
    image: $DOCKER_3XUI_IMAGE
    container_name: $DOCKER_3XUI_CONTAINER

    cap_add:
      - NET_ADMIN
      - NET_RAW

    volumes:
      - $DOCKER_3XUI_DIR/db:/etc/x-ui/
      - $DOCKER_3XUI_DIR/cert:/root/cert/

    environment:
      XRAY_VMESS_AEAD_FORCED: "false"
      XUI_ENABLE_FAIL2BAN: "true"

    tty: true
    network_mode: host
    restart: unless-stopped
EOF

    if [ ! -s "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        echo "Error: Docker Compose file was not created."
        echo "Installation cancelled."
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Pulling 3x-UI Docker image..."

    if ! docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" pull; then
        echo
        echo "Error: Failed to pull 3x-UI image."
        echo "Installation was not completed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Starting 3x-UI container..."

    if ! docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d; then
        echo
        echo "Error: Failed to start 3x-UI container."
        echo
        echo "Docker Compose status:"
        docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" ps || true
        echo
        echo "Container logs:"
        docker logs "$DOCKER_3XUI_CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Verifying 3x-UI container..."
    sleep 3

    if ! docker_3xui_is_running; then
        echo
        echo "ERROR: 3x-UI container is not running."
        echo
        docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" ps || true
        echo
        docker logs "$DOCKER_3XUI_CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    DB_FILE="$DOCKER_3XUI_DIR/db/x-ui.db"

    echo
    echo "Waiting for 3x-UI database..."

    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ -s "$DB_FILE" ]; then
            break
        fi
        sleep 1
    done

    if [ ! -s "$DB_FILE" ]; then
        echo "ERROR: 3x-UI database was not created:"
        echo "$DB_FILE"
        echo
        docker logs "$DOCKER_3XUI_CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Applying Sanaei compatibility settings..."
    echo

    # Ensure the compatibility layer uses the ports reserved for this instance.
    if ! docker_3xui_instance_apply_compat_context "$INSTANCE_ID"; then
        echo
        echo "ERROR: Failed to apply Instance $INSTANCE_ID compatibility context."
        echo "The container will be stopped to avoid leaving a partial configuration."
        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Instance compatibility ports:"
    echo "  Panel        : $DOCKER_3XUI_COMPAT_PANEL_PORT"
    echo "  API          : $DOCKER_3XUI_COMPAT_API_PORT"
    echo "  Subscription : $DOCKER_3XUI_COMPAT_SUB_PORT"
    echo "  Metrics      : $DOCKER_3XUI_COMPAT_METRICS_PORT"
    echo

    if ! docker_3xui_compat_configure \
        "$DB_FILE" \
        "$DOCKER_3XUI_DOMAIN" \
        "$DOCKER_3XUI_WEB_BASE_PATH" \
        "$DOCKER_3XUI_CONTAINER"; then

        echo
        echo "ERROR: Compatibility configuration failed."
        echo "The container will be stopped to avoid leaving a partial configuration."
        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_save_compat_state \
        "$DOCKER_3XUI_DOMAIN" \
        "$DOCKER_3XUI_COMPAT_SUB_PORT" \
        "$DOCKER_3XUI_COMPAT_METRICS_PORT" \
        "$DOCKER_3XUI_COMPAT_API_PORT" \
        "$DOCKER_3XUI_WEB_BASE_PATH"; then

        echo
        echo "ERROR: Failed to save 3x-UI compatibility state."
        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Restarting 3x-UI to apply Panel and Xray settings..."

    if ! docker restart "$DOCKER_3XUI_CONTAINER" >/dev/null; then
        echo
        echo "ERROR: Failed to restart 3x-UI after compatibility configuration."
        echo
        docker logs "$DOCKER_3XUI_CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    sleep 3

    echo
    echo "Verifying final 3x-UI listeners..."

    if ! docker_3xui_port_is_in_use "$DOCKER_3XUI_PANEL_PORT"; then
        echo "ERROR: Panel port $DOCKER_3XUI_PANEL_PORT is not listening."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_port_is_in_use "$DOCKER_3XUI_COMPAT_API_PORT"; then
        echo "ERROR: Xray API port $DOCKER_3XUI_COMPAT_API_PORT is not listening."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_compat_verify_api \
        "$DB_FILE" \
        "$DOCKER_3XUI_COMPAT_API_PORT"; then

        echo "ERROR: Xray API configuration verification failed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_port_is_in_use "$DOCKER_3XUI_COMPAT_SUB_PORT"; then
        echo "ERROR: Subscription port $DOCKER_3XUI_COMPAT_SUB_PORT is not listening."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    METRICS_CHECK_PORT="$(docker_3xui_compat_get_metrics_port "$DB_FILE" || true)"

    if [ "$METRICS_CHECK_PORT" != "$DOCKER_3XUI_COMPAT_METRICS_PORT" ]; then
        echo "ERROR: Metrics configuration verification failed."
        echo "Expected: 127.0.0.1:$DOCKER_3XUI_COMPAT_METRICS_PORT"
        echo "Detected : ${METRICS_CHECK_PORT:-Not detected}"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "All Instance $INSTANCE_ID listeners verified successfully."
    echo "  Panel        : $DOCKER_3XUI_PANEL_PORT"
    echo "  API          : $DOCKER_3XUI_COMPAT_API_PORT"
    echo "  Subscription : $DOCKER_3XUI_COMPAT_SUB_PORT"
    echo "  Metrics      : $DOCKER_3XUI_COMPAT_METRICS_PORT"
    echo
    echo
    echo "Configuring Nginx / SSL public access..."
    echo

    if ! docker_3xui_load_nginx; then
        echo
        echo "WARNING: Sanaei Nginx / SSL module could not be loaded."
        echo "3x-UI installation completed, but public HTTPS access was not configured."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_nginx_setup 1; then
        echo
        echo "WARNING: Sanaei Nginx / SSL configuration failed."
        echo "3x-UI installation completed, but public HTTPS access was not configured."
        echo
        echo "You can retry it later from:"
        echo "3x-UI Docker Management > 12) Nginx / SSL Configuration"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "======================================"
    echo "      3x-UI Installation OK"
    echo "======================================"
    echo
    echo "Container     : $DOCKER_3XUI_CONTAINER"
    echo "Status        : Running"
    echo "Image         : $DOCKER_3XUI_IMAGE"
    echo "Network       : host"
    echo "Panel Port    : $DOCKER_3XUI_PANEL_PORT"
    echo "Subscription  : $DOCKER_3XUI_COMPAT_SUB_PORT"
    echo "Metrics       : $DOCKER_3XUI_COMPAT_METRICS_PORT"
    echo "Web Base Path : $DOCKER_3XUI_WEB_BASE_PATH"
    echo "Domain        : $DOMAIN"
    echo "Data Dir      : $DOCKER_3XUI_DIR/db"
    echo "Cert Dir      : $DOCKER_3XUI_DIR/cert"
    echo
    echo "Panel URL:"
    if [ "$DOCKER_3XUI_WEB_BASE_PATH" = "/" ]; then
        echo "https://$DOMAIN/"
    else
        echo "https://$DOMAIN$DOCKER_3XUI_WEB_BASE_PATH"
    fi
    echo
    echo "Subscription URI:"
    echo "https://$DOMAIN/sub/"
    echo
    echo "Nginx:"
    echo "Configured automatically."
    echo "SSL: Let's Encrypt"
    echo
    echo "Docker Compose:"
    echo "$DOCKER_3XUI_COMPOSE_FILE"
    echo
    echo "Compatibility state:"
    echo "$DOCKER_3XUI_COMPAT_ENV"
    echo
        echo "Installation completed successfully."
    echo
    # The Smite unified installer must continue to the private DB
    # attachment and Gateway/Pairing stages in the SAME menu choice.
    # Only the scoped caller opts out of the legacy PTY relaunch.
    # The ordinary standalone Docker/Sanaei installer remains unchanged.
    if [ "${UOPTI_SMITE_UNIFIED_RETURN_TO_CALLER:-0}" = 1 ]; then
        echo "SANAEI_INSTALL=COMPLETE_RETURN_TO_SMITE"
        return 0
    fi

    echo "Press Enter to reload U-OPTI in a fresh terminal..."
    read -r

    # -----------------------------------------------------------------------
    # PTY-level relaunch.
    #
    # `script -qefc CMD /dev/null` starts CMD inside a brand-new pseudo-TTY.
    # This completely resets the terminal state left behind by:
    #   - apt / dpkg
    #   - docker compose
    #   - certbot
    #   - the 3x-UI panel installer
    #
    # Combined with the --menu docker flag, the fresh U-OPTI process skips
    # the main menu and lands directly on the Docker Management submenu.
    #
    # The outer exec replaces the current shell so that when the inner
    # U-OPTI exits, control returns cleanly to the user's SSH session.
    # -----------------------------------------------------------------------
    exec script -qefc "/usr/local/bin/u-opti --menu docker" /dev/null
}

docker_3xui_start() {
    clear

    echo "======================================"
    echo "       Start 3x-UI Instance"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        return
    fi

    if ! docker_3xui_instance_apply_runtime_context "$DOCKER_3XUI_SELECTED_INSTANCE_ID" >/dev/null 2>&1; then
        echo "Error: Failed to load selected Instance context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    local INSTANCE_ID="$DOCKER_3XUI_SELECTED_INSTANCE_ID"
    local CONTAINER="$DOCKER_3XUI_INSTANCE_CONTAINER"
    local DOMAIN="$DOCKER_3XUI_INSTANCE_DOMAIN"

    echo
    echo "Instance       : $INSTANCE_ID"
    echo "Domain         : ${DOMAIN:-Unknown}"
    echo "Container      : ${CONTAINER:-Unknown}"
    echo

    if ! docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER"; then
        echo "Error: Container is not installed for Instance $INSTANCE_ID."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)" = "running" ]; then
        echo "3x-UI Instance $INSTANCE_ID is already running."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Starting 3x-UI Instance $INSTANCE_ID..."
    echo

    if ! docker start "$CONTAINER" >/dev/null; then
        echo "Error: Failed to start Instance $INSTANCE_ID container."
        echo
        docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    sleep 2

    if [ "$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)" != "running" ]; then
        echo
        echo "ERROR: 3x-UI Instance $INSTANCE_ID did not remain running."
        echo
        docker inspect "$CONTAINER" \
            --format 'Status: {{.State.Status}}\nStarted: {{.State.StartedAt}}' 2>/dev/null || true
        echo
        docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "3x-UI Instance $INSTANCE_ID started successfully."
    echo "Status: Running"
    echo

    read -rp "Press Enter to return..."
}

docker_3xui_stop() {
    clear
    echo "======================================"
    echo "       Stop 3x-UI Instance"
    echo "======================================"
    echo
    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."; echo; read -rp "Press Enter to return..."; return
    fi
    if ! docker_3xui_select_instance; then return; fi
    local INSTANCE_ID="${DOCKER_3XUI_SELECTED_INSTANCE_ID:-}"
    local CONTAINER="${DOCKER_3XUI_INSTANCE_CONTAINER:-}"
    local DOMAIN="${DOCKER_3XUI_INSTANCE_DOMAIN:-}"
    if [ -z "$INSTANCE_ID" ] || [ -z "$CONTAINER" ]; then
        echo "ERROR: Selected Instance context is incomplete."; echo; read -rp "Press Enter to return..."; return
    fi
    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."; echo; read -rp "Press Enter to return..."; return
    fi
    local container_status
    container_status="$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)"
    if [ -z "$container_status" ]; then
        echo "Error: Container $CONTAINER was not found."; echo; read -rp "Press Enter to return..."; return
    fi
    if [ "$container_status" != "running" ]; then
        echo; echo "Instance       : $INSTANCE_ID"; echo "Domain         : ${DOMAIN:-Unknown}"; echo "Container      : $CONTAINER"; echo "Status         : ${container_status:-Unknown}"; echo
        echo "3x-UI Instance $INSTANCE_ID is already stopped."; echo; read -rp "Press Enter to return..."; return
    fi
    echo; echo "Instance       : $INSTANCE_ID"; echo "Domain         : ${DOMAIN:-Unknown}"; echo "Container      : $CONTAINER"; echo; echo "Stopping 3x-UI Instance $INSTANCE_ID..."; echo
    if ! docker stop "$CONTAINER" >/dev/null; then
        echo "Error: Failed to stop Instance $INSTANCE_ID container."; echo; read -rp "Press Enter to return..."; return
    fi
    sleep 1
    container_status="$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)"
    if [ "$container_status" = "running" ]; then
        echo "ERROR: 3x-UI Instance $INSTANCE_ID container is still running."; echo; read -rp "Press Enter to return..."; return
    fi
    echo "3x-UI Instance $INSTANCE_ID stopped successfully."
    echo "Status: ${container_status:-stopped}"
    echo
    read -rp "Press Enter to return..."
}


docker_3xui_change_panel_port_restore() {
    local INSTANCE_ID="$1"
    local CONTAINER="$2"
    local WAS_RUNNING="$3"
    local BACKUP_DIR="$4"
    local STATE_FILE="$5"
    local COMPAT_FILE="$6"
    local DB_FILE="$7"
    local NGINX_SITE="$8"
    local NGINX_MANAGED="$9"
    local NGINX_ENABLED_LINK="${10}"
    local NGINX_WAS_ENABLED="${11}"
    local rollback_ok=1

    echo
    echo "Starting automatic rollback..."

    if docker ps --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER"; then
        docker stop "$CONTAINER" >/dev/null 2>&1 || true
    fi

    if [ -f "$BACKUP_DIR/x-ui.db" ]; then
        cp -f "$BACKUP_DIR/x-ui.db" "$DB_FILE" || rollback_ok=0
    else
        rollback_ok=0
    fi

    if [ -f "$BACKUP_DIR/state.env" ]; then
        cp -f "$BACKUP_DIR/state.env" "$STATE_FILE" || rollback_ok=0
    else
        rollback_ok=0
    fi

    if [ -f "$BACKUP_DIR/compat.env" ]; then
        cp -f "$BACKUP_DIR/compat.env" "$COMPAT_FILE" || rollback_ok=0
    else
        rollback_ok=0
    fi

    if [ "$NGINX_MANAGED" = "1" ]; then
        if [ -f "$BACKUP_DIR/nginx-site.conf" ]; then
            cp -f "$BACKUP_DIR/nginx-site.conf" "$NGINX_SITE" || rollback_ok=0
        else
            rollback_ok=0
        fi

        if [ "$NGINX_WAS_ENABLED" = "1" ]; then
            ln -sfn "$NGINX_SITE" "$NGINX_ENABLED_LINK" || rollback_ok=0
        else
            rm -f "$NGINX_ENABLED_LINK" || rollback_ok=0
        fi

        if ! nginx -t >/dev/null 2>&1; then
            rollback_ok=0
        elif ! systemctl reload nginx >/dev/null 2>&1; then
            rollback_ok=0
        fi
    fi

    if [ "$WAS_RUNNING" = "1" ]; then
        if ! docker start "$CONTAINER" >/dev/null 2>&1; then
            rollback_ok=0
        fi
    fi

    docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1 || true

    if [ "$rollback_ok" = "1" ]; then
        echo "Rollback completed successfully."
        return 0
    fi

    echo "WARNING: Automatic rollback was not fully successful."
    echo "Safety backup retained at:"
    echo "$BACKUP_DIR"
    return 1
}


docker_3xui_change_panel_port() {
    clear

    echo "======================================"
    echo "       Change 3x-UI Panel Port"
    echo "======================================"
    echo

    if [ "$EUID" -ne 0 ]; then
        echo "Error: Root privileges are required."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! command -v sqlite3 >/dev/null 2>&1; then
        echo "Error: sqlite3 is required."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        return
    fi

    local INSTANCE_ID="${DOCKER_3XUI_SELECTED_INSTANCE_ID:-}"

    if [ -z "$INSTANCE_ID" ] ||
       ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1; then
        echo "ERROR: Failed to load selected Instance context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    local CONTAINER="$DOCKER_3XUI_CONTAINER"
    local DOMAIN="$DOCKER_3XUI_DOMAIN"
    local OLD_PORT="$DOCKER_3XUI_PANEL_PORT"
    local API_PORT="$DOCKER_3XUI_API_PORT"
    local SUB_PORT="$DOCKER_3XUI_SUBSCRIPTION_PORT"
    local METRICS_PORT="$DOCKER_3XUI_METRICS_PORT"
    local STATE_FILE="$DOCKER_3XUI_INSTANCE_STATE_FILE"
    local COMPAT_FILE="$DOCKER_3XUI_COMPAT_ENV"
    local DB_FILE="$DOCKER_3XUI_DIR/db/x-ui.db"
    local WEB_BASE_PATH="/"
    local NEW_PORT=""
    local CONTAINER_STATUS=""
    local WAS_RUNNING=0
    local TIMESTAMP=""
    local BACKUP_DIR=""
    local NGINX_MANAGED=0
    local NGINX_SITE=""
    local NGINX_ENABLED_LINK=""
    local NGINX_WAS_ENABLED=0
    local PANEL_READY=0
    local DETECTED_PORT=""
    local i

    if [ -z "$CONTAINER" ] || [ -z "$DOMAIN" ] || [ -z "$OLD_PORT" ] ||
       [ -z "$API_PORT" ] || [ -z "$SUB_PORT" ] || [ -z "$METRICS_PORT" ]; then
        echo "ERROR: Selected Instance state is incomplete."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER"; then
        echo "Error: Container $CONTAINER is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ ! -s "$DB_FILE" ]; then
        echo "Error: 3x-UI database was not found:"
        echo "$DB_FILE"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ ! -s "$STATE_FILE" ]; then
        echo "Error: Instance state was not found:"
        echo "$STATE_FILE"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ ! -s "$COMPAT_FILE" ]; then
        echo "Error: Instance compatibility state was not found:"
        echo "$COMPAT_FILE"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    WEB_BASE_PATH="$(sed -n 's/^WEB_BASE_PATH=//p' "$COMPAT_FILE" | head -n 1)"
    [ -n "$WEB_BASE_PATH" ] || WEB_BASE_PATH="/"

    CONTAINER_STATUS="$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)"
    if [ "$CONTAINER_STATUS" = "running" ]; then
        WAS_RUNNING=1
    fi

    echo "Instance       : $INSTANCE_ID"
    echo "Domain         : $DOMAIN"
    echo "Container      : $CONTAINER"
    echo "Current Port   : $OLD_PORT"
    echo "Web Base Path  : $WEB_BASE_PATH"
    echo "Status         : ${CONTAINER_STATUS:-Unknown}"
    echo
    echo "Enter new Panel Port [1-65535]"
    echo "0) Cancel"
    echo
    read -r NEW_PORT

    if [ "$NEW_PORT" = "0" ]; then
        return
    fi

    if [[ ! "$NEW_PORT" =~ ^[0-9]+$ ]] ||
       [ "$NEW_PORT" -lt 1 ] || [ "$NEW_PORT" -gt 65535 ]; then
        echo
        echo "Error: Invalid Panel Port."
        echo "Expected a number between 1 and 65535."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$NEW_PORT" = "$OLD_PORT" ]; then
        echo
        echo "Panel Port is already set to $OLD_PORT."
        echo "No changes were made."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_instance_port_available "$NEW_PORT"; then
        echo
        echo "ERROR: Port $NEW_PORT/tcp is not available."
        echo "It is already listening or reserved by another U-OPTI / X-UI service."
        echo
        ss -lntp 2>/dev/null | grep -E ":${NEW_PORT}[[:space:]]" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_load_compat; then
        echo
        echo "ERROR: 3x-UI compatibility helper could not be loaded."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if docker_3xui_load_nginx >/dev/null 2>&1; then
        if docker_3xui_nginx_load_compat >/dev/null 2>&1; then
            NGINX_SITE="$(docker_3xui_nginx_site_path)"

            if [ -f "$NGINX_SITE" ]; then
                if ! docker_3xui_nginx_site_is_managed "$NGINX_SITE"; then
                    echo
                    echo "ERROR: Existing Nginx site is not managed by U-OPTI:"
                    echo "$NGINX_SITE"
                    echo "Panel Port was not changed."
                    echo
                    read -rp "Press Enter to return..."
                    return
                fi

                if ! command -v nginx >/dev/null 2>&1 || ! nginx -t >/dev/null 2>&1; then
                    echo
                    echo "ERROR: Existing Nginx configuration is not healthy."
                    echo "Fix Nginx before changing the Panel Port."
                    echo
                    read -rp "Press Enter to return..."
                    return
                fi

                NGINX_MANAGED=1
                NGINX_ENABLED_LINK="/etc/nginx/sites-enabled/$(basename "$NGINX_SITE")"
                if [ -L "$NGINX_ENABLED_LINK" ]; then
                    NGINX_WAS_ENABLED=1
                fi
            fi
        fi
    fi

    echo
    echo "Change plan:"
    echo "  Instance       : $INSTANCE_ID"
    echo "  Old Panel Port : $OLD_PORT"
    echo "  New Panel Port : $NEW_PORT"
    echo "  Sanaei DB      : Update webListen/webPort"
    echo "  U-OPTI State   : Update state.env and compat.env"
    if [ "$NGINX_MANAGED" = "1" ]; then
        echo "  Nginx          : Update U-OPTI managed proxy"
    else
        echo "  Nginx          : No managed site detected; no Nginx file will be changed"
    fi
    if [ "$WAS_RUNNING" = "1" ]; then
        echo "  Container      : Stop, apply, start, verify"
    else
        echo "  Container      : Remains stopped after the change"
    fi
    echo "  Rollback       : Automatic on failure"
    echo
    read -rp "Apply this Panel Port change? [y/N]: " CONFIRM

    case "$CONFIRM" in
        y|Y|yes|YES)
            ;;
        *)
            echo
            echo "Panel Port change cancelled."
            sleep 1
            return
            ;;
    esac

    TIMESTAMP="$(date '+%Y%m%d-%H%M%S-%N')"
    BACKUP_DIR="/root/u-opti-backups/3x-ui/instances/$INSTANCE_ID/$TIMESTAMP-pre-port-change"

    if ! mkdir -p "$BACKUP_DIR"; then
        echo
        echo "ERROR: Failed to create safety backup directory."
        echo "Panel Port was not changed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! cp -a "$STATE_FILE" "$BACKUP_DIR/state.env" ||
       ! cp -a "$COMPAT_FILE" "$BACKUP_DIR/compat.env" ||
       ! cp -a "$DB_FILE" "$BACKUP_DIR/x-ui.db"; then
        echo
        echo "ERROR: Failed to create the required safety backup."
        echo "Panel Port was not changed."
        echo "Backup directory: $BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$NGINX_MANAGED" = "1" ]; then
        if ! cp -a "$NGINX_SITE" "$BACKUP_DIR/nginx-site.conf"; then
            echo
            echo "ERROR: Failed to back up the Nginx site."
            echo "Panel Port was not changed."
            echo "Backup directory: $BACKUP_DIR"
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    chmod 600 "$BACKUP_DIR"/* 2>/dev/null || true

    echo
    echo "Safety backup created:"
    echo "$BACKUP_DIR"

    if [ "$WAS_RUNNING" = "1" ]; then
        echo
        echo "Stopping 3x-UI Instance $INSTANCE_ID..."
        if ! docker stop "$CONTAINER" >/dev/null; then
            echo "ERROR: Failed to stop $CONTAINER."
            echo "No configuration was changed."
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo
    echo "Updating Sanaei Panel Port..."

    if ! docker_3xui_compat_configure_panel "$DB_FILE" "$NEW_PORT" ||
       ! docker_3xui_compat_verify_panel "$DB_FILE" "$NEW_PORT"; then
        echo "ERROR: Failed to update/verify Sanaei Panel Port."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Updating U-OPTI Instance state..."

    if ! docker_3xui_instance_save_state \
        "$INSTANCE_ID" \
        "$DOMAIN" \
        "$NEW_PORT" \
        "$API_PORT" \
        "$SUB_PORT" \
        "$METRICS_PORT"; then

        echo "ERROR: Failed to update Instance state."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1; then
        echo "ERROR: Failed to reload updated Instance state."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_save_compat_state \
        "$DOMAIN" \
        "$SUB_PORT" \
        "$METRICS_PORT" \
        "$API_PORT" \
        "$WEB_BASE_PATH"; then

        echo "ERROR: Failed to update compatibility state."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$NGINX_MANAGED" = "1" ]; then
        echo "Updating U-OPTI managed Nginx proxy..."

        if ! docker_3xui_nginx_load_compat >/dev/null 2>&1 ||
           ! docker_3xui_nginx_write_site; then

            echo "ERROR: Failed to update the U-OPTI Nginx site."
            docker_3xui_change_panel_port_restore \
                "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
                "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
                "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
            echo
            read -rp "Press Enter to return..."
            return
        fi

        if [ "$NGINX_WAS_ENABLED" != "1" ]; then
            rm -f "$NGINX_ENABLED_LINK" || true
            if ! nginx -t >/dev/null 2>&1 || ! systemctl reload nginx >/dev/null 2>&1; then
                echo "ERROR: Failed to preserve the previous Nginx enabled/disabled state."
                docker_3xui_change_panel_port_restore \
                    "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
                    "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
                    "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
                echo
                read -rp "Press Enter to return..."
                return
            fi
        fi
    fi

    if [ "$WAS_RUNNING" = "1" ]; then
        echo "Starting 3x-UI Instance $INSTANCE_ID..."

        if ! docker start "$CONTAINER" >/dev/null; then
            echo "ERROR: Failed to start $CONTAINER after changing the Panel Port."
            docker_3xui_change_panel_port_restore \
                "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
                "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
                "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
            echo
            read -rp "Press Enter to return..."
            return
        fi

        echo "Verifying Panel listener..."

        for i in $(seq 1 15); do
            if docker_3xui_instance_port_listening "$NEW_PORT"; then
                PANEL_READY=1
                break
            fi
            sleep 1
        done

        if [ "$PANEL_READY" != "1" ]; then
            echo "ERROR: Panel is not listening on $NEW_PORT after startup."
            docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
            docker_3xui_change_panel_port_restore \
                "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
                "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
                "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
            echo
            read -rp "Press Enter to return..."
            return
        fi

        DETECTED_PORT="$(
            docker exec "$CONTAINER" sh -c \
                'command -v x-ui >/dev/null 2>&1 && x-ui settings' 2>/dev/null |
                sed -n 's/^port:[[:space:]]*//p' |
                head -n 1
        )"

        if [ -n "$DETECTED_PORT" ] && [ "$DETECTED_PORT" != "$NEW_PORT" ]; then
            echo "ERROR: Sanaei reports Panel Port $DETECTED_PORT instead of $NEW_PORT."
            docker_3xui_change_panel_port_restore \
                "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
                "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
                "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    if ! docker_3xui_instance_load_state "$INSTANCE_ID" >/dev/null 2>&1 ||
       [ "$DOCKER_3XUI_INSTANCE_PANEL_PORT" != "$NEW_PORT" ]; then

        echo "ERROR: Final U-OPTI state verification failed."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$(sed -n 's/^PANEL_PORT=//p' "$COMPAT_FILE" | head -n 1)" != "$NEW_PORT" ]; then
        echo "ERROR: Final compatibility state verification failed."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_compat_verify_panel "$DB_FILE" "$NEW_PORT"; then
        echo "ERROR: Final Sanaei database verification failed."
        docker_3xui_change_panel_port_restore \
            "$INSTANCE_ID" "$CONTAINER" "$WAS_RUNNING" "$BACKUP_DIR" \
            "$STATE_FILE" "$COMPAT_FILE" "$DB_FILE" \
            "$NGINX_SITE" "$NGINX_MANAGED" "$NGINX_ENABLED_LINK" "$NGINX_WAS_ENABLED" || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "======================================"
    echo "       Panel Port Change OK"
    echo "======================================"
    echo
    echo "Instance        : $INSTANCE_ID"
    echo "Domain          : $DOMAIN"
    echo "Container       : $CONTAINER"
    echo "Old Panel Port  : $OLD_PORT"
    echo "New Panel Port  : $NEW_PORT"
    if [ "$WAS_RUNNING" = "1" ]; then
        echo "Panel           : Listening on $NEW_PORT"
    else
        echo "Panel           : Container remains stopped"
    fi
    if [ "$NGINX_MANAGED" = "1" ]; then
        echo "Nginx           : Updated and validated"
    else
        echo "Nginx           : No managed site detected"
    fi
    echo "Rollback Backup : $BACKUP_DIR"
    echo
    echo "Subscription, Metrics, API port and Web Base Path were not changed."
    echo

    read -rp "Press Enter to return..."
}

docker_3xui_restart() {
    clear

    echo "======================================"
    echo "       Restart 3x-UI Instance"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        return
    fi

    local INSTANCE_ID="${DOCKER_3XUI_SELECTED_INSTANCE_ID:-}"
    local CONTAINER="${DOCKER_3XUI_INSTANCE_CONTAINER:-}"
    local DOMAIN="${DOCKER_3XUI_INSTANCE_DOMAIN:-}"

    if [[ -z "$INSTANCE_ID" || -z "$CONTAINER" ]]; then
        echo "ERROR: Selected 3x-UI Instance context is incomplete."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$CONTAINER"; then
        echo "Instance       : $INSTANCE_ID"
        echo "Domain         : ${DOMAIN:-Unknown}"
        echo "Container      : $CONTAINER"
        echo
        echo "Error: 3x-UI Instance container is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Instance       : $INSTANCE_ID"
    echo "Domain         : ${DOMAIN:-Unknown}"
    echo "Container      : $CONTAINER"
    echo
    echo "Restarting 3x-UI Instance $INSTANCE_ID..."
    echo

    if ! docker restart "$CONTAINER" >/dev/null; then
        echo "Error: Failed to restart Instance $INSTANCE_ID container."
        echo
        docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    sleep 2

    if [ "$(docker inspect "$CONTAINER" --format '{{.State.Status}}' 2>/dev/null || true)" != "running" ]; then
        echo
        echo "ERROR: 3x-UI Instance $INSTANCE_ID did not remain running after restart."
        echo
        docker inspect "$CONTAINER" \
            --format 'Status: {{.State.Status}}
Started: {{.State.StartedAt}}' 2>/dev/null || true
        echo
        docker logs "$CONTAINER" 2>&1 | tail -n 50 || true
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "3x-UI Instance $INSTANCE_ID restarted successfully."
    echo "Status: Running"
    echo

    read -rp "Press Enter to return..."
}

docker_3xui_update() {
    clear

    echo "======================================"
    echo "       Update 3x-UI Instance"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        echo
        echo "Update cancelled."
        read -rp "Press Enter to return..."
        return
    fi

    INSTANCE_ID="$DOCKER_3XUI_SELECTED_INSTANCE_ID"

    if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1; then
        echo
        echo "ERROR: Failed to load Instance $INSTANCE_ID runtime context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    CONTAINER="$DOCKER_3XUI_CONTAINER"
    COMPOSE_FILE="$DOCKER_3XUI_COMPOSE_FILE"
    DATA_DIR="$DOCKER_3XUI_DIR"
    local saved_panel_path=""
    if [ -f "$DOCKER_3XUI_COMPAT_ENV" ]; then
        saved_panel_path="$(sed -n 's/^WEB_BASE_PATH=//p' "$DOCKER_3XUI_COMPAT_ENV")"
    fi

    echo
    echo "Instance       : $INSTANCE_ID"
    echo "Domain         : ${DOCKER_3XUI_DOMAIN:-Unknown}"
    echo "Container      : $CONTAINER"
    echo "Data Directory : $DATA_DIR"
    echo "Compose File   : $COMPOSE_FILE"
    echo

    if ! docker compose version >/dev/null 2>&1; then
        echo "Error: Docker Compose plugin is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ ! -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        echo "Error: Docker Compose file was not found:"
        echo "$DOCKER_3XUI_COMPOSE_FILE"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    CURRENT_IMAGE=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Config.Image}}' 2>/dev/null || true)

    CURRENT_IMAGE_ID=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Image}}' 2>/dev/null || true)

    CURRENT_STATUS=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.State.Status}}' 2>/dev/null || true)

    if [ -z "$CURRENT_IMAGE" ] || [ -z "$CURRENT_IMAGE_ID" ]; then
        echo "Error: Unable to determine the current 3x-UI image."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Current Image : $CURRENT_IMAGE"
    echo "Container     : $DOCKER_3XUI_CONTAINER"
    echo "Status        : ${CURRENT_STATUS:-Unknown}"
    echo

    echo "3x-UI Docker update will:"
    echo "  1. Create a backup of the current 3x-UI data and Compose file."
    echo "  2. Pull the latest Docker image."
    echo "  3. Recreate the container using the existing persistent data."
    echo "  4. Verify the new container and panel port."
    echo "  5. Restore the previous image automatically if the update fails."
    echo

    read -rp "Continue with 3x-UI update? [y/N]: " CONFIRM

    case "$CONFIRM" in
        y|Y|yes|YES)
            ;;
        *)
            echo
            echo "Update cancelled."
            sleep 1
            return
            ;;
    esac

    TIMESTAMP=$(date '+%Y%m%d-%H%M%S-%N')
    UPDATE_BACKUP_DIR="$DOCKER_3XUI_DIR/backups/$TIMESTAMP-pre-update"
    ROLLBACK_IMAGE="u-opti/3x-ui-rollback:$TIMESTAMP"

    echo
    echo "Creating update backup..."

    if ! mkdir -p "$UPDATE_BACKUP_DIR"; then
        echo "Error: Failed to create update backup directory."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        if ! cp -f "$DOCKER_3XUI_COMPOSE_FILE" "$UPDATE_BACKUP_DIR/docker-compose.yml"; then
            echo "Error: Failed to back up Docker Compose file."
            rm -rf "$UPDATE_BACKUP_DIR"
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo "Backing up database..."

    if ! tar -C "$DOCKER_3XUI_DIR" \
        -czf "$UPDATE_BACKUP_DIR/db.tar.gz" \
        db; then
        echo "Error: Failed to back up the 3x-UI database."
        rm -rf "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Backing up certificates..."

    if ! tar -C "$DOCKER_3XUI_DIR" \
        -czf "$UPDATE_BACKUP_DIR/cert.tar.gz" \
        cert; then
        echo "Error: Failed to back up the 3x-UI certificate directory."
        rm -rf "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    cat > "$UPDATE_BACKUP_DIR/update-info.txt" <<EOF
3x-UI Container: $DOCKER_3XUI_CONTAINER
Previous Image: $CURRENT_IMAGE
Previous Image ID: $CURRENT_IMAGE_ID
Previous Status: $CURRENT_STATUS
Backup Time: $(date --iso-8601=seconds)
EOF

    chmod 700 "$UPDATE_BACKUP_DIR"
    chmod 600 "$UPDATE_BACKUP_DIR"/*

    echo
    echo "Update backup created:"
    echo "$UPDATE_BACKUP_DIR"

    echo
    echo "Preparing rollback image..."

    if ! docker tag "$CURRENT_IMAGE_ID" "$ROLLBACK_IMAGE"; then
        echo "Error: Failed to prepare rollback image."
        echo "The current container was not changed."
        rm -rf "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Pulling latest 3x-UI image..."

    if ! docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" pull; then
        echo
        echo "ERROR: Failed to pull the latest 3x-UI image."
        echo "The running container was not changed."
        docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true
        echo
        echo "Backup retained at:"
        echo "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    NEW_IMAGE_ID=$(docker image inspect "$DOCKER_3XUI_IMAGE" \
        --format '{{.Id}}' 2>/dev/null || true)

    echo
    echo "Image pull completed."

    if [ -n "$NEW_IMAGE_ID" ] && [ "$NEW_IMAGE_ID" = "$CURRENT_IMAGE_ID" ]; then
        echo "3x-UI image is already up to date."
        echo "No container recreation was required."
        docker_3xui_sync_subscription_formats "$INSTANCE_ID" ||
            echo "WARNING: Could not synchronize HTTPS subscription formats."
        docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true
        rm -rf "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Stopping current 3x-UI container..."

    if docker_3xui_is_running; then
        if ! docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null; then
            echo "ERROR: Failed to stop the current 3x-UI container."
            docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo
    echo "Recreating 3x-UI container..."

    if ! docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d --force-recreate; then
        echo
        echo "ERROR: Failed to start the new 3x-UI container."
        echo "Starting automatic rollback..."

        sed -i "s|^[[:space:]]*image:.*|    image: $ROLLBACK_IMAGE|" "$DOCKER_3XUI_COMPOSE_FILE"

        if docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d --force-recreate; then
            echo "Rollback container started successfully."
            cp -f "$UPDATE_BACKUP_DIR/docker-compose.yml" "$DOCKER_3XUI_COMPOSE_FILE"
        else
            echo "WARNING: Automatic rollback could not start the container."
            echo "Previous Compose file retained at:"
            echo "$UPDATE_BACKUP_DIR/docker-compose.yml"
        fi

        docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true

        echo
        echo "Update failed."
        echo "Backup retained at:"
        echo "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Verifying updated container..."

    sleep 3

    if ! docker_3xui_is_running ||
       { [ -n "$saved_panel_path" ] &&
         ! docker_3xui_preserve_panel_path "$DOCKER_3XUI_CONTAINER" "$DOCKER_3XUI_PANEL_PORT" "$saved_panel_path"; }; then
        echo "ERROR: Updated 3x-UI did not restore its saved panel settings."
        echo "Starting automatic rollback..."

        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true
        sed -i "s|^[[:space:]]*image:.*|    image: $ROLLBACK_IMAGE|" "$DOCKER_3XUI_COMPOSE_FILE"

        if docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d --force-recreate; then
            echo "Rollback container started successfully."
            cp -f "$UPDATE_BACKUP_DIR/docker-compose.yml" "$DOCKER_3XUI_COMPOSE_FILE"
        else
            echo "WARNING: Automatic rollback could not start the container."
            echo "Previous Compose file retained at:"
            echo "$UPDATE_BACKUP_DIR/docker-compose.yml"
        fi

        docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true

        echo
        echo "Update failed."
        echo "Backup retained at:"
        echo "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    PANEL_PORT="$DOCKER_3XUI_PANEL_PORT"

    if docker exec "$DOCKER_3XUI_CONTAINER" sh -c \
        'command -v x-ui >/dev/null 2>&1 && x-ui settings' \
        >/tmp/u-opti-3xui-update-settings.txt 2>/dev/null; then

        DETECTED_PANEL_PORT=$(sed -n 's/^port:[[:space:]]*//p' \
            /tmp/u-opti-3xui-update-settings.txt | head -n 1)

        if [ -n "$DETECTED_PANEL_PORT" ]; then
            PANEL_PORT="$DETECTED_PANEL_PORT"
        fi
    fi

    rm -f /tmp/u-opti-3xui-update-settings.txt

    if ! docker_3xui_port_is_in_use "$PANEL_PORT"; then
        echo
        echo "ERROR: Updated 3x-UI container is running, but panel port"
        echo "$PANEL_PORT is not listening."
        echo "Starting automatic rollback..."

        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true
        sed -i "s|^[[:space:]]*image:.*|    image: $ROLLBACK_IMAGE|" "$DOCKER_3XUI_COMPOSE_FILE"

        if docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d --force-recreate; then
            echo "Rollback container started successfully."
            cp -f "$UPDATE_BACKUP_DIR/docker-compose.yml" "$DOCKER_3XUI_COMPOSE_FILE"
        else
            echo "WARNING: Automatic rollback could not start the container."
            echo "Previous Compose file retained at:"
            echo "$UPDATE_BACKUP_DIR/docker-compose.yml"
        fi

        docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true

        echo
        echo "Update failed."
        echo "Backup retained at:"
        echo "$UPDATE_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    NEW_IMAGE=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Config.Image}}' 2>/dev/null || true)

    NEW_IMAGE_ID=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Image}}' 2>/dev/null || true)

    echo
    echo "======================================"
    echo "         3x-UI Update OK"
    echo "======================================"
    echo
    echo "Previous Image : $CURRENT_IMAGE"
    echo "New Image      : $NEW_IMAGE"
    echo "Container      : $DOCKER_3XUI_CONTAINER"
    echo "Status         : Running"
    echo "Panel Port     : $PANEL_PORT"
    echo
    docker_3xui_sync_subscription_formats "$INSTANCE_ID" ||
        echo "WARNING: Could not synchronize HTTPS subscription formats."
    echo "Persistent data was preserved."
    echo "Database backup:"
    echo "$UPDATE_BACKUP_DIR/db.tar.gz"
    echo
    echo "Update backup:"
    echo "$UPDATE_BACKUP_DIR"

    cat > "$UPDATE_BACKUP_DIR/update-info.txt" <<EOF
3x-UI Container: $DOCKER_3XUI_CONTAINER
Previous Image: $CURRENT_IMAGE
Previous Image ID: $CURRENT_IMAGE_ID
New Image: $NEW_IMAGE
New Image ID: $NEW_IMAGE_ID
Update Time: $(date --iso-8601=seconds)
Panel Port: $PANEL_PORT
EOF

    chmod 600 "$UPDATE_BACKUP_DIR/update-info.txt"

    docker image rm "$ROLLBACK_IMAGE" >/dev/null 2>&1 || true

    echo
    echo "Note: The previous Docker image is retained by Docker until it is"
    echo "manually removed or cleaned up."
    echo

    read -rp "Press Enter to return..."
}

docker_3xui_backup() {
    clear

    echo "======================================"
    echo "        Backup 3x-UI Instance"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker compose version >/dev/null 2>&1; then
        echo "Error: Docker Compose plugin is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_load_instance >/dev/null 2>&1; then
        echo "ERROR: 3x-UI Instance module could not be loaded."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        return
    fi

    INSTANCE_ID="$DOCKER_3XUI_SELECTED_INSTANCE_ID"

    if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1; then
        echo "ERROR: Failed to load selected Instance context."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Instance       : $DOCKER_3XUI_INSTANCE_ID"
    echo "Domain         : ${DOCKER_3XUI_INSTANCE_DOMAIN:-Unknown}"
    echo "Container      : $DOCKER_3XUI_CONTAINER"
    echo "Data Directory : $DOCKER_3XUI_DIR"
    echo "Compose File   : $DOCKER_3XUI_COMPOSE_FILE"
    echo

    if [ ! -d "$DOCKER_3XUI_DIR" ]; then
        echo "Error: 3x-UI data directory was not found:"
        echo "$DOCKER_3XUI_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    TIMESTAMP=$(date '+%Y%m%d-%H%M%S-%N')
    BACKUP_DIR="$DOCKER_3XUI_DIR/backups/$TIMESTAMP"

    echo "Preparing backup..."
    echo
    echo "Backup Directory:"
    echo "$BACKUP_DIR"
    echo

    if ! mkdir -p "$BACKUP_DIR"; then
        echo "Error: Failed to create backup directory."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    BACKUP_FAILED=false

    echo "Backing up Docker Compose file..."

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        if ! cp -f "$DOCKER_3XUI_COMPOSE_FILE" "$BACKUP_DIR/docker-compose.yml"; then
            echo "ERROR: Failed to back up Docker Compose file."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Docker Compose file was not found."
    fi

    echo "Backing up database..."

    if [ -d "$DOCKER_3XUI_DIR/db" ]; then
        if ! tar -C "$DOCKER_3XUI_DIR" \
            -czf "$BACKUP_DIR/db.tar.gz" \
            db; then
            echo "ERROR: Failed to back up database."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Database directory was not found."
        BACKUP_FAILED=true
    fi

    echo "Backing up certificates..."

    if [ -d "$DOCKER_3XUI_DIR/cert" ]; then
        if ! tar -C "$DOCKER_3XUI_DIR" \
            -czf "$BACKUP_DIR/cert.tar.gz" \
            cert; then
            echo "ERROR: Failed to back up certificate directory."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Certificate directory was not found."
        BACKUP_FAILED=true
    fi

    IMAGE_NAME=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Config.Image}}' 2>/dev/null || true)

    IMAGE_ID=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Image}}' 2>/dev/null || true)

    CONTAINER_STATUS=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.State.Status}}' 2>/dev/null || true)

    PANEL_PORT="$DOCKER_3XUI_PANEL_PORT"
    SUBSCRIPTION_PORT=""
    METRICS_PORT=""
    WEB_BASE_PATH="/"

    if docker_3xui_load_compat_state; then
        SUBSCRIPTION_PORT="${SUBSCRIPTION_PORT:-}"
        METRICS_PORT="${METRICS_PORT:-}"
        WEB_BASE_PATH="${WEB_BASE_PATH:-/}"
    fi

    SUBSCRIPTION_PORT="${SUBSCRIPTION_PORT:-2096}"

    TEMP_SETTINGS_FILE=$(mktemp)

    if docker_3xui_is_running; then
        if docker exec "$DOCKER_3XUI_CONTAINER" sh -c \
            'command -v x-ui >/dev/null 2>&1 && x-ui settings' \
            >"$TEMP_SETTINGS_FILE" 2>/dev/null; then

            DETECTED_PANEL_PORT=$(sed -n 's/^port:[[:space:]]*//p' \
                "$TEMP_SETTINGS_FILE" | head -n 1)

            if [ -n "$DETECTED_PANEL_PORT" ]; then
                PANEL_PORT="$DETECTED_PANEL_PORT"
            fi

            DETECTED_BASE_PATH=$(sed -n 's/^webBasePath:[[:space:]]*//p' \
                "$TEMP_SETTINGS_FILE" | head -n 1)

            if [ -n "$DETECTED_BASE_PATH" ]; then
                WEB_BASE_PATH="$DETECTED_BASE_PATH"
            fi
        fi
    fi

    rm -f "$TEMP_SETTINGS_FILE"

    cat > "$BACKUP_DIR/backup-info.txt" <<EOF_INFO
3x-UI Instance ID: $DOCKER_3XUI_INSTANCE_ID
3x-UI Domain: ${DOCKER_3XUI_INSTANCE_DOMAIN:-}
3x-UI Container: $DOCKER_3XUI_CONTAINER
Image: $IMAGE_NAME
Image ID: $IMAGE_ID
Container Status: $CONTAINER_STATUS
Panel Port: $PANEL_PORT
Subscription Port: $SUBSCRIPTION_PORT
Metrics Port: $METRICS_PORT
Web Base Path: $WEB_BASE_PATH
Backup Time: $(date --iso-8601=seconds)
Compose File: $DOCKER_3XUI_COMPOSE_FILE
Data Directory: $DOCKER_3XUI_DIR/db
Certificate Directory: $DOCKER_3XUI_DIR/cert
EOF_INFO

    if [ "$BACKUP_FAILED" = "true" ]; then
        echo
        echo "======================================"
        echo "           Backup Failed"
        echo "======================================"
        echo
        echo "The backup could not be completed successfully."
        echo "Incomplete backup retained at:"
        echo "$BACKUP_DIR"
        echo
        chmod 700 "$BACKUP_DIR"
        find "$BACKUP_DIR" -type f -exec chmod 600 {} \;
        read -rp "Press Enter to return..."
        return
    fi

    chmod 700 "$BACKUP_DIR"
    find "$BACKUP_DIR" -type f -exec chmod 600 {} \;

    echo
    echo "Validating backup..."

    BACKUP_OK=true

    for FILE in \
        "$BACKUP_DIR/docker-compose.yml" \
        "$BACKUP_DIR/db.tar.gz" \
        "$BACKUP_DIR/cert.tar.gz" \
        "$BACKUP_DIR/backup-info.txt"; do

        if [ ! -s "$FILE" ]; then
            echo "Missing or empty backup file:"
            echo "$FILE"
            BACKUP_OK=false
        fi
    done

    if [ "$BACKUP_OK" != "true" ]; then
        echo
        echo "ERROR: Backup validation failed."
        echo "Backup retained at:"
        echo "$BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "======================================"
    echo "          3x-UI Backup OK"
    echo "======================================"
    echo
    echo "Instance       : $DOCKER_3XUI_INSTANCE_ID"
    echo "Domain         : ${DOCKER_3XUI_INSTANCE_DOMAIN:-Unknown}"
    echo "Backup Directory:"
    echo "$BACKUP_DIR"
    echo
    echo "Files:"
    echo "  - docker-compose.yml"
    echo "  - db.tar.gz"
    echo "  - cert.tar.gz"
    echo "  - backup-info.txt"
    echo

    read -rp "Press Enter to return..."
}
docker_3xui_backup_validate() {
    local BACKUP_DIR="$1"
    local BACKUP_OK=true

    if [ ! -d "$BACKUP_DIR" ]; then
        echo "ERROR: Backup directory does not exist:"
        echo "$BACKUP_DIR"
        return 1
    fi

    for FILE in \
        "$BACKUP_DIR/docker-compose.yml" \
        "$BACKUP_DIR/db.tar.gz" \
        "$BACKUP_DIR/cert.tar.gz" \
        "$BACKUP_DIR/backup-info.txt"; do

        if [ ! -s "$FILE" ]; then
            echo "ERROR: Missing or empty backup file:"
            echo "$FILE"
            BACKUP_OK=false
        fi
    done

    if [ "$BACKUP_OK" != "true" ]; then
        return 1
    fi

    if ! tar -tzf "$BACKUP_DIR/db.tar.gz" >/dev/null 2>&1; then
        echo "ERROR: Database backup archive is invalid."
        return 1
    fi

    if ! tar -tzf "$BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1; then
        echo "ERROR: Certificate backup archive is invalid."
        return 1
    fi

    if ! grep -q '^services:' "$BACKUP_DIR/docker-compose.yml"; then
        echo "ERROR: Docker Compose file does not appear to be valid."
        return 1
    fi

    return 0
}

docker_3xui_restore() {
    clear

    echo "======================================"
    echo "          Restore 3x-UI"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        echo "Please install Docker first."
        read -rp "Press Enter to return..."
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker compose version >/dev/null 2>&1; then
        echo "Error: Docker Compose plugin is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    local restore_mode backup
    printf '%s\n' "1) Restore a U-OPTI backup (Compose, database and certificates)"
    printf '%s\n' "2) Restore a panel SQLite export (remap HTTPS host; preserve URL paths)"
    printf '%s\n' "0) Back"
    read -rp "Restore mode [0-2] (default 1): " restore_mode || return
    case "${restore_mode:-1}" in
        1) ;;
        2)
            docker_3xui_select_instance || return
            read -rp "Path to the exported .db file (Enter cancels): " backup || return
            [ -n "$backup" ] || return
            python3 -B "$(dirname "${BASH_SOURCE[0]}")/docker-3xui-db-restore.py" \
                --instance "$DOCKER_3XUI_SELECTED_INSTANCE_ID" -- "$backup"
            read -rp "Press Enter to return..."
            return
            ;;
        0) return ;;
        *) echo "Invalid restore mode."; return ;;
    esac

    if ! docker_3xui_select_instance; then
        echo
        echo "Restore cancelled."
        sleep 1
        return
    fi

    echo
    echo "Selected Instance:"
    echo "  Instance  : ${DOCKER_3XUI_INSTANCE_ID}"
    echo "  Domain    : ${DOCKER_3XUI_DOMAIN:-Unknown}"
    echo "  Container : ${DOCKER_3XUI_CONTAINER}"
    echo "  Data Dir  : ${DOCKER_3XUI_DIR}"
    echo

    if [ ! -d "$DOCKER_3XUI_DIR/backups" ]; then
        echo "No 3x-UI backups were found."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    mapfile -t BACKUP_DIRS < <(
        find "$DOCKER_3XUI_DIR/backups" \
            -mindepth 1 \
            -maxdepth 1 \
            -type d \
            -printf '%T@ %p\n' 2>/dev/null |
        sort -nr |
        cut -d' ' -f2-
    )

    if [ "${#BACKUP_DIRS[@]}" -eq 0 ]; then
        echo "No 3x-UI backups were found."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Available 3x-UI backups:"
    echo

    VALID_BACKUPS=()

    for BACKUP_DIR in "${BACKUP_DIRS[@]}"; do
        if docker_3xui_backup_validate "$BACKUP_DIR" >/dev/null 2>&1; then
            VALID_BACKUPS+=("$BACKUP_DIR")
        fi
    done

    if [ "${#VALID_BACKUPS[@]}" -eq 0 ]; then
        echo "No valid 3x-UI backups were found."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    INDEX=1

    for BACKUP_DIR in "${VALID_BACKUPS[@]}"; do
        BACKUP_NAME="$(basename "$BACKUP_DIR")"
        BACKUP_TIME=""

        if [ -f "$BACKUP_DIR/backup-info.txt" ]; then
            BACKUP_TIME=$(sed -n 's/^Backup Time:[[:space:]]*//p' \
                "$BACKUP_DIR/backup-info.txt" | head -n 1)
        fi

        echo "$INDEX) $BACKUP_NAME"

        if [ -n "$BACKUP_TIME" ]; then
            echo "   Backup Time: $BACKUP_TIME"
        fi

        INDEX=$((INDEX + 1))
    done

    echo
    echo "0) Cancel"
    echo

    read -rp "Please select a backup [0-${#VALID_BACKUPS[@]}]: " RESTORE_CHOICE
    RESTORE_CHOICE="${RESTORE_CHOICE#"${RESTORE_CHOICE%%[![:space:]]*}"}"
    RESTORE_CHOICE="${RESTORE_CHOICE%"${RESTORE_CHOICE##*[![:space:]]}"}"

    if [ "$RESTORE_CHOICE" = "0" ]; then
        echo
        echo "Restore cancelled."
        sleep 1
        return
    fi

    if ! [[ "$RESTORE_CHOICE" =~ ^[0-9]+$ ]] || \
       [ "$RESTORE_CHOICE" -lt 1 ] || \
       [ "$RESTORE_CHOICE" -gt "${#VALID_BACKUPS[@]}" ]; then

        echo
        echo "Invalid backup selection."
        sleep 2
        return
    fi

    SELECTED_BACKUP="${VALID_BACKUPS[$((RESTORE_CHOICE - 1))]}"

    echo
    echo "Selected Backup:"
    echo "$SELECTED_BACKUP"
    echo

    if ! docker_3xui_backup_validate "$SELECTED_BACKUP"; then
        echo
        echo "Restore cancelled because the selected backup is invalid."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ -f "$SELECTED_BACKUP/backup-info.txt" ]; then
        echo "Backup Information:"
        sed -n '1,20p' "$SELECTED_BACKUP/backup-info.txt"
        echo
    fi

    echo "WARNING:"
    echo "Restoring this backup will replace the current 3x-UI"
    echo "database, certificates, and Docker Compose configuration."
    echo
    echo "Current data will first be backed up as a safety copy."
    echo

    read -rp "Continue with restore? [y/N]: " CONFIRM

    case "$CONFIRM" in
        y|Y|yes|YES)
            ;;
        *)
            echo
            echo "Restore cancelled."
            sleep 1
            return
            ;;
    esac

    SAFETY_BACKUP_DIR="$DOCKER_3XUI_DIR/backups/$(date '+%Y%m%d-%H%M%S-%N')-pre-restore"

    echo
    echo "Creating pre-restore safety backup..."
    echo "$SAFETY_BACKUP_DIR"

    mkdir -p "$SAFETY_BACKUP_DIR" || {
        echo "ERROR: Failed to create pre-restore safety backup directory."
        echo
        read -rp "Press Enter to return..."
        return
    }

    SAFETY_BACKUP_OK=true

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        cp -f "$DOCKER_3XUI_COMPOSE_FILE" \
            "$SAFETY_BACKUP_DIR/docker-compose.yml" ||
            SAFETY_BACKUP_OK=false
    fi

    if [ -d "$DOCKER_3XUI_DIR/db" ]; then
        tar -C "$DOCKER_3XUI_DIR" \
            -czf "$SAFETY_BACKUP_DIR/db.tar.gz" \
            db || SAFETY_BACKUP_OK=false
    else
        SAFETY_BACKUP_OK=false
    fi

    if [ -d "$DOCKER_3XUI_DIR/cert" ]; then
        tar -C "$DOCKER_3XUI_DIR" \
            -czf "$SAFETY_BACKUP_DIR/cert.tar.gz" \
            cert || SAFETY_BACKUP_OK=false
    else
        SAFETY_BACKUP_OK=false
    fi

    cat > "$SAFETY_BACKUP_DIR/backup-info.txt" <<EOF
Backup Type: Pre-Restore Safety Backup
Backup Time: $(date --iso-8601=seconds)
Source Backup: $SELECTED_BACKUP
EOF

    if [ "$SAFETY_BACKUP_OK" != "true" ]; then
        echo
        echo "ERROR: Pre-restore safety backup could not be completed."
        echo "Restore was NOT performed."
        echo
        echo "Safety backup directory:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    chmod 700 "$SAFETY_BACKUP_DIR"
    find "$SAFETY_BACKUP_DIR" -type f -exec chmod 600 {} \;

    echo "Pre-restore safety backup created successfully."

    CONTAINER_WAS_RUNNING=false

    if docker_3xui_is_running; then
        CONTAINER_WAS_RUNNING=true
        echo
        echo "Stopping current 3x-UI container..."

        if ! docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null; then
            echo "ERROR: Failed to stop the current 3x-UI container."
            echo "Restore was NOT performed."
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo
    echo "Restoring Docker Compose file..."

    if ! cp -f "$SELECTED_BACKUP/docker-compose.yml" "$DOCKER_3XUI_COMPOSE_FILE"; then
        echo "ERROR: Failed to restore Docker Compose file."
        echo "Attempting to restore the safety backup..."

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        if [ "$CONTAINER_WAS_RUNNING" = "true" ]; then
            docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true
        fi

        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Restoring database..."

    rm -rf "$DOCKER_3XUI_DIR/db"

    if ! tar -C "$DOCKER_3XUI_DIR" \
        -xzf "$SELECTED_BACKUP/db.tar.gz"; then

        echo "ERROR: Failed to restore database."
        echo "Attempting automatic rollback..."

        rm -rf "$DOCKER_3XUI_DIR/db"
        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        if [ "$CONTAINER_WAS_RUNNING" = "true" ]; then
            docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true
        fi

        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Restoring certificates..."

    rm -rf "$DOCKER_3XUI_DIR/cert"

    if ! tar -C "$DOCKER_3XUI_DIR" \
        -xzf "$SELECTED_BACKUP/cert.tar.gz"; then

        echo "ERROR: Failed to restore certificates."
        echo "Attempting automatic rollback..."

        rm -rf "$DOCKER_3XUI_DIR/db"
        rm -rf "$DOCKER_3XUI_DIR/cert"

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1 || true

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        if [ "$CONTAINER_WAS_RUNNING" = "true" ]; then
            docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true
        fi

        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Validating restored Docker Compose file..."

    if ! grep -q '^services:' "$DOCKER_3XUI_COMPOSE_FILE"; then
        echo "ERROR: Restored Docker Compose file appears to be invalid."
        echo "Attempting automatic rollback..."

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        rm -rf "$DOCKER_3XUI_DIR/db"
        rm -rf "$DOCKER_3XUI_DIR/cert"

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1 || true

        if [ "$CONTAINER_WAS_RUNNING" = "true" ]; then
            docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true
        fi

        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Starting restored 3x-UI container..."

    if ! docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d; then
        echo
        echo "ERROR: Failed to start restored 3x-UI container."
        echo "Attempting automatic rollback..."

        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        rm -rf "$DOCKER_3XUI_DIR/db"
        rm -rf "$DOCKER_3XUI_DIR/cert"

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1 || true

        docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true

        echo
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "Verifying restored 3x-UI container..."

    sleep 3

    if ! docker_3xui_is_running; then
        echo "ERROR: Restored 3x-UI container is not running."
        echo "Attempting automatic rollback..."

        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        rm -rf "$DOCKER_3XUI_DIR/db"
        rm -rf "$DOCKER_3XUI_DIR/cert"

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1 || true

        docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true

        echo
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    PANEL_PORT="$DOCKER_3XUI_PANEL_PORT"
    SUBSCRIPTION_PORT=""

    if docker_3xui_load_compat_state; then
        SUBSCRIPTION_PORT="${SUBSCRIPTION_PORT:-}"
    fi

    SUBSCRIPTION_PORT="${SUBSCRIPTION_PORT:-2096}"

    TEMP_SETTINGS_FILE=$(mktemp)

    if docker exec "$DOCKER_3XUI_CONTAINER" sh -c \
        'command -v x-ui >/dev/null 2>&1 && x-ui settings' \
        >"$TEMP_SETTINGS_FILE" 2>/dev/null; then

        DETECTED_PANEL_PORT=$(sed -n 's/^port:[[:space:]]*//p' \
            "$TEMP_SETTINGS_FILE" | head -n 1)

        if [ -n "$DETECTED_PANEL_PORT" ]; then
            PANEL_PORT="$DETECTED_PANEL_PORT"
        fi

        DETECTED_SUB_PORT=$(grep -i 'sub.*port' \
            "$TEMP_SETTINGS_FILE" | \
            sed -n 's/.*:[[:space:]]*//p' | head -n 1)

        if [ -n "$DETECTED_SUB_PORT" ]; then
            SUBSCRIPTION_PORT="$DETECTED_SUB_PORT"
        fi
    fi

    rm -f "$TEMP_SETTINGS_FILE"

    echo
    echo "Checking restored panel port..."

    if ! docker_3xui_port_is_in_use "$PANEL_PORT"; then
        echo "ERROR: Restored panel port $PANEL_PORT is not listening."
        echo "Attempting automatic rollback..."

        docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null 2>&1 || true

        cp -f "$SAFETY_BACKUP_DIR/docker-compose.yml" \
            "$DOCKER_3XUI_COMPOSE_FILE" 2>/dev/null || true

        rm -rf "$DOCKER_3XUI_DIR/db"
        rm -rf "$DOCKER_3XUI_DIR/cert"

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1 || true

        tar -C "$DOCKER_3XUI_DIR" \
            -xzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1 || true

        docker compose -f "$DOCKER_3XUI_COMPOSE_FILE" up -d >/dev/null 2>&1 || true

        echo
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo
    echo "======================================"
    echo "         3x-UI Restore OK"
    echo "======================================"
    echo
    echo "Backup Restored : $SELECTED_BACKUP"
    echo "Container       : $DOCKER_3XUI_CONTAINER"
    echo "Status          : Running"
    echo "Panel Port      : $PANEL_PORT"
    echo "Subscription    : $SUBSCRIPTION_PORT"
    echo
    echo "Database restored successfully."
    echo "Certificates restored successfully."
    echo "Docker Compose restored successfully."
    echo
    echo "Pre-restore safety backup retained at:"
    echo "$SAFETY_BACKUP_DIR"
    echo

    read -rp "Press Enter to return..."
}

docker_3xui_uninstall() {
    clear

    echo "======================================"
    echo "          Uninstall 3x-UI"
    echo "======================================"
    echo

    if [ "$EUID" -ne 0 ]; then
        echo "Error: Root privileges are required."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_select_instance; then
        echo
        echo "Uninstall cancelled."
        sleep 1
        return
    fi

    echo
    echo "Selected Instance:"
    echo "  Instance  : ${DOCKER_3XUI_INSTANCE_ID}"
    echo "  Domain    : ${DOCKER_3XUI_DOMAIN:-Unknown}"
    echo "  Container : ${DOCKER_3XUI_CONTAINER}"
    echo "  Data Dir  : ${DOCKER_3XUI_DIR}"
    echo

    if ! docker_3xui_is_installed; then
        echo "3x-UI container is not installed."
        echo
        if [ -d "$DOCKER_3XUI_DIR" ]; then
            echo "Data directory still exists:"
            echo "$DOCKER_3XUI_DIR"
            echo
            echo "No changes were made."
        fi
        echo
        read -rp "Press Enter to return..."
        return
    fi

    IMAGE_NAME=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.Config.Image}}' 2>/dev/null || true)

    CONTAINER_STATUS=$(docker inspect "$DOCKER_3XUI_CONTAINER" \
        --format '{{.State.Status}}' 2>/dev/null || true)

    echo "Container : $DOCKER_3XUI_CONTAINER"
    echo "Image     : ${IMAGE_NAME:-Unknown}"
    echo "Status    : ${CONTAINER_STATUS:-Unknown}"
    echo "Data Dir  : $DOCKER_3XUI_DIR"
    echo

    echo "What should be removed?"
    echo
    echo "1) Remove 3x-UI container + Compose file"
    echo "   Keep database, certificates, and backups"
    echo
    echo "2) Complete uninstall"
    echo "   Remove container + Compose file + 3x-UI data"
    echo "   A final safety backup will be kept outside /opt/3x-ui"
    echo
    echo "0) Cancel"
    echo

    read -rp "Please enter your selection [0-2]: " UNINSTALL_CHOICE
    UNINSTALL_CHOICE="${UNINSTALL_CHOICE#"${UNINSTALL_CHOICE%%[![:space:]]*}"}"
    UNINSTALL_CHOICE="${UNINSTALL_CHOICE%"${UNINSTALL_CHOICE##*[![:space:]]}"}"

    case "$UNINSTALL_CHOICE" in
        1|2)
            ;;
        0|*)
            echo
            echo "Uninstall cancelled."
            sleep 1
            return
            ;;
    esac

    echo
    echo "Safety policy:"
    echo "A final backup of the current 3x-UI data will be created before removal."
    echo "Docker itself will NOT be removed."
    echo "Other containers, images, volumes, networks, and U-OPTI will NOT be removed."
    echo

    echo -n "Type UNINSTALL to continue: "
    read -r CONFIRM

    if [ "$CONFIRM" != "UNINSTALL" ]; then
        echo
        echo "Uninstall cancelled."
        sleep 1
        return
    fi

    TIMESTAMP=$(date '+%Y%m%d-%H%M%S-%N')
    SAFETY_ROOT="/root/u-opti-backups/3x-ui/instances/$DOCKER_3XUI_INSTANCE_ID"
    SAFETY_BACKUP_DIR="$SAFETY_ROOT/$TIMESTAMP-pre-uninstall"

    echo
    echo "Creating final safety backup..."
    echo "Backup Directory:"
    echo "$SAFETY_BACKUP_DIR"
    echo

    if ! mkdir -p "$SAFETY_BACKUP_DIR"; then
        echo "ERROR: Failed to create safety backup directory."
        echo "Nothing was removed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    BACKUP_FAILED=false

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        if ! cp -f "$DOCKER_3XUI_COMPOSE_FILE" \
            "$SAFETY_BACKUP_DIR/docker-compose.yml"; then
            echo "ERROR: Failed to back up Docker Compose file."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Docker Compose file was not found."
    fi

    if [ -d "$DOCKER_3XUI_DIR/db" ]; then
        if ! tar -C "$DOCKER_3XUI_DIR" \
            -czf "$SAFETY_BACKUP_DIR/db.tar.gz" \
            db; then
            echo "ERROR: Failed to back up 3x-UI database."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Database directory was not found."
        BACKUP_FAILED=true
    fi

    if [ -d "$DOCKER_3XUI_DIR/cert" ]; then
        if ! tar -C "$DOCKER_3XUI_DIR" \
            -czf "$SAFETY_BACKUP_DIR/cert.tar.gz" \
            cert; then
            echo "ERROR: Failed to back up 3x-UI certificate directory."
            BACKUP_FAILED=true
        fi
    else
        echo "WARNING: Certificate directory was not found."
        BACKUP_FAILED=true
    fi

    cat > "$SAFETY_BACKUP_DIR/backup-info.txt" <<EOF
3x-UI Instance ID: $DOCKER_3XUI_INSTANCE_ID
3x-UI Domain: ${DOCKER_3XUI_DOMAIN:-Unknown}
3x-UI Container: $DOCKER_3XUI_CONTAINER
Image: $IMAGE_NAME
Container Status: $CONTAINER_STATUS
Backup Time: $(date --iso-8601=seconds)
Compose File: $DOCKER_3XUI_COMPOSE_FILE
Data Directory: $DOCKER_3XUI_DIR/db
Certificate Directory: $DOCKER_3XUI_DIR/cert
Uninstall Choice: $UNINSTALL_CHOICE
EOF

    chmod 700 "$SAFETY_BACKUP_DIR"
    find "$SAFETY_BACKUP_DIR" -type f -exec chmod 600 {} \;

    if [ "$BACKUP_FAILED" = "true" ]; then
        echo
        echo "ERROR: Final safety backup failed."
        echo "Nothing was removed."
        echo "Incomplete backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Validating final safety backup..."

    BACKUP_OK=true

    for FILE in \
        "$SAFETY_BACKUP_DIR/docker-compose.yml" \
        "$SAFETY_BACKUP_DIR/db.tar.gz" \
        "$SAFETY_BACKUP_DIR/cert.tar.gz" \
        "$SAFETY_BACKUP_DIR/backup-info.txt"; do

        if [ ! -s "$FILE" ]; then
            echo "Missing or empty safety backup file:"
            echo "$FILE"
            BACKUP_OK=false
        fi
    done

    if [ "$BACKUP_OK" = "true" ]; then
        if ! tar -tzf "$SAFETY_BACKUP_DIR/db.tar.gz" >/dev/null 2>&1; then
            echo "Invalid database archive:"
            echo "$SAFETY_BACKUP_DIR/db.tar.gz"
            BACKUP_OK=false
        fi

        if ! tar -tzf "$SAFETY_BACKUP_DIR/cert.tar.gz" >/dev/null 2>&1; then
            echo "Invalid certificate archive:"
            echo "$SAFETY_BACKUP_DIR/cert.tar.gz"
            BACKUP_OK=false
        fi

        if ! grep -q '^services:' "$SAFETY_BACKUP_DIR/docker-compose.yml"; then
            echo "Invalid Docker Compose file:"
            echo "$SAFETY_BACKUP_DIR/docker-compose.yml"
            BACKUP_OK=false
        fi
    fi

    if [ "$BACKUP_OK" != "true" ]; then
        echo
        echo "ERROR: Safety backup validation failed."
        echo "Nothing was removed."
        echo "Backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    echo "Safety backup validated successfully."
    echo
    echo "Stopping 3x-UI container..."

    if docker_3xui_is_running; then
        if ! docker stop "$DOCKER_3XUI_CONTAINER" >/dev/null; then
            echo "ERROR: Failed to stop 3x-UI container."
            echo "Nothing else was removed."
            echo "Safety backup retained at:"
            echo "$SAFETY_BACKUP_DIR"
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo "Removing 3x-UI container..."

    if ! docker rm "$DOCKER_3XUI_CONTAINER" >/dev/null; then
        echo "ERROR: Failed to remove 3x-UI container."
        echo "The container may still exist."
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        echo "Removing Docker Compose file..."
        rm -f "$DOCKER_3XUI_COMPOSE_FILE"
    fi

    echo "Removing 3x-UI Docker image tag..."

    if docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
        if docker image rm "$IMAGE_NAME" >/dev/null 2>&1; then
            IMAGE_REMOVED=true
        else
            IMAGE_REMOVED=false
            echo "WARNING: The image tag could not be removed."
            echo "It may still be referenced by another Docker resource."
        fi
    else
        IMAGE_REMOVED=true
    fi

    if [ "$UNINSTALL_CHOICE" = "2" ]; then
        echo "Removing 3x-UI data directory..."
        rm -rf "$DOCKER_3XUI_DIR"
    fi

    echo
    echo "Verifying uninstall..."

    if docker_3xui_is_installed; then
        echo "ERROR: 3x-UI container still exists."
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ -f "$DOCKER_3XUI_COMPOSE_FILE" ]; then
        echo "ERROR: Docker Compose file still exists:"
        echo "$DOCKER_3XUI_COMPOSE_FILE"
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$UNINSTALL_CHOICE" = "2" ] && [ -e "$DOCKER_3XUI_DIR" ]; then
        echo "ERROR: 3x-UI data directory still exists:"
        echo "$DOCKER_3XUI_DIR"
        echo "Safety backup retained at:"
        echo "$SAFETY_BACKUP_DIR"
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if [ "$UNINSTALL_CHOICE" = "2" ]; then
        echo "Releasing Instance reservation..."

        if ! docker_3xui_instance_release_reservation "$DOCKER_3XUI_INSTANCE_ID"; then
            echo
            echo "ERROR: 3x-UI resources were removed, but Instance reservation could not be released."
            echo "Instance ID remains reserved:"
            echo "$DOCKER_3XUI_INSTANCE_ID"
            echo "Safety backup retained at:"
            echo "$SAFETY_BACKUP_DIR"
            echo
            read -rp "Press Enter to return..."
            return
        fi
    fi

    echo
    echo "======================================"
    echo "       3x-UI Uninstall OK"
    echo "======================================"
    echo
    echo "Container removed   : Yes"
    echo "Compose file removed: Yes"
    echo "Image tag removed   : $([ "$IMAGE_REMOVED" = "true" ] && echo "Yes" || echo "No")"

    if [ "$UNINSTALL_CHOICE" = "1" ]; then
        echo "Data removed       : No"
        echo "Data retained at   : $DOCKER_3XUI_DIR"
    else
        echo "Data removed       : Yes"
    fi

    echo "Docker removed     : No"
    echo "U-OPTI removed     : No"
    echo
    echo "Final safety backup:"
    echo "$SAFETY_BACKUP_DIR"
    echo
    echo "Uninstall completed successfully."

    if [ "$UNINSTALL_CHOICE" = "2" ]; then
        echo "Instance $DOCKER_3XUI_INSTANCE_ID has been completely removed."
        echo "Its Instance reservation has been released."
    else
        echo "Instance $DOCKER_3XUI_INSTANCE_ID remains registered with its data retained."
    fi

    echo
    echo "Press Enter to return to the menu..."
    read -r
}

docker_3xui_status() {
    clear

    echo "======================================"
    echo "       3x-UI Instance Status"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Docker : Not Installed"
        echo
        echo "3x-UI Docker cannot be checked because Docker is not installed."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    if ! docker_3xui_load_instance >/dev/null 2>&1; then
        echo "ERROR: 3x-UI Instance module could not be loaded."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    mapfile -t INSTANCE_IDS < <(docker_3xui_instance_registered_ids 2>/dev/null || true)

    if [ "${#INSTANCE_IDS[@]}" -eq 0 ]; then
        echo "No registered Docker 3x-UI Instances were found."
        echo
        read -rp "Press Enter to return..."
        return
    fi

    for INSTANCE_ID in "${INSTANCE_IDS[@]}"; do
        echo "--------------------------------------"

        if ! docker_3xui_instance_apply_runtime_context "$INSTANCE_ID" >/dev/null 2>&1; then
            echo "Instance $INSTANCE_ID"
            echo "  State       : ERROR"
            echo "  Reason      : Failed to load Instance state."
            echo
            continue
        fi

        local_container="$DOCKER_3XUI_INSTANCE_CONTAINER"
        domain="$DOCKER_3XUI_INSTANCE_DOMAIN"
        panel_port="$DOCKER_3XUI_INSTANCE_PANEL_PORT"
        api_port="$DOCKER_3XUI_INSTANCE_API_PORT"
        sub_port="$DOCKER_3XUI_INSTANCE_SUB_PORT"
        metrics_port="$DOCKER_3XUI_INSTANCE_METRICS_PORT"
        data_dir="$DOCKER_3XUI_INSTANCE_DIR"
        web_base_path="/"

        if [ -f "$DOCKER_3XUI_INSTANCE_COMPAT_ENV" ]; then
            # shellcheck disable=SC1090
            source "$DOCKER_3XUI_INSTANCE_COMPAT_ENV" 2>/dev/null || true
            web_base_path="${WEB_BASE_PATH:-/}"
        fi

        echo "Instance       : $INSTANCE_ID"
        echo "Domain         : ${domain:-Unknown}"
        echo "Container      : ${local_container:-Unknown}"
        echo "Panel Port     : ${panel_port:-Unknown}"
        echo "API Port       : ${api_port:-Unknown}"
        echo "Subscription   : ${sub_port:-Unknown}"
        echo "Metrics        : ${metrics_port:-Unknown}"
        echo "Web Base Path  : $web_base_path"

        if ! docker ps -a --format '{{.Names}}' 2>/dev/null |
            grep -Fxq "$local_container"; then
            echo "Container      : Not Installed"
            echo "Xray           : Unknown"
            echo
            continue
        fi

        container_status="$(
            docker inspect "$local_container" \
                --format '{{.State.Status}}' 2>/dev/null || true
        )"

        case "$container_status" in
            running) echo "Container      : Running" ;;
            *)       echo "Container      : ${container_status:-Unknown}" ;;
        esac

        if [ "$container_status" = "running" ]; then
            if docker_3xui_instance_port_listening "$panel_port" 2>/dev/null; then
                echo "Panel          : Listening on $panel_port"
            else
                echo "Panel          : NOT listening on $panel_port"
            fi

            if docker_3xui_instance_port_listening "$sub_port" 2>/dev/null; then
                echo "Subscription   : Listening on $sub_port"
            else
                echo "Subscription   : NOT listening on $sub_port"
            fi

            if [ -n "$metrics_port" ]; then
                if docker_3xui_instance_port_listening "$metrics_port" 2>/dev/null; then
                    echo "Metrics        : Listening on $metrics_port"
                else
                    echo "Metrics        : NOT listening on $metrics_port"
                fi
            fi

            xray_state="$(
                docker exec "$local_container" sh -c \
                    'command -v x-ui >/dev/null 2>&1 && x-ui status' \
                    2>/dev/null |
                    sed -n 's/^Xray State:[[:space:]]*//Ip' |
                    head -n 1
            )"

            if [ -n "$xray_state" ]; then
                echo "Xray           : $xray_state"
            else
                echo "Xray           : Not detected"
            fi
        else
            echo "Service        : Container is stopped."
        fi

        echo "Data Directory : $data_dir"
        echo
    done

    echo "======================================"
    echo
    read -rp "Press Enter to return..."
}

docker_3xui_sanaei_management() {
    clear

    echo "======================================"
    echo "       Sanaei 3x-UI Management"
    echo "======================================"
    echo

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: Docker is not installed."
        echo
        echo "Press Enter to return to the menu..."
        read -r
        return
    fi

    if ! systemctl is-active --quiet docker 2>/dev/null; then
        echo "Error: Docker service is not active."
        echo
        echo "Press Enter to return to the menu..."
        read -r
        return
    fi

    if ! docker_3xui_select_instance; then
        echo
        echo "Sanaei management cancelled."
        sleep 1
        return
    fi

    echo
    echo "Selected Instance:"
    echo "  Instance  : ${DOCKER_3XUI_INSTANCE_ID}"
    echo "  Domain    : ${DOCKER_3XUI_DOMAIN:-Unknown}"
    echo "  Container : ${DOCKER_3XUI_CONTAINER}"
    echo

    if ! docker_3xui_is_installed; then
        echo "Error: Selected 3x-UI container is not installed."
        echo
        echo "Press Enter to return to the menu..."
        read -r
        return
    fi

    if ! docker_3xui_is_running; then
        echo "Error: Selected 3x-UI container is not running."
        echo
        echo "Press Enter to return to the menu..."
        read -r
        return
    fi

    echo "Opening Sanaei 3x-UI management menu..."
    echo

    docker exec -it "$DOCKER_3XUI_CONTAINER" x-ui
}


docker_3xui_fakesite_management() {
    if ! docker_3xui_load_fakesite; then
        echo
        echo "ERROR: FakeSite module could not be loaded."
        echo
        read -r -p "Press Enter to return..."
        return
    fi

    fakesite_menu
}


docker_3xui_sync_subscription_formats() {
    python3 -B "$(dirname "${BASH_SOURCE[0]}")/docker-3xui-db-restore.py" \
        --instance "$1" --sync-subscription-formats
}


docker_3xui_nginx_ssl_management() {
    while true; do
        clear

        echo "======================================"
        echo "      Nginx / SSL Configuration"
        echo "======================================"
        echo
        echo "1) Docker 3x-UI Nginx / SSL"
        echo "2) Custom Domain / Nginx / SSL"
        echo "3) Repair Existing Domain (add missing www / non-www)"
        echo
        echo "0) Back"
        echo

        printf '%s\n' "Please enter your selection [0-3]:"
        read -r NGINX_MENU_CHOICE || return 0
        NGINX_MENU_CHOICE="${NGINX_MENU_CHOICE#"${NGINX_MENU_CHOICE%%[![:space:]]*}"}"
        NGINX_MENU_CHOICE="${NGINX_MENU_CHOICE%"${NGINX_MENU_CHOICE##*[![:space:]]}"}"

        case "$NGINX_MENU_CHOICE" in
            1)
                if ! docker_3xui_load_nginx; then
                    echo
                    echo "ERROR: Sanaei Nginx / SSL module could not be loaded."
                    echo
                    echo "Press Enter to return to the menu..."
                    read -r
                    continue
                fi

                if ! docker_3xui_select_instance; then
                    continue
                fi

                DOCKER_3XUI_WEB_BASE_PATH="/"

                if [ -f "/opt/3x-ui/instances/${DOCKER_3XUI_INSTANCE_ID}/compat.env" ]; then
                    DOCKER_3XUI_WEB_BASE_PATH="$(
                        sed -n 's/^WEB_BASE_PATH=//p'                         "/opt/3x-ui/instances/${DOCKER_3XUI_INSTANCE_ID}/compat.env"                         | head -n1
                    )"

                    [ -n "$DOCKER_3XUI_WEB_BASE_PATH" ] || DOCKER_3XUI_WEB_BASE_PATH="/"
                fi

                echo
                echo "Selected Instance:"
                echo "  Instance       : ${DOCKER_3XUI_INSTANCE_ID}"
                echo "  Domain         : ${DOCKER_3XUI_DOMAIN:-Unknown}"
                echo "  Container      : ${DOCKER_3XUI_CONTAINER}"
                echo "  Panel Port     : ${DOCKER_3XUI_PANEL_PORT:-Unknown}"
                echo "  Subscription   : ${DOCKER_3XUI_SUBSCRIPTION_PORT:-Unknown}"
                echo "  Web Base Path  : ${DOCKER_3XUI_WEB_BASE_PATH:-/}"
                echo

                printf '%s\n' "Continue with Nginx / SSL setup? [y/N]:"
                read -r CONFIRM || return 0

                case "$CONFIRM" in
                    y|Y|yes|YES)
                        docker_3xui_nginx_setup
                        ;;
                    *)
                        echo
                        echo "Nginx / SSL setup cancelled."
                        sleep 1
                        ;;
                esac
                ;;
            2)
                docker_3xui_nginx_custom_domain_menu
                ;;
            3)
                docker_3xui_nginx_repair_menu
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


docker_3xui_xhttp_guard_menu() {
    if ! docker_3xui_select_instance; then
        return
    fi

    local guard="$(dirname "${BASH_SOURCE[0]}")/docker-3xui-xhttp-guard.py"
    local answer

    echo
    echo "Guarded XHTTP / WebSocket Route Sync"
    if [ ! -f "$guard" ]; then
        echo "HOLD: inbound route guard missing."
    else
        echo "Reviewing active loopback XHTTP and WebSocket inbounds..."
        if python3 -B "$guard" --instance "$DOCKER_3XUI_SELECTED_INSTANCE_ID" --check; then
            echo "Sync publishes verified XHTTP/WS routes and denies unknown numeric ports."
            printf '%s\n' "Apply these XHTTP / WebSocket routes now? [y/N] (Enter cancels):"
            read -r answer || return 0

            case "$answer" in
                y|Y)
                    if python3 -B "$guard" --instance "$DOCKER_3XUI_SELECTED_INSTANCE_ID" --apply; then
                        echo "Inbound route sync complete. You can test the published routes now."
                    else
                        echo "Inbound route sync failed. See the diagnostic above."
                    fi
                    ;;
                *)
                    echo "Cancelled without changes."
                    ;;
            esac
        else
            echo "Review failed. No route changes were made."
        fi
    fi

    printf '%s\n' "Press Enter to return to 3x-UI Docker Management..."
    read -r answer || return 0
}

# Update only the managed panel route, retaining other Nginx locations.
docker_3xui_apply_panel_path() {
    local container="$1" domain="$2" compat="$3" site="$4" old="$5" new="$6"
    local backup attempt status restored=1

    backup="$(mktemp -d /root/sanaei-path-backup.XXXXXX)" || return 1
    if ! cp -a -- "$compat" "$backup/compat.env" ||
       ! cp -a -- "$site" "$backup/nginx.conf"; then
        echo "ERROR: Could not back up panel path configuration."
        return 1
    fi

    if sed -i \
        -e "s|^# Web Base Path: $old$|# Web Base Path: $new|" \
        -e "s|^    location = ${old%/} {$|    location = ${new%/} {|" \
        -e "s|^        return 301 $old;$|        return 301 $new;|" \
        -e "s|^    location \^~ $old {$|    location ^~ $new {|" "$site" &&
       nginx -t &&
       docker_3xui_compat_configure_web_base_path "$container" "$new" &&
       docker restart "$container" >/dev/null &&
       systemctl reload nginx; then
        for attempt in {1..15}; do
            status="$(curl --noproxy '*' --resolve "$domain:443:127.0.0.1" \
                --max-time 3 -sS -o /dev/null -w '%{http_code}' \
                "https://$domain$new" 2>/dev/null)" || status=""
            case "$status" in
                200|301|302|303|307|308)
                    if sed -i "s|^WEB_BASE_PATH=$old$|WEB_BASE_PATH=$new|" "$compat"; then
                        printf 'Panel URL: https://%s%s\n' "$domain" "$new"
                        printf 'Backup: %s\n' "$backup"
                        return 0
                    fi
                    break
                    ;;
            esac
            sleep 1
        done
    fi

    echo "ERROR: Panel path change failed. Restoring the previous path..."
    cp -a -- "$backup/compat.env" "$compat" || restored=0
    cp -a -- "$backup/nginx.conf" "$site" || restored=0
    docker_3xui_compat_configure_web_base_path "$container" "$old" &&
        docker restart "$container" >/dev/null || restored=0
    nginx -t && systemctl reload nginx || restored=0
    if [ "$restored" = 1 ]; then
        echo "Previous panel path restored."
    else
        echo "ERROR: Rollback incomplete. Restore from the retained backup."
    fi
    printf 'Backup: %s\n' "$backup"
    return 1
}

docker_3xui_change_panel_path() {
    if ! docker_3xui_select_instance; then
        return 0
    fi

    local container="$DOCKER_3XUI_CONTAINER"
    local domain="$DOCKER_3XUI_DOMAIN"
    local compat="$DOCKER_3XUI_COMPAT_ENV"
    local site="/etc/nginx/sites-available/3xui-$domain"
    local enabled="/etc/nginx/sites-enabled/3xui-$domain"
    local old new input existing
    local -a route_files=("$site")
    local subscription_route="/etc/nginx/u-opti-3xui-subscription-$domain/public-url.conf"
    local route
    for route in "$subscription_route" "${subscription_route%/*}/restored-formats.conf"; do
        if [[ -f "$route" ]]; then
            route_files+=("$route")
        fi
    done

    if [[ ! -f "$compat" || -L "$compat" || ! -f "$site" || -L "$site" ||
          ! -L "$enabled" || ! "$enabled" -ef "$site" ]] ||
       ! grep -Fxq '# U-OPTI-MANAGED-3XUI-NGINX' "$site" ||
       ! docker_3xui_is_running; then
        echo "ERROR: A running instance with an enabled, U-OPTI-managed HTTPS site is required."
        printf '%s\n' "Press Enter to return..."
        read -r input || return 0
        return 0
    fi

    old="$(sed -n 's/^WEB_BASE_PATH=//p' "$compat")"
    if [[ ! "$old" =~ ^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*/$ ]] ||
       ! grep -Fxq "    location = ${old%/} {" "$site" ||
       ! grep -Fxq "    location ^~ $old {" "$site" ||
       ! grep -Fxq "        return 301 $old;" "$site"; then
        echo "ERROR: The saved panel path does not match the managed Nginx site."
        printf '%s\n' "Press Enter to return..."
        read -r input || return 0
        return 0
    fi

    printf 'Current panel path: %s\n' "$old"
    printf '%s\n' "Enter a new panel URI path (example: /my-panel/), or Enter to cancel:"
    read -r input || return 0
    [ -n "$input" ] || return 0
    if ! new="$(docker_3xui_normalize_web_base_path "$input")"; then
        printf '%s\n' "$new"
    elif [[ "$new" == "$old" ]]; then
        echo "The panel already uses that path."
    elif [[ "$new" == / || "$new" == /smite-node/* ]]; then
        echo "ERROR: Choose a dedicated path outside /smite-node/."
    else
        # The public HTTPS site may also serve Smite and custom routes.
        while IFS= read -r existing; do
            existing="${existing%/}/"
            if [[ "$existing" != / && "$existing" != "$old" &&
                  ( "$new" == "$existing"* || "$existing" == "$new"* ) ]]; then
                echo "ERROR: That path overlaps an existing Nginx location."
                printf '%s\n' "Press Enter to return..."
                read -r input || return 0
                return 0
            fi
        done < <(sed -nE 's/^[[:space:]]*location[[:space:]]+((=|\^~)[[:space:]]+)?(\/[A-Za-z0-9_/-]+)[[:space:]]*\{.*/\3/p' "${route_files[@]}")

        printf 'New panel URL: https://%s%s\n' "$domain" "$new"
        printf '%s\n' "Apply the path change and briefly restart 3x-UI? [y/N]:"
        read -r input || return 0
        if [[ "$input" == y || "$input" == Y ]]; then
            if docker_3xui_load_compat; then
                docker_3xui_apply_panel_path "$container" "$domain" "$compat" "$site" "$old" "$new" || true
            fi
        else
            echo "Panel path change cancelled."
        fi
    fi

    printf '%s\n' "Press Enter to return..."
    read -r input || return 0
}


docker_3xui_apply_subscription_url() (
    local container="$1" domain="$2" db="$3" site="$4" aliases="$5" path="$6" old_uri="$7"
    local include="    include $aliases/*.conf;"
    local snippet="$aliases/public-url.conf"
    local new_uri="https://$domain$path" backup candidate prior_uri restored=1 database_updated=0

    umask 077
    if [[ -L "$aliases" || -L "$snippet" || ( -e "$snippet" && ! -f "$snippet" ) ]]; then
        echo "ERROR: Unexpected subscription route file."
        return 1
    fi
    backup="$(mktemp -d /root/sanaei-subscription-backup.XXXXXX)" || return 1
    cp -a -- "$site" "$backup/nginx.conf" || return 1
    printf '%s\n' "$old_uri" > "$backup/subURI" || return 1
    if [[ -f "$snippet" ]]; then
        cp -a -- "$snippet" "$backup/public-url.conf" || return 1
    fi

    candidate="$backup/candidate.conf"
    if [[ "$path" != /sub/ ]]; then
        printf '    location ^~ %s {\n        rewrite ^%s(.*)$ /sub/$1 last;\n    }\n' \
            "$path" "$path" > "$candidate" || return 1
    else
        : > "$candidate" || return 1
    fi

    if mkdir -p -- "$aliases" &&
       cp -a -- "$candidate" "$snippet" &&
       { grep -Fxq "$include" "$site" ||
         sed -i "\|^    # Sanaei Subscription$|a\\$include" "$site"; } &&
       grep -Fxq "$include" "$site" &&
       nginx -t &&
       sqlite3 -cmd '.timeout 5000' "$db" "UPDATE settings SET value='$new_uri' WHERE key='subURI';" &&
       database_updated=1 &&
       [[ "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subURI';")" == "$new_uri" ]] &&
       docker restart "$container" >/dev/null &&
       systemctl reload nginx; then
        printf 'Subscription base URL: %s\n' "$new_uri"
        printf 'Backup: %s\n' "$backup"
        return 0
    fi

    echo "ERROR: Subscription URL change failed. Restoring the previous settings..."
    cp -a -- "$backup/nginx.conf" "$site" || restored=0
    if [[ -f "$backup/public-url.conf" ]]; then
        cp -a -- "$backup/public-url.conf" "$snippet" || restored=0
    else
        rm -f -- "$snippet" || restored=0
    fi
    if [[ "$database_updated" == 1 ]]; then
        prior_uri="${old_uri//\'/\'\'}"
        sqlite3 -cmd '.timeout 5000' "$db" "UPDATE settings SET value='$prior_uri' WHERE key='subURI';" &&
            docker restart "$container" >/dev/null || restored=0
    fi
    nginx -t && systemctl reload nginx || restored=0
    if [[ "$restored" == 1 ]]; then
        echo "Previous subscription settings restored."
    else
        echo "ERROR: Rollback incomplete. Use the retained backup."
    fi
    printf 'Backup: %s\n' "$backup"
    return 1
)

docker_3xui_change_subscription_url() {
    docker_3xui_select_instance || return 0

    local domain="$DOCKER_3XUI_DOMAIN" input path old_uri
    local db="$DOCKER_3XUI_DIR/db/x-ui.db"
    local site="/etc/nginx/sites-available/3xui-$domain"
    local enabled="/etc/nginx/sites-enabled/3xui-$domain"
    local aliases="/etc/nginx/u-opti-3xui-subscription-$domain"
    local existing

    if [[ ! "$domain" =~ ^[A-Za-z0-9.-]+$ || ! -f "$db" || -L "$db" ||
          ! -f "$site" || -L "$site" || ! -L "$enabled" || ! "$enabled" -ef "$site" ]] ||
       ! grep -Fxq '# U-OPTI-MANAGED-3XUI-NGINX' "$site" ||
       ! grep -Fxq '    # Sanaei Subscription' "$site" ||
       ! grep -Fxq '    location ^~ /sub/ {' "$site" ||
       ! docker_3xui_is_running ||
       [[ "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subPath';")" != /sub/ ]] ||
       [[ "$(sqlite3 -readonly "$db" "SELECT count(*) FROM settings WHERE key='subURI';")" != 1 ]] ||
       ! old_uri="$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subURI';")"; then
        echo "ERROR: A running instance with the managed HTTPS /sub/ route is required."
        printf '%s\n' "Press Enter to return..."
        read -r input || return 0
        return 0
    fi

    printf 'Current subscription base URL: %s\n' "${old_uri:-https://$domain/sub/}"
    printf '%s\n' "Enter the public subscription path (example: /my-sub/ or /sub/), or Enter to cancel:"
    read -r input || return 0
    [ -n "$input" ] || return 0
    if [[ "$input" == sub || "$input" == /sub || "$input" == sub/ || "$input" == /sub/ ]]; then
        path=/sub/
    elif ! path="$(docker_3xui_normalize_web_base_path "$input")" ||
         [[ "$path" == / || "$path" == /smite-node/* ]]; then
        echo "ERROR: Choose a dedicated subscription path using letters, digits, _ or -."
        printf '%s\n' "Press Enter to return..."
        read -r input || return 0
        return 0
    fi

    while IFS= read -r existing; do
        existing="${existing%/}/"
        if [[ "$existing" != / && ( "$path" == "$existing"* || "$existing" == "$path"* ) &&
              ! ( "$path" == /sub/ && "$existing" == /sub/ ) ]]; then
            echo "ERROR: That path overlaps an existing Nginx location."
            printf '%s\n' "Press Enter to return..."
            read -r input || return 0
            return 0
        fi
    done < <(sed -nE 's/^[[:space:]]*location[[:space:]]+((=|\^~)[[:space:]]+)?(\/[A-Za-z0-9_/-]+)[[:space:]]*\{.*/\3/p' "$site")

    printf 'New subscription base URL: https://%s%s\n' "$domain" "$path"
    printf '%s\n' "Apply and briefly restart 3x-UI? [y/N]:"
    read -r input || return 0
    if [[ "$input" == y || "$input" == Y ]]; then
        docker_3xui_apply_subscription_url "$DOCKER_3XUI_CONTAINER" "$domain" \
            "$db" "$site" "$aliases" "$path" "$old_uri" || true
    else
        echo "Subscription URL change cancelled."
    fi
    printf '%s\n' "Press Enter to return..."
    read -r input || return 0
}



# Reconcile version-specific startup defaults with the managed panel URL.
docker_3xui_preserve_panel_path() {
    local container="$1" port="$2" path="$3" attempt
    [[ "$path" =~ ^/([A-Za-z0-9_-]+/)*$ ]] || return 1
    docker_3xui_load_compat || return 1

    # Wait for the new process to finish opening its database. A response
    # at / is sufficient here because the configured panel can live elsewhere.
    for attempt in {1..20}; do
        if curl --noproxy '*' --silent --max-time 2 --output /dev/null "http://127.0.0.1:$port/"; then
            if docker_3xui_compat_verify_web_base_path "$container" "$path" >/dev/null 2>&1; then
                return 0
            fi

            echo "Restoring the saved panel URI path on the selected image..."
            docker_3xui_compat_configure_web_base_path "$container" "$path" &&
                docker restart "$container" >/dev/null &&
                docker_3xui_compat_verify_web_base_path "$container" "$path"
            return $?
        fi
        sleep 1
    done
    echo "ERROR: The panel listener did not become ready."
    return 1
}

# Verify the configured panel path after starting an image on the host network.
docker_3xui_verify_version_switch() {
    local container="$1" image_id="$2" port="$3" path="$4" attempt
    for attempt in {1..20}; do
        if [[ "$(docker inspect --format '{{.State.Status}} {{.Image}}' "$container" 2>/dev/null)" == "running $image_id" ]] &&
           curl --noproxy '*' --fail --silent --max-time 2 --output /dev/null "http://127.0.0.1:$port$path"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

docker_3xui_apply_version_switch() (
    local target="$1" container="$DOCKER_3XUI_CONTAINER" compose="$DOCKER_3XUI_COMPOSE_FILE"
    local data="$DOCKER_3XUI_DIR" port="$DOCKER_3XUI_PANEL_PORT"
    local path previous_id target_id backup rollback_image

    umask 077
    path="$(sed -n 's/^WEB_BASE_PATH=//p' "$DOCKER_3XUI_COMPAT_ENV")" || return 1
    if [[ ! "$path" =~ ^/([A-Za-z0-9_-]+/)*$ || ! "$port" =~ ^[0-9]+$ ||
          ! -f "$compose" || -L "$compose" || ! -d "$data/db" || -L "$data/db" ||
          ! -s "$data/db/x-ui.db" || -L "$data/db/x-ui.db" ||
          ! -d "$data/cert" || -L "$data/cert" ]] ||
       [[ "$(grep -cE '^[[:space:]]+image:[[:space:]]+' "$compose")" != 1 ]] ||
       ! docker_3xui_is_running; then
        echo "ERROR: Running U-OPTI instance, panel settings and managed Compose file are required."
        return 1
    fi
    previous_id="$(docker inspect --format '{{.Image}}' "$container")" || return 1
    [[ "$previous_id" == sha256:* ]] || return 1

    printf 'Pulling %s before stopping the current instance...\n' "$target"
    docker pull "$target" || {
        echo "ERROR: The requested image could not be downloaded. The running instance was left online."
        return 1
    }
    target_id="$(docker image inspect --format '{{.Id}}' "$target")" || return 1
    [[ "$target_id" == sha256:* ]] || return 1
    if [[ "$target_id" == "$previous_id" ]]; then
        echo "The requested image is already running."
        docker_3xui_sync_subscription_formats "$DOCKER_3XUI_SELECTED_INSTANCE_ID" ||
            echo "WARNING: Could not synchronize HTTPS subscription formats."
        return 0
    fi

    mkdir -p "$data/backups" || return 1
    backup="$(mktemp -d "$data/backups/pre-version-change.XXXXXX")" || return 1
    rollback_image="u-opti/3x-ui-rollback:${backup##*.}"
    cp -a -- "$compose" "$backup/docker-compose.yml" &&
        docker tag "$previous_id" "$rollback_image" || return 1
    printf 'Backup directory: %s\n' "$backup"
    printf '%s\n' "$rollback_image" > "$backup/rollback-image" || return 1

    docker stop "$container" >/dev/null || return 1
    if ! tar -C "$data" -czf "$backup/data.tar.gz" db cert; then
        echo "ERROR: Could not take a stopped-instance data backup."
        docker start "$container" >/dev/null || echo "ERROR: Could not restart the original container."
        return 1
    fi

    if sed -i "s|^\([[:space:]]\+image:\).*|\1 $target|" "$compose" &&
       docker compose -f "$compose" up -d --force-recreate --pull never &&
       docker_3xui_preserve_panel_path "$container" "$port" "$path" &&
       docker_3xui_verify_version_switch "$container" "$target_id" "$port" "$path"; then
        printf 'Image running: %s\n' "$target"
        docker_3xui_sync_subscription_formats "$DOCKER_3XUI_SELECTED_INSTANCE_ID" ||
            echo "WARNING: Could not synchronize HTTPS subscription formats."
        return 0
    fi

    echo "ERROR: The selected version did not pass the panel check. Restoring the previous image and data..."
    if docker compose -f "$compose" stop &&
       mkdir "$backup/restore" "$backup/failed-data" &&
       tar -C "$backup/restore" -xzf "$backup/data.tar.gz" &&
       mv -- "$data/db" "$data/cert" "$backup/failed-data/" &&
       mv -- "$backup/restore/db" "$backup/restore/cert" "$data/" &&
       sed "s|^\([[:space:]]\+image:\).*|\1 $rollback_image|" "$backup/docker-compose.yml" > "$compose" &&
       docker compose -f "$compose" up -d --force-recreate --pull never &&
       docker_3xui_verify_version_switch "$container" "$previous_id" "$port" "$path" &&
       cp -a -- "$backup/docker-compose.yml" "$compose"; then
        echo "Previous image and data restored."
    else
        printf 'ERROR: Rollback incomplete. Recovery files and image details: %s\n' "$backup"
    fi
    return 1
)

docker_3xui_change_version() {
    docker_3xui_select_instance || return 0
    local choice version target

    printf '%s\n' "1) Choose an official Sanaei release" "2) Switch to the U-OPTI fork image" "0) Back"
    printf '%s\n' "Select image source [0-2]:"
    read -r choice || return 0
    case "$choice" in
        1)
            printf '%s\n' "Enter an official Sanaei release (example: v3.13.0), or Enter to cancel:"
            read -r version || return 0
            [[ -n "$version" ]] || return 0
            if [[ ! "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                echo "ERROR: Enter a version like v3.10.0."
                printf '%s\n' "Press Enter to return..."
                read -r choice || return 0
                return 0
            fi
            target="ghcr.io/mhsanaei/3x-ui:v${version#v}"
            ;;
        2) target="$DOCKER_3XUI_IMAGE" ;;
        *) return 0 ;;
    esac

    printf 'Selected image: %s\n' "$target"
    printf '%s\n' "The container will stop briefly for a data backup and version change."
    printf '%s\n' "An older release might not support data created by a newer release."
    printf '%s\n' "Apply this version change? [y/N]:"
    read -r choice || return 0
    if [[ "$choice" == y || "$choice" == Y ]]; then
        docker_3xui_apply_version_switch "$target" || true
    fi
    printf '%s\n' "Press Enter to return..."
    read -r choice || return 0
}


docker_3xui_apply_subscription_port() (
    local old="$1" new="$2" site="$3" db="$DOCKER_3XUI_DIR/db/x-ui.db"
    local compat="$DOCKER_3XUI_COMPAT_ENV" state="$DOCKER_3XUI_INSTANCE_STATE_FILE"
    local container="$DOCKER_3XUI_CONTAINER" domain="$DOCKER_3XUI_DOMAIN"
    local legacy_uri="https://$domain/$old/sub/" clean_uri="https://$domain/sub/"
    local formats="/etc/nginx/u-opti-3xui-subscription-$domain/restored-formats.conf"
    local backup attempt file restored=1 db_changed=0 uri_changed=0 ready=0

    [[ "$domain" =~ ^[A-Za-z0-9.-]+$ && "$old" =~ ^[0-9]+$ && "$new" =~ ^[0-9]+$ ]] || return 1
    umask 077
    for file in "$compat" "$state" "$site" "$db"; do
        if [[ ! -f "$file" || -L "$file" ]]; then
            echo "ERROR: Expected a regular managed configuration file."
            return 1
        fi
    done
    if [[ "$(grep -Fxc "SUBSCRIPTION_PORT=$old" "$compat")" != 1 ||
          "$(grep -Fxc "SUBSCRIPTION_PORT=$old" "$state")" != 1 ||
          "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subPort';")" != "$old" ||
          "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subListen';")" != 127.0.0.1 ||
          "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subPath';")" != /sub/ ]] ||
       ! grep -Fxq "        proxy_pass http://127.0.0.1:$old/sub/;" "$site" ||
       ! grep -Fxq "    location ~ ^/$old/sub/(?<subpath>.*)$ {" "$site" ||
       ! grep -Fxq "        proxy_pass http://127.0.0.1:$old/sub/\$subpath\$is_args\$args;" "$site"; then
        echo "ERROR: The subscription port, path or managed Nginx routes do not match."
        return 1
    fi
    if [[ "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subURI';")" == "$legacy_uri" ]]; then
        uri_changed=1
    fi

    mkdir -p "$DOCKER_3XUI_DIR/backups" || return 1
    backup="$(mktemp -d "$DOCKER_3XUI_DIR/backups/pre-subscription-port.XXXXXX")" || return 1
    cp -a -- "$compat" "$backup/compat.env" &&
        cp -a -- "$state" "$backup/state.env" &&
        cp -a -- "$site" "$backup/nginx.conf" || return 1
    if [[ -e "$formats" || -L "$formats" ]]; then
        [[ -f "$formats" && ! -L "$formats" ]] &&
            cp -a -- "$formats" "$backup/restored-formats.conf" || return 1
    fi
    printf 'Prior port: %s\nPrior legacy URL (if changed): %s\n' "$old" "$([[ "$uri_changed" == 1 ]] && printf '%s' "$legacy_uri")" > "$backup/change-info" || return 1

    if sed -i \
        -e "s|^\([[:space:]]*proxy_pass http://127[.]0[.]0[.]1:\)$old\(/sub/.*\)$|\1$new\2|" \
        -e "s|^\(    location ~ \^/\)$old\(/sub/.*\)$|\1$new\2|" \
        -e "s|^# Subscription: $old$|# Subscription: $new|" "$site" &&
       { [[ ! -f "$backup/restored-formats.conf" ]] ||
         sed -i "s|^        proxy_pass http://127[.]0[.]0[.]1:$old/|        proxy_pass http://127.0.0.1:$new/|" "$formats"; } &&
       nginx -t &&
       sqlite3 -bail -cmd '.timeout 5000' "$db" "
           BEGIN IMMEDIATE;
           UPDATE settings SET value='$new' WHERE key='subPort' AND value='$old';
           UPDATE settings SET value='$clean_uri'
               WHERE key='subURI' AND value='$legacy_uri' AND $uri_changed = 1;
           COMMIT;" &&
       db_changed=1 &&
       [[ "$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subPort';")" == "$new" ]] &&
       docker restart "$container" >/dev/null; then
        for attempt in {1..15}; do
            # /sub/ may return 404 without a subscription ID. An HTTP
            # response is enough to verify the local subscription listener.
            if curl --noproxy '*' --silent --max-time 2 --output /dev/null "http://127.0.0.1:$new/sub/"; then
                ready=1
                break
            fi
            sleep 1
        done
        if [[ "$ready" == 1 ]] &&
           sed -i "s|^SUBSCRIPTION_PORT=$old$|SUBSCRIPTION_PORT=$new|" "$compat" "$state" &&
           systemctl reload nginx; then
            printf 'Subscription listen port: 127.0.0.1:%s\n' "$new"
            if [[ "$uri_changed" == 1 ]]; then
                printf 'New public subscription base URL: %s\n' "$clean_uri"
            fi
            printf 'Backup: %s\n' "$backup"
            return 0
        fi
    fi

    echo "ERROR: Subscription port change failed. Restoring the previous settings..."
    cp -a -- "$backup/compat.env" "$compat" || restored=0
    cp -a -- "$backup/state.env" "$state" || restored=0
    cp -a -- "$backup/nginx.conf" "$site" || restored=0
    if [[ -f "$backup/restored-formats.conf" ]]; then
        cp -a -- "$backup/restored-formats.conf" "$formats" || restored=0
    fi
    if [[ "$db_changed" == 1 ]]; then
        sqlite3 -bail -cmd '.timeout 5000' "$db" "
            BEGIN IMMEDIATE;
            UPDATE settings SET value='$old' WHERE key='subPort' AND value='$new';
            UPDATE settings SET value='$legacy_uri'
                WHERE key='subURI' AND value='$clean_uri' AND $uri_changed = 1;
            COMMIT;" &&
            docker restart "$container" >/dev/null || restored=0
    fi
    nginx -t && systemctl reload nginx || restored=0
    if [[ "$restored" == 1 ]]; then
        echo "Previous subscription port restored."
    else
        echo "ERROR: Rollback incomplete. Use the retained backup."
    fi
    printf 'Backup: %s\n' "$backup"
    return 1
)

docker_3xui_change_subscription_port() {
    docker_3xui_select_instance || return 0

    local domain="$DOCKER_3XUI_DOMAIN" old="$DOCKER_3XUI_SUBSCRIPTION_PORT" new answer
    local site="/etc/nginx/sites-available/3xui-$domain"
    local enabled="/etc/nginx/sites-enabled/3xui-$domain"

    if [[ ! "$domain" =~ ^[A-Za-z0-9.-]+$ || ! "$old" =~ ^[0-9]+$ ||
          ! -L "$enabled" || ! "$enabled" -ef "$site" ]] ||
       ! grep -Fxq '# U-OPTI-MANAGED-3XUI-NGINX' "$site" || ! docker_3xui_is_running; then
        echo "ERROR: A running instance with an enabled, managed HTTPS site is required."
    else
        printf 'Current subscription listen port: %s\n' "$old"
        printf '%s\n' "Enter a new internal subscription port (1024-65535), or Enter to cancel:"
        read -r new || return 0
        [[ -n "$new" ]] || return 0
        if [[ ! "$new" =~ ^[1-9][0-9]{3,4}$ ]] || (( new < 1024 || new > 65535 )); then
            echo "ERROR: Enter a port between 1024 and 65535."
        elif [[ "$new" == "$old" ]]; then
            echo "The subscription already uses that port."
        elif ! docker_3xui_instance_port_available "$new"; then
            echo "ERROR: The requested port is in use or reserved."
        else
            echo "HTTPS still uses port 443. Existing URLs with the old port in their path need updating."
            printf '%s\n' "Apply the new subscription port and briefly restart 3x-UI? [y/N]:"
            read -r answer || return 0
            if [[ "$answer" == y || "$answer" == Y ]]; then
                if docker_3xui_instance_port_available "$new"; then
                    docker_3xui_apply_subscription_port "$old" "$new" "$site" || true
                else
                    echo "ERROR: The requested port is no longer available."
                fi
            fi
        fi
    fi
    printf '%s\n' "Press Enter to return..."
    read -r answer || return 0
}

docker_3xui_change_clash_path_menu() {
    local path answer
    docker_3xui_select_instance || return 0

    printf '%s\n' "New Clash URI path (for example mihomo or /mihomo/, Enter cancels):"
    read -r path || return 0
    [[ -n "$path" ]] || return 0

    printf '%s\n' "This updates the public Clash URL and briefly restarts the selected 3x-UI container."
    printf '%s\n' "Existing profiles using the old Clash URL will need the new URL."
    printf '%s\n' "Apply the Clash URI path change? [y/N]:"
    read -r answer || return 0
    if [[ "$answer" == [yY] ]]; then
        python3 -B "$(dirname "${BASH_SOURCE[0]}")/docker-3xui-db-restore.py" \
            --instance "$DOCKER_3XUI_SELECTED_INSTANCE_ID" --change-clash-path "$path" ||
            echo "Clash URI path change failed. See the diagnostic above."
        printf '%s\n' "Press Enter to return..."
        read -r answer || return 0
    fi
}


docker_3xui_change_json_path_menu() {
    docker_3xui_select_instance || return 0

    local path answer current
    local db="$DOCKER_3XUI_DIR/db/x-ui.db"
    if [[ ! -f "$db" || -L "$db" ]]; then
        echo "ERROR: The selected instance database is unavailable."
        printf '%s\n' "Press Enter to return..."
        read -r answer || return 0
        return 0
    fi

    current="$(sqlite3 -readonly "$db" "SELECT value FROM settings WHERE key='subJsonPath' LIMIT 1;" 2>/dev/null || true)"
    printf 'Current JSON URI Path: %s\n' "${current:-not configured}"
    printf '%s\n' "Enter a new JSON URI path (example: /my-json/ or my-json), or Enter to cancel:"
    read -r path || return 0
    [[ -n "$path" ]] || return 0

    printf '%s\n' "This updates JSON URI Path, JSON Reverse Proxy URI and its managed HTTPS route."
    printf '%s\n' "The selected 3x-UI container will restart briefly. Existing JSON links will change."
    printf '%s\n' "Apply the JSON URI path change? [y/N]:"
    read -r answer || return 0
    if [[ "$answer" == [yY] ]]; then
        python3 -B "$(dirname "${BASH_SOURCE[0]}")/docker-3xui-db-restore.py" \
            --instance "$DOCKER_3XUI_SELECTED_INSTANCE_ID" --change-json-path "$path" ||
            echo "JSON URI path change failed. See the diagnostic above."
    else
        echo "JSON URI path change cancelled."
    fi
    printf '%s\n' "Press Enter to return..."
    read -r answer || return 0
}


docker_3xui_subscription_url_menu() {
    local choice
    while true; do
        printf '\n%s\n' "Change Subscription URL" \
            "1) Change standard subscription URL" "2) Change Clash URI Path" \
            "3) Change JSON URI Path" "0) Back" \
            "Please enter your selection [0-3]:"
        read -r choice || return 0
        case "$choice" in
            1) docker_3xui_change_subscription_url ;;
            2) docker_3xui_change_clash_path_menu ;;
            3) docker_3xui_change_json_path_menu ;;
            0) return ;;
            *) echo "Invalid selection!" ;;
        esac
    done
}


docker_3xui_route_sync_menu() {
    local choice
    while true; do
        printf '\n%s\n' "Nginx Route Sync" \
            "1) Sync guarded dynamic XHTTP / WS routes" "2) Sync Clash / Mihomo and JSON subscription URLs" \
            "0) Back" "Please enter your selection [0-2]:"
        read -r choice || return 0
        case "$choice" in
            1) docker_3xui_xhttp_guard_menu ;;
            2)
                if docker_3xui_select_instance; then
                    if docker_3xui_sync_subscription_formats "$DOCKER_3XUI_SELECTED_INSTANCE_ID"; then
                        echo "Subscription route check complete."
                    fi
                    printf '%s\n' "Press Enter to return..."
                    read -r choice || return 0
                fi
                ;;
            0) return ;;
            *) echo "Invalid selection!" ;;
        esac
    done
}


show_docker_3xui_menu() {
    while true; do
        clear

        echo "======================================"
        echo "       3x-UI Docker Management"
        echo "======================================"
        echo
        echo "1) Install 3x-UI in Docker"
        echo "2) Start 3x-UI"
        echo "3) Stop 3x-UI"
        echo "4) Change Panel Port"
        echo "5) Change Subscription Port"
        echo "6) Change Panel URI Path"
        echo "7) Change Subscription URL"
        echo "8) Restart 3x-UI"
        echo "9) Update 3x-UI"
        echo "10) Backup 3x-UI"
        echo "11) Restore 3x-UI"
        echo "12) Uninstall 3x-UI"
        echo "13) Show Status"
        echo "14) Sanaei 3x-UI Management"
        echo "15) Nginx / SSL Configuration"
        echo "16) Default Website / FakeSite"
        echo "17) Sync XHTTP / WS and subscription routes"
        echo "18) Change 3x-UI Version"
        echo
        echo "0) Back"
        echo

        printf '%s\n' "Please enter your selection [0-18]:"
        read -r DOCKER_3XUI_CHOICE || return 0
        DOCKER_3XUI_CHOICE="${DOCKER_3XUI_CHOICE#"${DOCKER_3XUI_CHOICE%%[![:space:]]*}"}"
        DOCKER_3XUI_CHOICE="${DOCKER_3XUI_CHOICE%"${DOCKER_3XUI_CHOICE##*[![:space:]]}"}"

        case "$DOCKER_3XUI_CHOICE" in
            1) docker_3xui_install ;;
            2) docker_3xui_start ;;
            3) docker_3xui_stop ;;
            4) docker_3xui_change_panel_port ;;
            5) docker_3xui_change_subscription_port ;;
            6) docker_3xui_change_panel_path ;;
            7) docker_3xui_subscription_url_menu ;;
            8) docker_3xui_restart ;;
            9) docker_3xui_update ;;
            10) docker_3xui_backup ;;
            11) docker_3xui_restore ;;
            12) docker_3xui_uninstall ;;
            13) docker_3xui_status ;;
            14) docker_3xui_sanaei_management ;;
            15) docker_3xui_nginx_ssl_management ;;
            16) docker_3xui_fakesite_management ;;
            17) docker_3xui_route_sync_menu ;;
            18) docker_3xui_change_version ;;
            0) break ;;
            *) echo; echo "Invalid selection!"; sleep 2 ;;
        esac
    done
}
