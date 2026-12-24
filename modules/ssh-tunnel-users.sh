#!/bin/bash

# U-OPTI - managed SSH TCP-forwarding-only accounts.
# Sourced by modules/ssh.sh.

if [ -z "$UOPTI_SSH_DIR" ]; then UOPTI_SSH_DIR="/etc/u-opti/ssh"; fi
SSH_TUNNEL_USERS_DIR="/etc/u-opti/ssh/tunnel-users"
SSH_TUNNEL_SSHD_FILE="/etc/ssh/sshd_config.d/99-uopti-ssh-tunnel-users.conf"
SSH_TUNNEL_UFW4_FILE="/etc/ufw/before.rules"
SSH_TUNNEL_UFW6_FILE="/etc/ufw/before6.rules"
SSH_TUNNEL_BACKUP_DIR="/etc/u-opti/ssh/tunnel-user-backups"
SSH_TUNNEL_RESOLV_CONF="/etc/resolv.conf"

SSH_TUNNEL_SSH_BEGIN="# BEGIN U-OPTI MANAGED SSH TUNNEL USERS"
SSH_TUNNEL_SSH_END="# END U-OPTI MANAGED SSH TUNNEL USERS"
SSH_TUNNEL_UFW4_BEGIN="# BEGIN U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW4_END="# END U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW6_BEGIN="# BEGIN U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW6_END="# END U-OPTI SSH TUNNEL USER EGRESS"

ssh_tunnel_users_require_root() {
    [ "$EUID" -eq 0 ] || { echo "ERROR: Root privileges are required."; return 1; }
}

ssh_tunnel_users_valid_name() {
    [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && [ "$1" != "root" ] && [ "$1" != "nobody" ]
}

ssh_tunnel_users_load_records() {
    local file name uid state current_uid
    [ -d "$SSH_TUNNEL_USERS_DIR" ] || return 0
    [ ! -L "$SSH_TUNNEL_USERS_DIR" ] &&
        [ "$(stat -c %u "$SSH_TUNNEL_USERS_DIR" 2>/dev/null)" = "0" ] || {
        echo "HOLD: Tunnel-user state directory must be root-owned and not a symlink." >&2
        return 1
    }
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        [ ! -L "$file" ] && [ "$(stat -c %u "$file" 2>/dev/null)" = "0" ] || {
            echo "HOLD: Unsafe tunnel-user state file: $file" >&2
            return 1
        }
        name="$(basename "$file" .state)"
        ssh_tunnel_users_valid_name "$name" || return 1
        IFS=' ' read -r uid state < "$file" || return 1
        [[ "$uid" =~ ^[0-9]+$ ]] || return 1
        [[ "$state" == "active" || "$state" == "disabled" ]] || return 1
        current_uid="$(id -u "$name" 2>/dev/null || true)"
        [ -n "$current_uid" ] && [ "$current_uid" = "$uid" ] || {
            echo "HOLD: UID mismatch for $name (stored=$uid current=${current_uid:-missing})." >&2
            return 1
        }
    done
}

ssh_tunnel_users_render_sshd_config() {
    local file name uid state found=0
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        found=1
        break
    done
    [ "$found" = "1" ] || return 0
    echo "$SSH_TUNNEL_SSH_BEGIN"
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        name="$(basename "$file" .state)"
        IFS=' ' read -r uid state < "$file"
        printf 'Match User %s\n' "$name"
        if [ "$state" = "active" ]; then
            cat <<'EOF'
    PasswordAuthentication yes
    PubkeyAuthentication yes
    KbdInteractiveAuthentication no
    GSSAPIAuthentication no
    HostbasedAuthentication no
    PermitEmptyPasswords no
    AllowTcpForwarding local
    PermitOpen any
    GatewayPorts no
    MaxSessions 0
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    PermitUserRC no
    PermitUserEnvironment no
EOF
        else
            cat <<'EOF'
    PasswordAuthentication no
    PubkeyAuthentication no
    KbdInteractiveAuthentication no
    GSSAPIAuthentication no
    HostbasedAuthentication no
    AllowTcpForwarding no
    PermitOpen none
    GatewayPorts no
    MaxSessions 0
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    PermitUserRC no
    PermitUserEnvironment no
EOF
        fi
    done
    echo "Match all"
    echo "$SSH_TUNNEL_SSH_END"
}

ssh_tunnel_users_local4_cidrs() {
    {
        ip -4 route show table local 2>/dev/null |
            awk '$1 == "local" { if ($2 ~ /\//) print $2; else print $2 "/32" }'
        ip -4 route show table main proto kernel scope link 2>/dev/null |
            awk '$1 ~ /^[0-9.]+\/[0-9]+$/ { print $1 }'
    } | sort -u
}

ssh_tunnel_users_local6_cidrs() {
    {
        ip -6 route show table local 2>/dev/null |
            awk '$1 == "local" { if ($2 ~ /\//) print $2; else print $2 "/128" }'
        ip -6 route show table main proto kernel scope link 2>/dev/null |
            awk '$1 ~ /:/ && $1 ~ /\// { print $1 }'
    } | sort -u
}

ssh_tunnel_users_render_ssh_control_reply_rules() {
    local chain="$1" uid="$2" port
    command -v sshd >/dev/null 2>&1 || return 0
    while IFS= read -r port; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        printf -- '-A %s -m owner --uid-owner %s -p tcp --sport %s -m conntrack --ctstate ESTABLISHED -j ACCEPT\n' "$chain" "$uid" "$port"
    done < <(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}')
}

ssh_tunnel_users_render_ufw4_block() {
    local file uid state dns cidr found=0 rest
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        found=1
        break
    done
    [ "$found" = "1" ] || return 0
    echo "$SSH_TUNNEL_UFW4_BEGIN"
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        IFS=' ' read -r uid state < "$file"
        [[ "$uid" =~ ^[0-9]+$ ]] || return 1
        # Allow DNS to the local resolver before dropping loopback.
        for dns in 127.0.0.53 127.0.0.54; do
            printf -- '-A ufw-before-output -m owner --uid-owner %s -p udp -d %s/32 --dport 53 -j ACCEPT\n' "$uid" "$dns"
            printf -- '-A ufw-before-output -m owner --uid-owner %s -p tcp -d %s/32 --dport 53 -j ACCEPT\n' "$uid" "$dns"
        done
        if [ -r "$SSH_TUNNEL_RESOLV_CONF" ]; then
            while read -r keyword dns rest; do
                [ "$keyword" = "nameserver" ] || continue
                [[ "$dns" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
                printf -- '-A ufw-before-output -m owner --uid-owner %s -p udp -d %s/32 --dport 53 -j ACCEPT\n' "$uid" "$dns"
                printf -- '-A ufw-before-output -m owner --uid-owner %s -p tcp -d %s/32 --dport 53 -j ACCEPT\n' "$uid" "$dns"
            done < "$SSH_TUNNEL_RESOLV_CONF"
        fi
        ssh_tunnel_users_render_ssh_control_reply_rules ufw-before-output "$uid"
        while IFS= read -r cidr; do
            [ -n "$cidr" ] || continue
            printf -- '-A ufw-before-output -m owner --uid-owner %s -d %s -j DROP\n' "$uid" "$cidr"
        done <<'EOF'
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.0.0.0/24
192.0.2.0/24
192.88.99.0/24
192.168.0.0/16
198.18.0.0/15
198.51.100.0/24
203.0.113.0/24
224.0.0.0/4
240.0.0.0/4
255.255.255.255/32
EOF
        while IFS= read -r cidr; do
            [[ "$cidr" =~ ^[0-9.]+/[0-9]+$ ]] || continue
            printf -- '-A ufw-before-output -m owner --uid-owner %s -d %s -j DROP\n' "$uid" "$cidr"
        done < <(ssh_tunnel_users_local4_cidrs)
    done
    echo "$SSH_TUNNEL_UFW4_END"
}

ssh_tunnel_users_render_ufw6_block() {
    local file uid state dns cidr found=0 rest
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        found=1
        break
    done
    [ "$found" = "1" ] || return 0
    echo "$SSH_TUNNEL_UFW6_BEGIN"
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        IFS=' ' read -r uid state < "$file"
        [[ "$uid" =~ ^[0-9]+$ ]] || return 1
        if [ -r "$SSH_TUNNEL_RESOLV_CONF" ]; then
            while read -r keyword dns rest; do
                [ "$keyword" = "nameserver" ] || continue
                [[ "$dns" == *:* ]] || continue
                printf -- '-A ufw6-before-output -m owner --uid-owner %s -p udp -d %s --dport 53 -j ACCEPT\n' "$uid" "$dns"
                printf -- '-A ufw6-before-output -m owner --uid-owner %s -p tcp -d %s --dport 53 -j ACCEPT\n' "$uid" "$dns"
            done < "$SSH_TUNNEL_RESOLV_CONF"
        fi
        ssh_tunnel_users_render_ssh_control_reply_rules ufw6-before-output "$uid"
        while IFS= read -r cidr; do
            [ -n "$cidr" ] || continue
            printf -- '-A ufw6-before-output -m owner --uid-owner %s -d %s -j DROP\n' "$uid" "$cidr"
        done <<'EOF'
::/128
::1/128
::ffff:0:0/96
64:ff9b::/96
100::/64
2001:db8::/32
fc00::/7
fe80::/10
ff00::/8
EOF
        while IFS= read -r cidr; do
            [[ "$cidr" == *:* && "$cidr" == */* ]] || continue
            printf -- '-A ufw6-before-output -m owner --uid-owner %s -d %s -j DROP\n' "$uid" "$cidr"
        done < <(ssh_tunnel_users_local6_cidrs)
    done
    echo "$SSH_TUNNEL_UFW6_END"
}

ssh_tunnel_users_replace_marker_block() {
    local source="$1" block_file="$2" destination="$3" begin="$4" end="$5" anchor="$6"
    python3 - "$source" "$block_file" "$destination" "$begin" "$end" "$anchor" <<'PY_SSH_TUNNEL_PATCH'
import pathlib
import sys
source, block_file, destination, begin, end, anchor = sys.argv[1:]
try:
    lines = pathlib.Path(source).read_text(encoding="utf-8").splitlines()
    block = pathlib.Path(block_file).read_text(encoding="utf-8").splitlines()
    starts = [i for i, line in enumerate(lines) if line == begin]
    ends = [i for i, line in enumerate(lines) if line == end]
    if len(starts) != len(ends) or len(starts) > 1:
        raise ValueError("managed markers are duplicated or incomplete")
    if starts:
        if starts[0] >= ends[0]:
            raise ValueError("managed marker order is invalid")
        lines = lines[:starts[0]] + lines[ends[0] + 1:]
    if sum(1 for line in lines if line == anchor) != 1:
        raise ValueError("expected insertion anchor exactly once")
    if block:
        if block[0] != begin or block[-1] != end:
            raise ValueError("candidate markers are invalid")
        if block.count(begin) != 1 or block.count(end) != 1:
            raise ValueError("candidate contains duplicate markers")
        index = lines.index(anchor)
        lines = lines[:index] + block + lines[index:]
    pathlib.Path(destination).write_text("\n".join(lines) + "\n", encoding="utf-8")
except (OSError, UnicodeError, ValueError) as exc:
    sys.exit("HOLD: Could not safely update UFW managed block: " + str(exc))
PY_SSH_TUNNEL_PATCH
}

ssh_tunnel_users_install_file() {
    local source="$1" target="$2" mode="$3" tmp
    tmp="$(mktemp "${target}.uopti.XXXXXX")" || return 1
    cp -- "$source" "$tmp" || { rm -f "$tmp"; return 1; }
    if [ -e "$target" ]; then
        chown --reference="$target" "$tmp" &&
            chmod --reference="$target" "$tmp" || { rm -f "$tmp"; return 1; }
    else
        chown root:root "$tmp" && chmod "$mode" "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    mv -f -- "$tmp" "$target"
}

ssh_tunnel_users_context() {
    local peer="127.0.0.1" peer_port="" local_addr="127.0.0.1" local_port current_port
    current_port="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')"
    [[ "$current_port" =~ ^[0-9]+$ ]] || current_port=22
    local_port="$current_port"
    if [ -n "${SSH_CONNECTION:-}" ]; then
        read -r peer peer_port local_addr local_port <<< "$SSH_CONNECTION"
        [[ "$local_port" =~ ^[0-9]+$ ]] || local_port="$current_port"
    fi
    printf 'host=localhost,addr=%s,laddr=%s,lport=%s\n' "$peer" "$local_addr" "$local_port"
}

ssh_tunnel_users_effective_value() {
    local username="$1" context="$2" key="$3"
    sshd -T -C "user=$username,$context" 2>/dev/null |
        awk -v key="$key" '$1 == key {print $2; exit}'
}

ssh_tunnel_users_root_snapshot() {
    local context="$1"
    sshd -T -C "user=root,$context" 2>/dev/null |
        awk '$1 == "permitrootlogin" || $1 == "passwordauthentication" || $1 == "pubkeyauthentication" {print $1 "=" $2}' |
        sort
}

ssh_tunnel_users_verify_effective() {
    local file username uid state context key expected actual
    context="$(ssh_tunnel_users_context)"
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        username="$(basename "$file" .state)"
        IFS=' ' read -r uid state < "$file"
        if [ "$state" = "active" ]; then
            for key in \
                "passwordauthentication=yes" \
                "pubkeyauthentication=yes" \
                "kbdinteractiveauthentication=no" \
                "gssapiauthentication=no" \
                "hostbasedauthentication=no" \
                "allowtcpforwarding=local" \
                "permitopen=any" \
                "maxsessions=0" \
                "permittty=no" \
                "x11forwarding=no" \
                "allowagentforwarding=no" \
                "allowstreamlocalforwarding=no" \
                "permittunnel=no" \
                "permituserrc=no" \
                "permituserenvironment=no"; do
                expected="${key#*=}"
                key="${key%%=*}"
                actual="$(ssh_tunnel_users_effective_value "$username" "$context" "$key")"
                [ "$actual" = "$expected" ] || {
                    echo "ERROR: SSH mismatch for $username: $key=$actual (expected $expected)." >&2
                    return 1
                }
            done
        else
            for key in \
                "passwordauthentication=no" \
                "pubkeyauthentication=no" \
                "kbdinteractiveauthentication=no" \
                "allowtcpforwarding=no" \
                "maxsessions=0" \
                "permittty=no" \
                "x11forwarding=no" \
                "allowagentforwarding=no" \
                "allowstreamlocalforwarding=no" \
                "permittunnel=no"; do
                expected="${key#*=}"
                key="${key%%=*}"
                actual="$(ssh_tunnel_users_effective_value "$username" "$context" "$key")"
                [ "$actual" = "$expected" ] || {
                    echo "ERROR: SSH mismatch for disabled user $username: $key=$actual (expected $expected)." >&2
                    return 1
                }
            done
        fi
    done
}

ssh_tunnel_users_ufw_preflight() {
    local status
    status="$(ufw status 2>/dev/null | head -n 1)"
    [ "$status" = "Status: active" ] || {
        echo "HOLD: UFW must be active before creating a restricted SSH tunnel user." >&2
        return 1
    }
    [ -f "$SSH_TUNNEL_UFW4_FILE" ] && [ ! -L "$SSH_TUNNEL_UFW4_FILE" ] || return 1
    [ -f "$SSH_TUNNEL_UFW6_FILE" ] && [ ! -L "$SSH_TUNNEL_UFW6_FILE" ] || return 1
    grep -Eq '^IPV6=yes([[:space:]]|$)' /etc/default/ufw 2>/dev/null || {
        echo "HOLD: UFW IPv6 must be enabled for tunnel-user isolation." >&2
        return 1
    }
    grep -Fqx -- '-A ufw-before-output -o lo -j ACCEPT' "$SSH_TUNNEL_UFW4_FILE" || return 1
    grep -Fqx -- '-A ufw6-before-output -o lo -j ACCEPT' "$SSH_TUNNEL_UFW6_FILE" || return 1
    grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/\*\.conf' /etc/ssh/sshd_config || {
        echo "HOLD: sshd_config does not include sshd_config.d/*.conf." >&2
        return 1
    }
    iptables -m owner -h 2>&1 | grep -q -- '--uid-owner' || return 1
    ip6tables -m owner -h 2>&1 | grep -q -- '--uid-owner' || return 1
    command -v ip >/dev/null 2>&1 &&
        command -v python3 >/dev/null 2>&1 &&
        command -v ufw >/dev/null 2>&1 &&
        command -v sshd >/dev/null 2>&1 || return 1
}

ssh_tunnel_users_backup_create() {
    local username="$1" old_shell="$2" backup dir
    for dir in /etc/u-opti /etc/u-opti/ssh "$SSH_TUNNEL_BACKUP_DIR"; do
        if [ -L "$dir" ]; then
            echo "HOLD: Refusing symlink directory: $dir" >&2
            return 1
        fi
        if [ -e "$dir" ] && {
            [ ! -d "$dir" ] ||
            [ "$(stat -c %u "$dir" 2>/dev/null)" != "0" ] ||
            [ "$(stat -c %a "$dir" 2>/dev/null)" != "700" ] &&
                [ "$dir" = "$SSH_TUNNEL_BACKUP_DIR" ];
        }; then
            echo "HOLD: Backup/state directory must be a root-owned directory: $dir" >&2
            return 1
        fi
    done
    [ -d /etc/u-opti ] || install -d -o root -g root -m 0755 /etc/u-opti || return 1
    [ -d /etc/u-opti/ssh ] || install -d -o root -g root -m 0700 /etc/u-opti/ssh || return 1
    [ -d "$SSH_TUNNEL_BACKUP_DIR" ] || install -d -o root -g root -m 0700 "$SSH_TUNNEL_BACKUP_DIR" || return 1
    chmod 0700 "$SSH_TUNNEL_BACKUP_DIR" || return 1
    backup="$(mktemp -d "$SSH_TUNNEL_BACKUP_DIR/backup.XXXXXXXX")" || return 1
    chmod 0700 "$backup" || return 1
    cp -a "$SSH_TUNNEL_UFW4_FILE" "$backup/before.rules" &&
        cp -a "$SSH_TUNNEL_UFW6_FILE" "$backup/before6.rules" || {
            rm -rf "$backup"
            return 1
        }
    if [ -e "$SSH_TUNNEL_SSHD_FILE" ]; then
        [ -f "$SSH_TUNNEL_SSHD_FILE" ] && [ ! -L "$SSH_TUNNEL_SSHD_FILE" ] || {
            rm -rf "$backup"
            return 1
        }
        cp -a "$SSH_TUNNEL_SSHD_FILE" "$backup/sshd.conf" || { rm -rf "$backup"; return 1; }
    else
        : > "$backup/sshd.conf.was-absent"
    fi
    if [ -d "$SSH_TUNNEL_USERS_DIR" ]; then
        [ ! -L "$SSH_TUNNEL_USERS_DIR" ] || { rm -rf "$backup"; return 1; }
        cp -a "$SSH_TUNNEL_USERS_DIR" "$backup/users" || { rm -rf "$backup"; return 1; }
    else
        : > "$backup/users.was-absent"
    fi
    printf '%s\n' "$username" > "$backup/account"
    printf '%s\n' "$old_shell" > "$backup/old-shell"
    echo "$backup"
}

ssh_tunnel_users_restore_files() {
    local backup="$1"
    [ -d "$backup" ] || return 1
    cp -a "$backup/before.rules" "$SSH_TUNNEL_UFW4_FILE" &&
        cp -a "$backup/before6.rules" "$SSH_TUNNEL_UFW6_FILE" || return 1
    if [ -f "$backup/sshd.conf" ]; then
        cp -a "$backup/sshd.conf" "$SSH_TUNNEL_SSHD_FILE" || return 1
    else
        rm -f "$SSH_TUNNEL_SSHD_FILE" || return 1
    fi
    rm -rf "$SSH_TUNNEL_USERS_DIR" || return 1
    if [ -d "$backup/users" ]; then cp -a "$backup/users" "$SSH_TUNNEL_USERS_DIR" || return 1; fi
}

ssh_tunnel_users_rollback() {
    local backup="$1" username="$2" created="$3" old_shell="$4" failed=0
    echo "Rolling back SSH tunnel-user changes..."
    ssh_tunnel_users_restore_files "$backup" || failed=1
    if [ "$created" = "yes" ]; then
        userdel --remove "$username" >/dev/null 2>&1 || failed=1
    elif [ -n "$old_shell" ]; then
        usermod --shell "$old_shell" "$username" >/dev/null 2>&1 || failed=1
    fi
    ufw reload >/dev/null 2>&1 || failed=1
    systemctl reload ssh.service >/dev/null 2>&1 || failed=1
    if [ "$failed" -eq 0 ]; then
        echo "Previous SSH/UFW files and account shell restored. Backup retained: $backup"
        return 0
    fi
    echo "HOLD: Automatic rollback incomplete. Recovery backup: $backup" >&2
    return 1
}

ssh_tunnel_users_build_candidates() {
    local tmp="$1"
    ssh_tunnel_users_load_records || return 1
    ssh_tunnel_users_render_sshd_config > "$tmp/sshd.conf" || return 1
    ssh_tunnel_users_render_ufw4_block > "$tmp/ufw4.block" || return 1
    ssh_tunnel_users_render_ufw6_block > "$tmp/ufw6.block" || return 1
    ssh_tunnel_users_replace_marker_block "$SSH_TUNNEL_UFW4_FILE" "$tmp/ufw4.block" "$tmp/before.rules" \
        "$SSH_TUNNEL_UFW4_BEGIN" "$SSH_TUNNEL_UFW4_END" "-A ufw-before-output -o lo -j ACCEPT" || return 1
    ssh_tunnel_users_replace_marker_block "$SSH_TUNNEL_UFW6_FILE" "$tmp/ufw6.block" "$tmp/before6.rules" \
        "$SSH_TUNNEL_UFW6_BEGIN" "$SSH_TUNNEL_UFW6_END" "-A ufw6-before-output -o lo -j ACCEPT" || return 1
}

ssh_tunnel_users_apply_managed_state() {
    local backup="$1" username="$2" created="$3" old_shell="$4"
    local tmp context root_after root_before
    tmp="$(mktemp -d)" || return 1
    if ! ssh_tunnel_users_build_candidates "$tmp"; then
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi
    if [ -s "$tmp/sshd.conf" ]; then
        if [ -e "$SSH_TUNNEL_SSHD_FILE" ] &&
           ! grep -Fq "$SSH_TUNNEL_SSH_BEGIN" "$SSH_TUNNEL_SSHD_FILE"; then
            echo "HOLD: Existing SSH include is not U-OPTI-managed: $SSH_TUNNEL_SSHD_FILE" >&2
            rm -rf "$tmp"
            ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
            return 1
        fi
        ssh_tunnel_users_install_file "$tmp/sshd.conf" "$SSH_TUNNEL_SSHD_FILE" 0644 || {
            rm -rf "$tmp"
            ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
            return 1
        }
    else
        rm -f "$SSH_TUNNEL_SSHD_FILE"
    fi
    ssh_tunnel_users_install_file "$tmp/before.rules" "$SSH_TUNNEL_UFW4_FILE" 0640 &&
        ssh_tunnel_users_install_file "$tmp/before6.rules" "$SSH_TUNNEL_UFW6_FILE" 0640 || {
            rm -rf "$tmp"
            ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
            return 1
        }

    context="$(ssh_tunnel_users_context)"
    root_before="$SSH_TUNNEL_ROOT_AUTH_BEFORE"
    if ! sshd -t || ! ssh_tunnel_users_verify_effective; then
        echo "ERROR: SSH validation failed; rolling back." >&2
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi
    root_after="$(ssh_tunnel_users_root_snapshot "$context")"
    if [ -n "$root_before" ] && [ "$root_after" != "$root_before" ]; then
        echo "ERROR: Root SSH authentication changed; rolling back." >&2
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi
    if ! ufw --dry-run reload >/dev/null 2>&1; then
        echo "ERROR: UFW dry-run validation failed; rolling back." >&2
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi
    if ! ufw reload; then
        echo "ERROR: UFW reload failed; rolling back." >&2
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi
    if ! systemctl reload ssh.service || ! systemctl is-active --quiet ssh.service; then
        echo "ERROR: SSH reload failed; rolling back." >&2
        rm -rf "$tmp"
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        return 1
    fi

    echo
    echo "======================================"
    echo "      SSH Tunnel User Ready"
    echo "======================================"
    echo "User       : $username"
    echo "UID        : $(id -u "$username" 2>/dev/null)"
    echo "SSH Port   : $(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')"
    echo "SSH Access : TCP forwarding only"
    echo "Shell/SFTP : blocked (MaxSessions 0)"
    echo "Sudo       : not granted"
    echo "Firewall   : private/local destinations blocked for this UID"
    echo "Backup     : $backup"
    echo
    echo "Keep the current root session open until sing-box is tested."
    rm -rf "$tmp"
}

ssh_tunnel_users_preflight_account() {
    local username="$1" uid groups group sudo_report shell passwd_state
    local denied_groups=" root sudo wheel admin adm docker lxd disk shadow systemd-journal libvirt kvm "
    getent passwd "$username" >/dev/null 2>&1 || return 1
    uid="$(id -u "$username" 2>/dev/null || true)"
    [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge 1000 ] || {
        echo "HOLD: Existing account must have UID >= 1000." >&2
        return 1
    }
    groups="$(id -nG "$username" 2>/dev/null || true)"
    for group in $groups; do
        case "$denied_groups" in
            *" $group "*) echo "HOLD: Account belongs to privileged group '$group'." >&2; return 1 ;;
        esac
    done
    if command -v sudo >/dev/null 2>&1; then
        sudo_report="$(sudo -n -l -U "$username" 2>&1 || true)"
        if ! grep -Eiq 'not allowed to run sudo|not allowed to execute|may not run sudo|is not allowed' <<< "$sudo_report"; then
            echo "HOLD: Could not prove the account has no sudo privileges." >&2
            echo "$sudo_report" >&2
            return 1
        fi
    fi
    passwd_state="$(passwd -S "$username" 2>/dev/null | awk '{print $2}')"
    [ "$passwd_state" = "P" ] || {
        echo "HOLD: Existing account password is locked or absent. Set a valid password first." >&2
        return 1
    }
    shell="$(getent passwd "$username" | cut -d: -f7)"
    printf '%s\n' "$uid" "$shell"
}

ssh_tunnel_users_set_password() {
    local username="$1" password confirm
    while true; do
        read -r -s -p "Set password for $username (minimum 16 characters): " password
        echo
        read -r -s -p "Confirm password: " confirm
        echo
        if [ "$password" != "$confirm" ]; then
            echo "Passwords do not match."
            unset password confirm
            continue
        fi
        if [ "${#password}" -lt 16 ] || [[ "$password" == *:* ]]; then
            echo "Use at least 16 characters and do not include a colon."
            unset password confirm
            continue
        fi
        if ! printf '%s:%s\n' "$username" "$password" | chpasswd; then
            unset password confirm
            echo "ERROR: Password could not be set."
            return 1
        fi
        unset password confirm
        return 0
    done
}

ssh_tunnel_users_create() {
    local username answer created="no" old_shell="" uid nologin backup account_info
    clear
    echo "======================================"
    echo "       Create / Adopt Tunnel User"
    echo "======================================"
    echo "For sing-box SSH outbound: TCP forwarding only."
    echo "No shell, command execution, SFTP, X11, agent forwarding or sudo."
    echo
    ssh_tunnel_users_require_root || { read -rp "Press Enter to return..."; return; }
    ssh_tunnel_users_ufw_preflight || { echo "Firewall preflight failed."; read -rp "Press Enter to return..."; return; }
    read -r -p "Tunnel username (0 to cancel): " username
    [ "$username" = "0" ] && return
    if ! ssh_tunnel_users_valid_name "$username"; then
        echo "ERROR: Invalid Linux username. Use lowercase letters, digits, _ or -."
        read -rp "Press Enter to return..."
        return
    fi
    ssh_tunnel_users_load_records || { read -rp "Press Enter to return..."; return; }
    if [ -f "$SSH_TUNNEL_USERS_DIR/$username.state" ]; then
        echo "$username is already managed by U-OPTI."
        read -rp "Press Enter to return..."
        return
    fi
    nologin="$(command -v nologin 2>/dev/null || true)"
    [ -n "$nologin" ] && [ -x "$nologin" ] || {
        echo "HOLD: nologin shell was not found."
        read -rp "Press Enter to return..."
        return
    }

    if getent passwd "$username" >/dev/null 2>&1; then
        if ! account_info="$(ssh_tunnel_users_preflight_account "$username")"; then
            read -rp "Press Enter to return..."
            return
        fi
        uid="$(printf '%s\n' "$account_info" | sed -n '1p')"
        old_shell="$(printf '%s\n' "$account_info" | sed -n '2p')"
        echo
        echo "Existing account detected:"
        echo "User   : $username"
        echo "UID    : $uid"
        echo "Groups : $(id -nG "$username")"
        echo "Shell  : $old_shell"
        echo "Existing password will be preserved."
        read -r -p "Adopt as tunnel-only user? [y/N]: " answer
        [[ "$answer" == "y" || "$answer" == "Y" ]] || return
    else
        created="yes"
        useradd --create-home --user-group --shell "$nologin" "$username" || {
            echo "ERROR: useradd failed."
            read -rp "Press Enter to return..."
            return
        }
        uid="$(id -u "$username" 2>/dev/null || true)"
        [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge 1000 ] || {
            userdel --remove "$username" >/dev/null 2>&1 || true
            echo "ERROR: Created account did not receive an ordinary UID."
            read -rp "Press Enter to return..."
            return
        }
        if ! ssh_tunnel_users_set_password "$username"; then
            userdel --remove "$username" >/dev/null 2>&1 || true
            read -rp "Press Enter to return..."
            return
        fi
    fi

    backup="$(ssh_tunnel_users_backup_create "$username" "$old_shell")" || {
        if [ "$created" = "yes" ]; then userdel --remove "$username" >/dev/null 2>&1 || true; fi
        echo "ERROR: Could not create recovery backup; no SSH/UFW config changed."
        read -rp "Press Enter to return..."
        return
    }
    install -d -o root -g root -m 0700 "$SSH_TUNNEL_USERS_DIR" || {
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        read -rp "Press Enter to return..."
        return
    }
    if ! printf '%s active\n' "$uid" > "$SSH_TUNNEL_USERS_DIR/$username.state" ||
       ! chown root:root "$SSH_TUNNEL_USERS_DIR/$username.state" ||
       ! chmod 0600 "$SSH_TUNNEL_USERS_DIR/$username.state"; then
        ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
        read -rp "Press Enter to return..."
        return
    fi
    if [ "$created" != "yes" ] && [ "$old_shell" != "$nologin" ]; then
        usermod --shell "$nologin" "$username" || {
            ssh_tunnel_users_rollback "$backup" "$username" "$created" "$old_shell"
            read -rp "Press Enter to return..."
            return
        }
    fi

    SSH_TUNNEL_ROOT_AUTH_BEFORE="$(ssh_tunnel_users_root_snapshot "$(ssh_tunnel_users_context)")"
    ssh_tunnel_users_apply_managed_state "$backup" "$username" "$created" "$old_shell"
    local result=$?
    unset SSH_TUNNEL_ROOT_AUTH_BEFORE
    [ "$result" -eq 0 ] || { read -rp "Press Enter to return..."; return; }
    read -rp "Press Enter to return..."
}

ssh_tunnel_users_set_state() {
    local username="$1" state="$2" backup uid old_state old_shell
    [ "$state" = "active" ] || [ "$state" = "disabled" ] || return 1
    ssh_tunnel_users_load_records || return 1
    [ -f "$SSH_TUNNEL_USERS_DIR/$username.state" ] || return 1
    IFS=' ' read -r uid old_state < "$SSH_TUNNEL_USERS_DIR/$username.state"
    [ "$old_state" != "$state" ] || return 0
    old_shell="$(getent passwd "$username" | cut -d: -f7)"
    ssh_tunnel_users_ufw_preflight || return 1
    backup="$(ssh_tunnel_users_backup_create "$username" "$old_shell")" || return 1
    printf '%s %s\n' "$uid" "$state" > "$SSH_TUNNEL_USERS_DIR/$username.state" || {
        ssh_tunnel_users_rollback "$backup" "$username" no "$old_shell"
        return 1
    }
    chown root:root "$SSH_TUNNEL_USERS_DIR/$username.state" &&
        chmod 0600 "$SSH_TUNNEL_USERS_DIR/$username.state" || {
            ssh_tunnel_users_rollback "$backup" "$username" no "$old_shell"
            return 1
        }
    SSH_TUNNEL_ROOT_AUTH_BEFORE="$(ssh_tunnel_users_root_snapshot "$(ssh_tunnel_users_context)")"
    ssh_tunnel_users_apply_managed_state "$backup" "$username" no "$old_shell"
    local result=$?
    unset SSH_TUNNEL_ROOT_AUTH_BEFORE
    return "$result"
}

ssh_tunnel_users_list() {
    local file username uid state shell found=0
    clear
    echo "======================================"
    echo "       Managed SSH Tunnel Users"
    echo "======================================"
    echo
    ssh_tunnel_users_load_records || { read -rp "Press Enter to return..."; return; }
    printf '%-22s %-9s %-9s %s\n' "USERNAME" "UID" "STATE" "SHELL"
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        found=1
        username="$(basename "$file" .state)"
        IFS=' ' read -r uid state < "$file"
        shell="$(getent passwd "$username" | cut -d: -f7)"
        printf '%-22s %-9s %-9s %s\n' "$username" "$uid" "$state" "$shell"
    done
    [ "$found" = "1" ] || echo "No U-OPTI-managed tunnel users."
    echo
    read -rp "Press Enter to return..."
}

ssh_tunnel_users_change_state_menu() {
    local username state answer current file
    clear
    echo "======================================"
    echo "       Enable / Disable Tunnel User"
    echo "======================================"
    echo
    ssh_tunnel_users_load_records || { read -rp "Press Enter to return..."; return; }
    if ! compgen -G "$SSH_TUNNEL_USERS_DIR/*.state" >/dev/null; then
        echo "No managed tunnel users."
        read -rp "Press Enter to return..."
        return
    fi
    printf 'Managed users: '
    for file in "$SSH_TUNNEL_USERS_DIR"/*.state; do
        [ -f "$file" ] || continue
        printf '%s ' "$(basename "$file" .state)"
    done
    echo
    read -r -p "Username (0 to cancel): " username
    [ "$username" = "0" ] && return
    if ! ssh_tunnel_users_valid_name "$username" || [ ! -f "$SSH_TUNNEL_USERS_DIR/$username.state" ]; then
        echo "This username is not managed by U-OPTI."
        read -rp "Press Enter to return..."
        return
    fi
    IFS=' ' read -r _ current < "$SSH_TUNNEL_USERS_DIR/$username.state"
    if [ "$current" = "active" ]; then state="disabled"; else state="active"; fi
    echo "Current state: $current"
    echo "New state    : $state"
    read -r -p "Apply this change? [y/N]: " answer
    [[ "$answer" == "y" || "$answer" == "Y" ]] || return
    if ssh_tunnel_users_set_state "$username" "$state"; then
        echo "Tunnel-user state updated."
    else
        echo "ERROR: Tunnel-user state change failed; inspect the retained backup."
    fi
    read -rp "Press Enter to return..."
}

ssh_tunnel_users_menu() {
    while true; do
        clear
        echo "======================================"
        echo "       SSH Tunnel User Management"
        echo "======================================"
        echo
        echo "1) Create / Adopt Tunnel-Only User"
        echo "2) List Managed Tunnel Users"
        echo "3) Enable / Disable Tunnel User"
        echo
        echo "0) Back"
        echo
        read -r -p "Please enter your selection [0-3]: " choice
        case "$choice" in
            1) ssh_tunnel_users_create ;;
            2) ssh_tunnel_users_list ;;
            3) ssh_tunnel_users_change_state_menu ;;
            0) return ;;
            *) echo "Invalid selection."; sleep 1 ;;
        esac
    done
}
