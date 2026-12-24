#!/bin/bash

# U-OPTI - SSH Tunnel-Only User Management.
SSH_TUNNEL_DIR="/etc/u-opti/ssh/tunnel-users"
SSH_TUNNEL_REGISTRY="$SSH_TUNNEL_DIR/users"
SSH_TUNNEL_BACKUPS="$SSH_TUNNEL_DIR/backups"
SSH_TUNNEL_DROPIN="/etc/ssh/sshd_config.d/00-uopti-ssh-tunnel-users.conf"
SSH_TUNNEL_UFW4="/etc/ufw/before.rules"
SSH_TUNNEL_UFW6="/etc/ufw/before6.rules"
SSH_TUNNEL_SSH_BEGIN="# BEGIN U-OPTI MANAGED SSH TUNNEL USERS"
SSH_TUNNEL_SSH_END="# END U-OPTI MANAGED SSH TUNNEL USERS"
SSH_TUNNEL_UFW4_BEGIN="# BEGIN U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW4_END="# END U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW6_BEGIN="# BEGIN U-OPTI SSH TUNNEL USER EGRESS"
SSH_TUNNEL_UFW6_END="# END U-OPTI SSH TUNNEL USER EGRESS"

ssh_tunnel_valid_username() {
    local value="$1"
    [[ "$value" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] &&
        [ "$value" != root ] && [ "$value" != nobody ] && [ "$value" != sshd ]
}

ssh_tunnel_nologin() {
    local path
    path="$(command -v nologin 2>/dev/null || true)"
    if [ -n "$path" ] && [ -x "$path" ]; then printf '%s\n' "$path"; return 0; fi
    for path in /usr/sbin/nologin /sbin/nologin; do
        if [ -x "$path" ]; then printf '%s\n' "$path"; return 0; fi
    done
    return 1
}

ssh_tunnel_check_groups() {
    local username="$1" group groups primary_group sudo_result
    local denied=" sudo wheel admin docker lxd lxc incus-admin disk adm systemd-journal libvirt kvm root shadow "
    groups="$(id -nG "$username" 2>/dev/null)" || return 1
    primary_group="$(id -gn "$username" 2>/dev/null)" || return 1
    for group in $groups; do
        case "$denied" in
            *" $group "*) echo "HOLD: $username belongs to privileged group '$group'."; return 1 ;;
        esac
        if [ "$group" != "$primary_group" ] && [ "$group" != users ]; then
            echo "HOLD: $username has unexpected supplementary group '$group'."
            return 1
        fi
    done
    command -v sudo >/dev/null 2>&1 || { echo "HOLD: sudo is unavailable; cannot verify sudoers."; return 1; }
    sudo_result="$(sudo -n -l -U "$username" 2>&1 || true)"
    if grep -Eqi 'may run the following commands|may run the following command' <<< "$sudo_result"; then
        echo "HOLD: $username has a sudoers rule."
        return 1
    fi
    grep -Eqi 'not allowed to run sudo|is not allowed to run sudo|may not run sudo' <<< "$sudo_result" || {
        echo "HOLD: Could not verify that $username has no sudoers grant."
        return 1
    }
}

ssh_tunnel_validate_system() {
    local command_name
    for command_name in sshd useradd usermod userdel passwd getent id ufw iptables ip6tables iptables-restore ip6tables-restore python3 systemctl; do
        command -v "$command_name" >/dev/null 2>&1 || {
            echo "HOLD: Required command not found: $command_name"
            return 1
        }
    done
    [ -f /etc/ssh/sshd_config ] && [ ! -L /etc/ssh/sshd_config ] || return 1
    [ -d /etc/ssh/sshd_config.d ] && [ ! -L /etc/ssh/sshd_config.d ] || return 1
    [ -f "$SSH_TUNNEL_UFW4" ] && [ ! -L "$SSH_TUNNEL_UFW4" ] || return 1
    [ -f "$SSH_TUNNEL_UFW6" ] && [ ! -L "$SSH_TUNNEL_UFW6" ] || return 1
    grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf([[:space:]]|$)' /etc/ssh/sshd_config || {
        echo "HOLD: sshd_config does not include the standard drop-in directory."
        return 1
    }
    [ "$(ufw status 2>/dev/null | head -n 1)" = "Status: active" ] || {
        echo "HOLD: UFW must be active."
        return 1
    }
    grep -Eq '^[[:space:]]*IPV6[[:space:]]*=[[:space:]]*yes([[:space:]]|$)' /etc/default/ufw 2>/dev/null || {
        echo "HOLD: UFW IPv6 support must be enabled."
        return 1
    }
    iptables -S ufw-before-output >/dev/null 2>&1 || return 1
    ip6tables -S ufw6-before-output >/dev/null 2>&1 || return 1
    if [ -e "$SSH_TUNNEL_DROPIN" ] && [ -L "$SSH_TUNNEL_DROPIN" ]; then
        echo "HOLD: SSH tunnel drop-in is a symlink."
        return 1
    fi
    if [ -e "$SSH_TUNNEL_DIR" ] && { [ -L "$SSH_TUNNEL_DIR" ] || [ ! -d "$SSH_TUNNEL_DIR" ]; }; then
        echo "HOLD: SSH tunnel state directory is not a real directory."
        return 1
    fi
    if [ -e "$SSH_TUNNEL_BACKUPS" ] && { [ -L "$SSH_TUNNEL_BACKUPS" ] || [ ! -d "$SSH_TUNNEL_BACKUPS" ]; }; then
        echo "HOLD: SSH tunnel backup directory is not a real directory."
        return 1
    fi
    if [ -e "$SSH_TUNNEL_REGISTRY" ] && [ -L "$SSH_TUNNEL_REGISTRY" ]; then
        echo "HOLD: SSH tunnel registry is a symlink."
        return 1
    fi
    sshd -t || { echo "HOLD: Current SSH configuration is invalid."; return 1; }
    systemctl is-active --quiet ssh.service || {
        echo "HOLD: OpenSSH service is not active."
        return 1
    }
}

ssh_tunnel_validate_registry() {
    local username uid origin shell_path current_uid
    if [ ! -e "$SSH_TUNNEL_REGISTRY" ]; then
        if [ -e "$SSH_TUNNEL_DROPIN" ] ||
           grep -Fq "$SSH_TUNNEL_SSH_BEGIN" "$SSH_TUNNEL_DROPIN" 2>/dev/null ||
           grep -Fq "$SSH_TUNNEL_SSH_END" "$SSH_TUNNEL_DROPIN" 2>/dev/null ||
           grep -Fq "$SSH_TUNNEL_UFW4_BEGIN" "$SSH_TUNNEL_UFW4" 2>/dev/null ||
           grep -Fq "$SSH_TUNNEL_UFW4_END" "$SSH_TUNNEL_UFW4" 2>/dev/null ||
           grep -Fq "$SSH_TUNNEL_UFW6_BEGIN" "$SSH_TUNNEL_UFW6" 2>/dev/null ||
           grep -Fq "$SSH_TUNNEL_UFW6_END" "$SSH_TUNNEL_UFW6" 2>/dev/null; then
            echo "HOLD: U-OPTI tunnel policy exists but its registry is missing."
            return 1
        fi
        return 0
    fi
    [ -f "$SSH_TUNNEL_REGISTRY" ] && [ ! -L "$SSH_TUNNEL_REGISTRY" ] || {
        echo "HOLD: SSH tunnel registry is not a regular file."
        return 1
    }
    [ "$(stat -c '%u:%a' "$SSH_TUNNEL_REGISTRY" 2>/dev/null)" = "0:600" ] || {
        echo "HOLD: SSH tunnel registry must be root-owned mode 0600."
        return 1
    }
    awk -F'|' 'NF != 4 || seen_name[$1]++ || seen_uid[$2]++ { bad=1 } END { exit bad }' "$SSH_TUNNEL_REGISTRY" || {
        echo "HOLD: SSH tunnel registry contains malformed or duplicate entries."
        return 1
    }
    while IFS='|' read -r username uid origin shell_path; do
        [ -n "$username" ] || continue
        ssh_tunnel_valid_username "$username" || { echo "HOLD: Invalid user in tunnel registry."; return 1; }
        [[ "$uid" =~ ^[0-9]+$ ]] || return 1
        [[ "$origin" == created || "$origin" == adopted ]] || return 1
        [[ "$shell_path" == /* ]] || return 1
        current_uid="$(id -u "$username" 2>/dev/null || true)"
        [ "$current_uid" = "$uid" ] || {
            echo "HOLD: Account/UID mismatch for registered tunnel user $username."
            return 1
        }
    done < "$SSH_TUNNEL_REGISTRY"
    if [ -s "$SSH_TUNNEL_REGISTRY" ]; then
        [ -f "$SSH_TUNNEL_DROPIN" ] && [ ! -L "$SSH_TUNNEL_DROPIN" ] &&
        [ "$(stat -c '%u:%a' "$SSH_TUNNEL_DROPIN" 2>/dev/null)" = "0:644" ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_SSH_BEGIN" "$SSH_TUNNEL_DROPIN" 2>/dev/null || true)" = 1 ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_SSH_END" "$SSH_TUNNEL_DROPIN" 2>/dev/null || true)" = 1 ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_UFW4_BEGIN" "$SSH_TUNNEL_UFW4" 2>/dev/null || true)" = 1 ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_UFW4_END" "$SSH_TUNNEL_UFW4" 2>/dev/null || true)" = 1 ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_UFW6_BEGIN" "$SSH_TUNNEL_UFW6" 2>/dev/null || true)" = 1 ] &&
        [ "$(grep -Fxc "$SSH_TUNNEL_UFW6_END" "$SSH_TUNNEL_UFW6" 2>/dev/null || true)" = 1 ] || {
            echo "HOLD: Registered tunnel users have missing or malformed managed policy blocks."
            return 1
        }
    fi
}

ssh_tunnel_collect_dns() {
    local output
    output="$(python3 - /etc/resolv.conf <<'PY_DNS'
import ipaddress
import pathlib
import sys
try:
    lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
except OSError as exc:
    raise SystemExit(str(exc))
seen = set()
for line in lines:
    fields = line.split()
    if len(fields) < 2 or fields[0] != "nameserver":
        continue
    try:
        addr = ipaddress.ip_address(fields[1].split("%", 1)[0])
    except ValueError:
        continue
    if addr.is_unspecified or addr.is_multicast:
        continue
    item = f"{addr.version}|{addr.compressed}"
    if item not in seen:
        seen.add(item)
        print(item)
if not seen:
    raise SystemExit("no usable nameserver")
PY_DNS
)" || {
        echo "HOLD: Could not determine host DNS resolvers."
        return 1
    }
    printf '%s\n' "$output"
}

ssh_tunnel_render_sshd() {
    local registry="$1" user_list
    user_list="$(awk -F'|' 'NF >= 4 { if (list != "") list=list ","; list=list $1 } END { print list }' "$registry")"
    [ -n "$user_list" ] || return 1
    cat <<EOF
$SSH_TUNNEL_SSH_BEGIN
Match User $user_list
    PasswordAuthentication yes
    KbdInteractiveAuthentication no
    PubkeyAuthentication no
    AuthenticationMethods password
    PermitEmptyPasswords no
    MaxSessions 0
    AllowTcpForwarding local
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    PermitUserRC no
    PermitOpen any
Match All
$SSH_TUNNEL_SSH_END
EOF
}

ssh_tunnel_render_ufw() {
    local family="$1" registry="$2" dns_file="$3"
    local username uid origin shell_path resolver resolver_family resolver_ip cidr
    local ipv4_ranges="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32"
    local ipv6_ranges="::/128 ::1/128 fc00::/7 fe80::/10 fec0::/10 ff00::/8 2001:db8::/32 64:ff9b::/96 ::ffff:0:0/96"
    [ "$family" = 4 ] || [ "$family" = 6 ] || return 1
    while IFS='|' read -r username uid origin shell_path; do
        [ -n "$username" ] || continue
        while IFS='|' read -r resolver_family resolver_ip; do
            [ "$resolver_family" = "$family" ] || continue
            if [ "$family" = 4 ]; then
                echo "-A ufw-before-output -m owner --uid-owner $uid -d $resolver_ip/32 -p udp --dport 53 -j ACCEPT"
                echo "-A ufw-before-output -m owner --uid-owner $uid -d $resolver_ip/32 -p tcp --dport 53 -j ACCEPT"
            else
                echo "-A ufw6-before-output -m owner --uid-owner $uid -d $resolver_ip/128 -p udp --dport 53 -j ACCEPT"
                echo "-A ufw6-before-output -m owner --uid-owner $uid -d $resolver_ip/128 -p tcp --dport 53 -j ACCEPT"
            fi
        done < "$dns_file"
        if [ "$family" = 4 ]; then
            echo "-A ufw-before-output -m owner --uid-owner $uid -p udp --dport 53 -j REJECT"
            echo "-A ufw-before-output -m owner --uid-owner $uid -p tcp --dport 53 -j REJECT"
            echo "-A ufw-before-output -m owner --uid-owner $uid -m addrtype --dst-type LOCAL -j REJECT"
            for cidr in $ipv4_ranges; do echo "-A ufw-before-output -m owner --uid-owner $uid -d $cidr -j REJECT"; done
        else
            echo "-A ufw6-before-output -m owner --uid-owner $uid -p udp --dport 53 -j REJECT"
            echo "-A ufw6-before-output -m owner --uid-owner $uid -p tcp --dport 53 -j REJECT"
            echo "-A ufw6-before-output -m owner --uid-owner $uid -m addrtype --dst-type LOCAL -j REJECT"
            for cidr in $ipv6_ranges; do echo "-A ufw6-before-output -m owner --uid-owner $uid -d $cidr -j REJECT"; done
        fi
    done < "$registry"
}

ssh_tunnel_replace_block() {
    local input_file="$1" anchor="$2" begin="$3" end="$4" block_file="$5" output_file="$6"
    python3 - "$input_file" "$anchor" "$begin" "$end" "$block_file" "$output_file" <<'PY_BLOCK'
import os
import pathlib
import stat
import sys
src, anchor, begin, end, block_path, out = sys.argv[1:]
source = pathlib.Path(src)
output = pathlib.Path(out)
try:
    if source.is_symlink() or not source.is_file():
        raise ValueError("unsafe source file")
    st = source.stat()
    lines = source.read_text(encoding="utf-8").splitlines()
    block = pathlib.Path(block_path).read_text(encoding="utf-8").splitlines()
    if begin in block or end in block:
        raise ValueError("reserved marker in generated block")
    starts = [i for i, line in enumerate(lines) if line == begin]
    ends = [i for i, line in enumerate(lines) if line == end]
    if not starts and not ends:
        anchors = [i for i, line in enumerate(lines) if line.strip() == anchor]
        if len(anchors) != 1:
            raise ValueError("expected exactly one chain declaration: " + anchor)
        lines[anchors[0] + 1:anchors[0] + 1] = [begin, *block, end]
    elif len(starts) == len(ends) == 1 and starts[0] < ends[0]:
        lines[starts[0]:ends[0] + 1] = [begin, *block, end]
    else:
        raise ValueError("managed markers duplicated or malformed")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output.chmod(stat.S_IMODE(st.st_mode))
    os.chown(output, st.st_uid, st.st_gid)
except (OSError, UnicodeError, ValueError) as exc:
    try: output.unlink()
    except OSError: pass
    raise SystemExit("cannot safely update UFW file: " + str(exc))
PY_BLOCK
}

ssh_tunnel_sshd_value() {
    local username="$1" key="$2"
    sshd -T -C "user=$username,host=localhost,addr=127.0.0.1" 2>/dev/null |
        awk -v key="$key" '$1 == key { $1=""; sub(/^ /, ""); print; exit }'
}

ssh_tunnel_verify_user() {
    local username="$1" key expected actual entry
    local settings="passwordauthentication|yes
kbdinteractiveauthentication|no
pubkeyauthentication|no
authenticationmethods|password
maxsessions|0
allowtcpforwarding|local
permittty|no
x11forwarding|no
allowagentforwarding|no
allowstreamlocalforwarding|no
permittunnel|no
permitopen|any
permituserrc|no"
    while IFS='|' read -r key expected; do
        actual="$(ssh_tunnel_sshd_value "$username" "$key")"
        [ "$actual" = "$expected" ] || {
            echo "SSH policy mismatch: $key='$actual' expected '$expected'."
            return 1
        }
    done <<< "$settings"
}

ssh_tunnel_root_snapshot() {
    sshd -T -C 'user=root,host=localhost,addr=127.0.0.1' 2>/dev/null |
        awk '$1=="permitrootlogin" || $1=="passwordauthentication" || $1=="pubkeyauthentication" || $1=="kbdinteractiveauthentication" {print $1 "=" $2}'
}

ssh_tunnel_backup_file() {
    local src="$1" dest="$2" missing="$3"
    if [ -e "$src" ]; then
        [ -f "$src" ] && [ ! -L "$src" ] && cp -a "$src" "$dest" || return 1
    else
        : > "$missing" || return 1
    fi
}

ssh_tunnel_restore_file() {
    local dest="$1" saved="$2" missing="$3"
    if [ -f "$missing" ]; then rm -f "$dest"; return $?; fi
    [ -f "$saved" ] && [ ! -L "$saved" ] || return 1
    cp -a "$saved" "$dest"
}

ssh_tunnel_rollback() {
    local backup="$1" username="$2" created="$3" original_shell="$4"
    local ufw_changed="$5" ssh_changed="$6" ok=true
    ssh_tunnel_restore_file "$SSH_TUNNEL_DROPIN" "$backup/sshd-dropin" "$backup/.sshd-dropin-missing" || ok=false
    ssh_tunnel_restore_file "$SSH_TUNNEL_UFW4" "$backup/before.rules" "$backup/.before4-missing" || ok=false
    ssh_tunnel_restore_file "$SSH_TUNNEL_UFW6" "$backup/before6.rules" "$backup/.before6-missing" || ok=false
    ssh_tunnel_restore_file "$SSH_TUNNEL_REGISTRY" "$backup/users" "$backup/.registry-missing" || ok=false
    if [ "$created" = true ]; then userdel --remove "$username" >/dev/null 2>&1 || ok=false
    elif id "$username" >/dev/null 2>&1 && [ -n "$original_shell" ]; then usermod --shell "$original_shell" "$username" >/dev/null 2>&1 || ok=false
    fi
    if [ "$ufw_changed" = true ]; then ufw reload >/dev/null 2>&1 || ok=false; fi
    if [ "$ssh_changed" = true ]; then sshd -t >/dev/null 2>&1 && systemctl reload ssh.service >/dev/null 2>&1 || ok=false; fi
    if [ "$ok" = true ]; then echo "Previous configuration restored. Backup retained at $backup"; return 0; fi
    echo "CRITICAL: Automatic rollback incomplete. Keep the current root session open. Backup: $backup"
    return 1
}

ssh_tunnel_apply_policy() {
    local username="$1" uid="$2" origin="$3" original_shell="$4" created="$5"
    local backup temp root_before shell_to_set dns_file state_file ssh_file rules4 rules6 candidate4 candidate6
    local ufw_changed=false ssh_changed=false
    umask 077
    mkdir -p "$SSH_TUNNEL_BACKUPS" || return 1
    chmod 0700 "$SSH_TUNNEL_DIR" "$SSH_TUNNEL_BACKUPS" || return 1
    [ "$(stat -c '%u:%a' "$SSH_TUNNEL_DIR" 2>/dev/null)" = "0:700" ] &&
    [ "$(stat -c '%u:%a' "$SSH_TUNNEL_BACKUPS" 2>/dev/null)" = "0:700" ] || {
        echo "HOLD: SSH tunnel state directories must be root-owned mode 0700."
        return 1
    }
    backup="$(mktemp -d "$SSH_TUNNEL_BACKUPS/pre-add.XXXXXXXX")" || return 1
    chmod 0700 "$backup" || return 1
    ssh_tunnel_backup_file "$SSH_TUNNEL_DROPIN" "$backup/sshd-dropin" "$backup/.sshd-dropin-missing" || return 1
    ssh_tunnel_backup_file "$SSH_TUNNEL_UFW4" "$backup/before.rules" "$backup/.before4-missing" || return 1
    ssh_tunnel_backup_file "$SSH_TUNNEL_UFW6" "$backup/before6.rules" "$backup/.before6-missing" || return 1
    ssh_tunnel_backup_file "$SSH_TUNNEL_REGISTRY" "$backup/users" "$backup/.registry-missing" || return 1
    root_before="$(ssh_tunnel_root_snapshot)" || return 1
    temp="$(mktemp -d)" || return 1

    state_file="$temp/users"
    ssh_file="$temp/sshd.conf"
    dns_file="$temp/resolvers"
    rules4="$temp/ufw4.block"
    rules6="$temp/ufw6.block"
    candidate4="$temp/before.rules"
    candidate6="$temp/before6.rules"

    if [ -f "$SSH_TUNNEL_REGISTRY" ]; then cp -a "$SSH_TUNNEL_REGISTRY" "$state_file" || { rm -rf "$temp"; return 1; }
    else : > "$state_file"; fi
    printf '%s|%s|%s|%s\n' "$username" "$uid" "$origin" "$original_shell" >> "$state_file" || { rm -rf "$temp"; return 1; }
    chmod 0600 "$state_file" || { rm -rf "$temp"; return 1; }

    ssh_tunnel_render_sshd "$state_file" > "$ssh_file" || { rm -rf "$temp"; return 1; }
    ssh_tunnel_collect_dns > "$dns_file" || { rm -rf "$temp"; return 1; }
    ssh_tunnel_render_ufw 4 "$state_file" "$dns_file" > "$rules4" || { rm -rf "$temp"; return 1; }
    ssh_tunnel_render_ufw 6 "$state_file" "$dns_file" > "$rules6" || { rm -rf "$temp"; return 1; }
    ssh_tunnel_replace_block "$SSH_TUNNEL_UFW4" ":ufw-before-output - [0:0]" "$SSH_TUNNEL_UFW4_BEGIN" "$SSH_TUNNEL_UFW4_END" "$rules4" "$candidate4" || { rm -rf "$temp"; return 1; }
    ssh_tunnel_replace_block "$SSH_TUNNEL_UFW6" ":ufw6-before-output - [0:0]" "$SSH_TUNNEL_UFW6_BEGIN" "$SSH_TUNNEL_UFW6_END" "$rules6" "$candidate6" || { rm -rf "$temp"; return 1; }

    install -o root -g root -m 0600 "$state_file" "$SSH_TUNNEL_REGISTRY.tmp" &&
    install -o root -g root -m 0644 "$ssh_file" "$SSH_TUNNEL_DROPIN.tmp" &&
    install -o root -g root -m "$(stat -c '%a' "$SSH_TUNNEL_UFW4")" "$candidate4" "$SSH_TUNNEL_UFW4.tmp" &&
    install -o root -g root -m "$(stat -c '%a' "$SSH_TUNNEL_UFW6")" "$candidate6" "$SSH_TUNNEL_UFW6.tmp" || {
        rm -f "$SSH_TUNNEL_REGISTRY.tmp" "$SSH_TUNNEL_DROPIN.tmp" "$SSH_TUNNEL_UFW4.tmp" "$SSH_TUNNEL_UFW6.tmp"
        rm -rf "$temp"; return 1;
    }
    mv -f "$SSH_TUNNEL_REGISTRY.tmp" "$SSH_TUNNEL_REGISTRY" &&
    mv -f "$SSH_TUNNEL_DROPIN.tmp" "$SSH_TUNNEL_DROPIN" &&
    mv -f "$SSH_TUNNEL_UFW4.tmp" "$SSH_TUNNEL_UFW4" &&
    mv -f "$SSH_TUNNEL_UFW6.tmp" "$SSH_TUNNEL_UFW6" || {
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1;
    }

    shell_to_set="$(ssh_tunnel_nologin)" || shell_to_set=""
    [ -n "$shell_to_set" ] || { ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true; rm -rf "$temp"; return 1; }
    if grep -Rqs 'pam_shells\.so' /etc/pam.d/sshd /etc/pam.d/common-* 2>/dev/null &&
       ! grep -Fxq "$shell_to_set" /etc/shells; then
        echo "HOLD: PAM pam_shells requires $shell_to_set in /etc/shells."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1
    fi
    if [ "$original_shell" != "$shell_to_set" ] && ! usermod --shell "$shell_to_set" "$username"; then
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1
    fi

    if ! sshd -t || ! ssh_tunnel_verify_user "$username" ||
       [ "$(ssh_tunnel_root_snapshot)" != "$root_before" ]; then
        echo "ERROR: SSH validation, tunnel policy, or root-preservation check failed."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1
    fi

    printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:UOPTI-TUNNEL-TEST - [0:0]\n-A UOPTI-TUNNEL-TEST -m owner --uid-owner 65534 -m addrtype --dst-type LOCAL -j REJECT\nCOMMIT\n' |
        iptables-restore --test >/dev/null 2>&1 || {
        echo "HOLD: IPv4 owner/addrtype firewall match is unavailable."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1;
    }
    printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:UOPTI-TUNNEL-TEST - [0:0]\n-A UOPTI-TUNNEL-TEST -m owner --uid-owner 65534 -m addrtype --dst-type LOCAL -j REJECT\nCOMMIT\n' |
        ip6tables-restore --test >/dev/null 2>&1 || {
        echo "HOLD: IPv6 owner/addrtype firewall match is unavailable."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1;
    }
    ufw --dry-run reload >/dev/null 2>&1 || {
        echo "ERROR: UFW dry-run rejected the generated policy."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" false false || true
        rm -rf "$temp"; return 1;
    }

    echo "Applying UID-specific UFW egress restrictions..."
    if ! ufw reload; then
        echo "ERROR: UFW reload failed; rolling back."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" true false || true
        rm -rf "$temp"; return 1
    fi
    ufw_changed=true

    echo "Reloading OpenSSH..."
    if ! systemctl reload ssh.service; then
        echo "ERROR: SSH reload failed; rolling back."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" "$ufw_changed" true || true
        rm -rf "$temp"; return 1
    fi
    ssh_changed=true

    if ! ssh_tunnel_verify_user "$username" ||
       [ "$(ssh_tunnel_root_snapshot)" != "$root_before" ] ||
       ! iptables -C ufw-before-output -m owner --uid-owner "$uid" -m addrtype --dst-type LOCAL -j REJECT >/dev/null 2>&1 ||
       ! ip6tables -C ufw6-before-output -m owner --uid-owner "$uid" -m addrtype --dst-type LOCAL -j REJECT >/dev/null 2>&1; then
        echo "ERROR: Post-reload verification failed; rolling back."
        ssh_tunnel_rollback "$backup" "$username" "$created" "$original_shell" "$ufw_changed" "$ssh_changed" || true
        rm -rf "$temp"; return 1
    fi

    rm -rf "$temp"
    echo
    echo "======================================"
    echo "       SSH Tunnel User Ready"
    echo "======================================"
    echo "User              : $username"
    echo "UID               : $uid"
    echo "Authentication    : password only"
    echo "SSH forwarding    : local TCP only"
    echo "Shell / SFTP      : blocked"
    echo "Private/local IPs : blocked by UFW"
    echo "DNS               : host resolver only"
    echo "Root SSH policy   : unchanged"
    echo
    echo "Recovery backup: $backup"
    echo "Configure sing-box with this username, password and SSH host-key pin."
}

ssh_tunnel_add_user() {
    local username answer uid origin original_shell created=false password_state nologin home
    clear
    echo "======================================"
    echo "      Add SSH Tunnel-Only User"
    echo "======================================"
    echo
    ssh_tunnel_require_root && ssh_tunnel_validate_system && ssh_tunnel_validate_registry || {
        read -rp "Press Enter to return..."
        return 1
    }
    read -rp "Tunnel username (or 0 to go back): " username
    [ "$username" != 0 ] || return 0
    ssh_tunnel_valid_username "$username" || {
        echo "Invalid username. Use 1-32 lowercase letters, digits, _ or -; no commas or spaces."
        read -rp "Press Enter to return..."
        return 1
    }
    if [ -f "$SSH_TUNNEL_REGISTRY" ] && grep -Fq "$username|" "$SSH_TUNNEL_REGISTRY"; then
        echo "This user is already managed by U-OPTI."
        read -rp "Press Enter to return..."
        return 0
    fi
    nologin="$(ssh_tunnel_nologin)" || {
        echo "HOLD: nologin shell was not found."
        read -rp "Press Enter to return..."
        return 1
    }

    if getent passwd "$username" >/dev/null 2>&1; then
        echo
        echo "Existing account detected. Its home and files will be preserved."
        read -rp "Adopt it and restrict it to SSH tunnelling? [y/N]: " answer
        case "$answer" in y|Y|yes|YES) ;; *) echo "Cancelled."; read -rp "Press Enter to return..."; return 0 ;; esac
        uid="$(id -u "$username" 2>/dev/null || true)"
        original_shell="$(getent passwd "$username" | cut -d: -f7)"
        home="$(getent passwd "$username" | cut -d: -f6)"
        origin=adopted
        if [[ ! "$uid" =~ ^[0-9]+$ ]] || [ "$uid" -lt 1000 ] || [ "$uid" -eq 65534 ] ||
           [ -z "$original_shell" ] || [ -z "$home" ] || [ ! -d "$home" ] || [ -L "$home" ]; then
            echo "HOLD: Existing account is not a safe ordinary local user."
            read -rp "Press Enter to return..."
            return 1
        fi
        ssh_tunnel_check_groups "$username" || { read -rp "Press Enter to return..."; return 1; }
        password_state="$(passwd -S "$username" 2>/dev/null | awk '{print $2}')"
        [ "$password_state" = P ] || {
            echo "HOLD: Existing user needs an active password. Set it with passwd $username first."
            read -rp "Press Enter to return..."
            return 1
        }
    else
        echo
        echo "A new standard user will be created without sudo or extra groups."
        read -rp "Create $username? [y/N]: " answer
        case "$answer" in y|Y|yes|YES) ;; *) echo "Cancelled."; read -rp "Press Enter to return..."; return 0 ;; esac
        useradd --user-group --create-home --shell "$nologin" -- "$username" || {
            echo "ERROR: useradd failed."
            read -rp "Press Enter to return..."
            return 1
        }
        created=true
        origin=created
        uid="$(id -u "$username" 2>/dev/null || true)"
        original_shell="$nologin"
        if [[ ! "$uid" =~ ^[0-9]+$ ]] || [ "$uid" -lt 1000 ] || [ "$uid" -eq 65534 ]; then
            userdel --remove "$username" >/dev/null 2>&1 || true
            echo "ERROR: useradd did not create an ordinary UID."
            read -rp "Press Enter to return..."
            return 1
        fi
        echo
        echo "Set the password used by sing-box. Password input is hidden."
        if ! passwd "$username"; then
            userdel --remove "$username" >/dev/null 2>&1 || true
            echo "ERROR: Password setup failed; new account removed."
            read -rp "Press Enter to return..."
            return 1
        fi
        password_state="$(passwd -S "$username" 2>/dev/null | awk '{print $2}')"
        if [ "$password_state" != P ]; then
            userdel --remove "$username" >/dev/null 2>&1 || true
            echo "ERROR: New account has no active password; it was removed."
            read -rp "Press Enter to return..."
            return 1
        fi
        ssh_tunnel_check_groups "$username" || {
            userdel --remove "$username" >/dev/null 2>&1 || true
            read -rp "Press Enter to return..."
            return 1
        }
    fi

    if ! ssh_tunnel_apply_policy "$username" "$uid" "$origin" "$original_shell" "$created"; then
        if [ "$created" = true ] && id "$username" >/dev/null 2>&1; then
            userdel --remove "$username" >/dev/null 2>&1 || true
        fi
        echo "Tunnel-only setup failed. Review the error above."
        read -rp "Press Enter to return..."
        return 1
    fi
    read -rp "Press Enter to return..."
}

ssh_tunnel_list_users() {
    local username uid origin shell_path
    clear
    echo "======================================"
    echo "       SSH Tunnel-Only Users"
    echo "======================================"
    echo
    ssh_tunnel_validate_registry || { read -rp "Press Enter to return..."; return 1; }
    if [ ! -s "$SSH_TUNNEL_REGISTRY" ]; then
        echo "No U-OPTI tunnel-only users registered."
    else
        printf '%-22s %-10s %-10s %s\n' USER UID ORIGIN SHELL
        while IFS='|' read -r username uid origin shell_path; do
            [ -n "$username" ] || continue
            printf '%-22s %-10s %-10s %s\n' "$username" "$uid" "$origin" "$(getent passwd "$username" | cut -d: -f7)"
        done < "$SSH_TUNNEL_REGISTRY"
        echo
        echo "Password-only SSH; local TCP forwarding; no shell/SFTP/exec."
        echo "UFW blocks local/private/link-local destinations per UID."
    fi
    echo
    read -rp "Press Enter to return..."
}

ssh_tunnel_users_menu() {
    while true; do
        clear
        echo "======================================"
        echo "      SSH Tunnel User Management"
        echo "======================================"
        echo
        echo "1) Add / Adopt Tunnel-Only User"
        echo "2) List Tunnel-Only Users"
        echo
        echo "0) Back"
        echo
        read -rp "Please enter your selection [0-2]: " choice
        case "$choice" in
            1) ssh_tunnel_add_user ;;
            2) ssh_tunnel_list_users ;;
            0) return 0 ;;
            *) echo "Invalid selection."; sleep 1 ;;
        esac
    done
}
