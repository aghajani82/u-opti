# SSH Tunnel-Only Users

U-OPTI can create a dedicated Linux account for SSH TCP forwarding (for example, a sing-box SSH outbound) without providing an interactive server login.

## Menu

Open **Security → SSH Management → SSH Tunnel-Only User Management**.

- **Add / Adopt Tunnel-Only User** creates a new account or safely adopts an existing ordinary account.
- **List Tunnel-Only Users** shows accounts registered by this feature.

Usernames are limited to lowercase Linux account names (letters, digits, underscore, hyphen; 1–32 characters). Existing accounts are not adopted silently: U-OPTI asks for explicit confirmation, preserves their home and data, and requires an active password, no privileged supplementary groups, and no sudoers grant.

## Resulting account policy

The account is configured for password authentication only and local TCP forwarding only:

- no SSH shell, command execution, interactive session, or SFTP (MaxSessions 0 plus a nologin shell);
- no public-key, keyboard-interactive, X11, agent, stream-local, or TUN forwarding;
- no TTY, per-user SSH RC, empty password, or remote TCP forwarding;
- no sudo access or privileged group membership.

The feature does not change root authentication or any other account's SSH policy. It does not grant administrator privileges. Passwords are entered through the system passwd prompt and are never written to the U-OPTI registry or command line.

The feature uses PermitOpen any because SSH clients such as sing-box need to open TCP connections to arbitrary public destinations. This is paired with per-UID UFW output restrictions.

## Destination restrictions

For each registered tunnel user's numeric UID, U-OPTI adds IPv4 and IPv6 rules at the beginning of UFW's ufw-before-output chains, before loopback and established-connection accepts. The rules:

- allow DNS only to the nameserver IPs currently configured in /etc/resolv.conf (UDP/TCP 53);
- reject DNS to other resolvers;
- reject destinations classified by the kernel as local addresses of the server;
- reject private, loopback, link-local, carrier-grade NAT, multicast, reserved, and documentation ranges, including Docker's standard private subnets.

Public TCP destinations remain available for the intended tunnel. The rules are scoped to each account UID; they do not filter Nginx, 3x-UI, root, or unrelated service users.

The feature requires active UFW with IPv6 enabled, working IPv4/IPv6 UFW output chains, an OpenSSH drop-in include, and the owner/addrtype firewall matches. It fails closed if prerequisites or validation are missing. It does not start the standalone nftables service or flush the nftables ruleset.

**Important:** UFW must remain active for the destination restrictions to apply. If the host's DNS resolver configuration changes, the DNS exception should be refreshed before the tunnel user's next use. The SSH session restriction remains in place independently of UFW.

## Backup and rollback

Before changing policy, U-OPTI stores copies of the SSH drop-in, UFW IPv4/IPv6 before.rules, and tunnel-user registry under:

/etc/u-opti/ssh/tunnel-users/backups/

The registry contains only username, UID, origin (created/adopted), and the original login shell. It never contains passwords or private keys.

U-OPTI validates the complete SSH configuration, verifies the effective per-user policy and unchanged root authentication, tests firewall rule syntax, and performs a UFW dry run before reloading UFW and OpenSSH. On failure it restores the prior files and account shell (or removes a newly created account) and attempts to reload the restored policy. Keep the current root session open until a new sing-box tunnel connection has been tested.

## sing-box

Use the regular SSH outbound with the created username and password. The feature supports TCP forwarding (the SSH outbound's direct TCP channels); it does not provide UDP forwarding through SSH. Pin the server host key in the client configuration where the client supports it.
