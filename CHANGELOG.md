# Changelog

All notable changes to U-OPTI are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Render Sanaei HTTPS HTTP/2 directives according to the installed Nginx version, retaining support for Nginx 1.24 and avoiding the removed/unknown standalone directive on older releases.
- Create a minimal U-OPTI default-site index during Nginx setup only when no index exists; preserve an already installed FakeSite or custom homepage.

### Validation

- Add offline regression coverage for legacy/modern Nginx syntax, runtime version detection, vhost rendering, and non-destructive default-site bootstrap.

## [0.18.1] - 2026-11-20

### Fixed

- Restore the signed Foreign Node installer (option 2) and code preparation in the Iran Panel.
- Apply the compatible RC9 Panel UI during Iran setup and resume. The grant countdown uses the Panel response time to tolerate browser clock skew.
- Check the grant lifetime after reading the hidden JSON and again after confirming the Node. Report malformed input, expiration and clock mismatch without printing the installation secret.

### Validation

- The maintainer confirmed the installation worked after a server rebuild with a new domain. Smite remains on the signed RC9 runtime selected by U-OPTI.

## [0.18.0] - 2026-11-19

### Added

- Signed Smite RC9 fresh-install menu flows for Iran Panel + Node and the paired Foreign Node, including HTTPS/443, resumable stages, Sanaei inventory, and authenticated pairing.
- Managed Backhaul publication from Smite and signed FRP on the same pair. The tunnel menu groups Backhaul tunnel deletion and engine removal under option 7, and FRP engine removal under option 8.
- Coordinated Backhaul tunnel removal verifies both nodes before removing the Panel record. Independent Backhaul engine removal can preserve the active FRP engine and its tunnels.

### Changed

- Fresh installs and updates resolve the selected GitHub ref once, verify downloaded files, and apply staged U-OPTI updates with a durable transaction journal.
- Document fresh installation and updates from the official `main` channel.

### Fixed

- Allow FRP to publish the same port and path again after verified withdrawal and fresh signed approval. Backhaul also supports reusing the original port and path after removal and setup.

### Validation

- The maintainer verified tunnel creation, removal, and port/path reuse on the test pair. A fresh install of this release on both clean hosts remains the final acceptance test.

## [0.17.8] - 2026-11-03

### Added

- Install Components option 8 applies the bundled, SHA-256-pinned Smite static UI with a durable backup; option 9 restores the prior UI. Only the reviewed running RC7 Panel image is admitted. No restart, image replacement, database, pairing or tunnel mutation.
- Fresh Panel + Iran Node installations automatically apply the same UI after the runtime install journal commits. UI failure remains explicit and is retried via option 8 without reinstalling.
- UI bytes are from successful Smite main CI run 41545272945 at 115f032761564a069d0aa2ca891e55d53a1c6ea0: original dimensions/layout restored; only Login image and subtitle removed, Smite title retained.
- Unit, menu dispatch and disposable real-Docker apply/verify/rollback regressions. No live VPS deployment is performed by this release.

## [0.17.7] - 2026-11-02

### Fixed

- RC7 fresh Iran Node's first HTTPS/443 Gateway configuration now reuses its verified, committed Compose journal project ID (e.g. `uopti_rc6_<id>`) instead of mistakenly starting a second project and colliding with the running `smite-node` container.
- Fail closed if Docker's Node Compose service/project labels are absent or invalid, or if a transactional Node's project does not match the committed IR installation journal and Panel project. All three recreate/restore invocations now explicitly use the same verified `--project-name`.
- Regression tests for journal identity/state/mode, untrusted container labels and Compose project consistency. No automatic container deletion, removal of volumes, or pairing migration.
- Field observation: Let's Encrypt certificate issued and Panel HTTPS/443 passed, but Node recreation stopped at a Compose project name conflict; Gateway's built-in Nginx rollback was entered. Verify live state separately before trying again.
- RC7 was tested here on disposable Ubuntu 26.04.1 LTS IR (outside the qualified Ubuntu 24.04 LTS baseline); no broader 26.04 qualification or production approval is claimed.

## [0.17.6] - 2026-11-02

### Fixed

- RC7 Iran Panel + Node fresh-install Root Broker now accepts an existing root-owned `/var/lib/u-opti` mode `0700` created by the secure install journal, as well as the historical `0755`. It does **not** chmod the journal parent wider or relax permissions on broker/grant/journal children.
- Retain rejection of group-writable, symlinked and all other wrong-mode paths. Add full inert provisioning and negative-mode regression tests.
- Real VPS field evidence: operator reached signed image verification and Nginx prerequisites, then failed closed on `HOLD_BROKER_DIRECTORY_MODE_MISMATCH` while journal was `INSTALLING`. The original journal and partial files remain intentionally retained; use guarded menu recovery before any new install.
- Current RC7 fresh-host qualification target remains **Ubuntu 24.04 LTS amd64**. The field VPS was later identified as **Ubuntu 26.04.1 LTS**, which is outside that qualification; publication is not evidence of a successful live 26.04 install.

## [0.17.5] - 2026-11-02

### Fixed

- RC7 fresh-install signatures can be checked on networks where Sigstore's TUF CDN returns HTTP 403: fetch the reviewed upstream trusted_root.json from immutable root-signing commit `c9aa2600c1492365922f1b3f351a208aa17d0e64`, require exact SHA-256 `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`, and pass it explicitly to Cosign 3.0.6.
- The selected trusted root is an independently pinned trust snapshot in the reviewed U-OPTI source, **not a claim of live TUF verification**. No unsigned images, arbitrary trust roots, insecure skip flags, or fallback after a hash/signature failure are accepted.
- Installation menu now pauses on unsuccessful RC7 installation so the operator can see HOLD/error output instead of an immediate screen clear. Add negative/positive regression checks.
- Real Iran VPS field finding: Sigstore TUF CDN 403 was reproduced; Panel and Node signatures verified with the pinned snapshot. Actual host installation/HTTPS remains pending.

## [0.17.4] - 2026-11-02

### Changed

- Official Smite Panel + Iran Node menu selects the independently verified RC7 image pair from source `9a1270b31e8d44f13d09b71ab6b9798410b09c12`, including the approved charcoal/teal interface and unknown-data correction.
- Pin source, digests, manifest hash and version consistently in installer and Ubuntu 24.04 qualification; no manual ZIP or Compose edits.
- Preserve interrupted RC6 rollback while binding new RC7 journals to their exact images; reject cross-candidate ownership.
- Add real-image frontend checks, registry outage/timeout regression and permanent release evidence. Initial Panel install needs no Foreign Node or tunnel. Real Iran VPS validation remains pending.

## [0.17.3] - 2026-11-02

### Added

- System Optimization **7) Security Monitoring**: opt-in installation of local daily host/Xray monitoring reports with on-demand reports and a 10-day redacted Xray history view.
- Root-only, local-only health summaries for services, SSH authentication failures, disk, Docker, public ports and known BADBOX indicators.
- Managed 10-day Xray access-log archive retention with logrotate validation and safe backups; unrecognized policies fail closed.
- Compatibility bootstrap for older U-OPTI fixed-file updaters: only missing monitor module files are downloaded from immutable, blob-hash-verified sources when menu 7 is first opened.
- Security monitor regression tests and operator documentation.

### Security boundaries

- Updating U-OPTI does not enable host monitoring or reconfigure any running service. Installation is separately confirmed from option 7; no automatic firewall changes, user disables or restarts.
- Existing forensic snapshots and active logs are preserved; only rotated archives and reports exceeding the retention window are pruned.

## [0.17.2] - 2026-11-02

### Fixed

- Upgrade backup no longer mistakes legitimate absence of newer optional Smite/Backhaul modules on older U-OPTI installations for a corrupt installation. Mandatory baseline modules still fail closed.
- The one-time, explicitly approved legacy-adoption installer uses durable old-file backups and a recoverable transaction, and skips host package installation/upgrades during adoption.
- Added regression coverage for the four modules absent on v0.16.7, core-module drift, and avoiding host package changes.

### Legacy migration

- **Already installed v0.16.7 menu code cannot be repaired remotely.** If its Update U-OPTI menu stops at backup, use the documented **one-time legacy-adoption** command from the official updated installer; do not fabricate placeholder modules or bypass backup checks. After adoption, normal menu updates are available.
- This is a file-only U-OPTI maintenance release. No Smite/FRP/Sanaei containers, Nginx routes, TLS, or running host services are restarted or migrated by its source publication.

## [0.17.1] - 2026-11-02

### Fixed

- Interrupted RC6 rollback independently refuses an enrolled Node identity even while outbound Panel registration remains paused. Reject identity-path/mount drift before stopping containers.
- Preserve all v0.17.0 installation and approval behavior. Real fresh Ubuntu VPS qualification remains pending; no live-host changes are included.

## [0.17.0] - 2026-11-02

### Stage15 console-only release

- Retain terminal G/1 approval with signed request matching, expiry and replay controls; exclude Passkey and independent Web Approval from default installation.
- Select independently verified immutable Smite 2.0.0-rc.6 Panel/Node images for fresh standard IR/KH installation, with source-pinned templates and CLI.
- Add fresh-install journaling and explicit interrupted-install rollback. Quarantine owned files and retain stopped containers and identity/replay volumes; refuse completed, paired or active tunnel installations.
- Preserve existing legacy recovery and independent setup menus. Backhaul is not required by FRP.
- Fix local Docker/Compose admission, nonzero error propagation and state-write failures.

### Qualification and scope

- The operator authorized main distribution before real fresh-host testing. Smite remains an RC6 application candidate. Real Ubuntu 24.04 VPS, public TLS, end-to-end enrollment/client and reboot qualification remain pending.
- Read `docs/SMITE-RC6-FRESH-INSTALL-RECOVERY.md` before installation/recovery. No automatic active-host migration, existing FRPS/FRPC restart or public firewall opening.
- Historical release assets remain separate and unchanged. No IR/KH or Grandoptical deployment is performed by publishing this release.

## [0.16.7] - 2026-10-17

### Fixed

- Backhaul KH guided pairing now displays explicit STEP 1/2 consent versus STEP 2/2 hidden-secret instructions. Accidentally entering the private code at the consent prompt fails with an actionable HOLD and does not invoke token import.
- An invalid confirmation is no longer reported as a successful/cancelled pairing attempt. No existing token is overwritten, and installed FRP, Smite, Nginx and Sidecar are unchanged.
- Added an isolated mock regression test for accidental early code paste and correct handoff.

## [0.16.6] - 2026-10-17

### Fixed

- **Backhaul START HERE / IR and KH:** Disposable TEST VPS approval is now a clearly labeled **Step 0**, before token pairing and entering hostnames or XHTTP port/path. After an exact operator acknowledgement, the wizard registers the root-only 0600 marker using exclusive creation, verifies it, and resumes the **same** guided installation run. Unapproved, installed, or partial hosts still fail closed and cannot bypass the existing journal, trial, rollback and snapshot/console confirmations.
- **FRP START HERE:** The IR and KH Smite Standard + HTTPS gateway installation flow now ends after its foundation is prepared. It no longer launches PORT+PATH or Sanaei configuration automatically during installation.
- **FRP Option 2:** Once KH Sanaei is ready, IR can save a validated *pending* XHTTP port/path even before a Smite FRP TCP tunnel is created. The route is not published merely because a profile was saved: the existing timed reconciler publishes it after Smite applies the matching IR server tunnel. Existing applied routes still use the original guarded register-and-verify behavior. Validate with Option 3 after tunnel creation.
- Reject overlapping pending FRP reservations and Sidecar XHTTP paths; synthetic tests cover staged activation and opt-in safety.

### Scope

- FRP, Smite, Gateway and existing active Backhaul Sidecars are not silently reinstalled or modified by menu navigation. Backhaul remains an experimental disposable-host-only installer. End-to-end fresh-host and actual authenticated VLESS traffic must still be validated on the user's two VPSs.

## [0.16.5] - 2026-10-17

### Fixed

- Smite Standard IR HTTPS/443 Gateway waits up to 15 bounded, local-only verification attempts after Nginx reload. A transient absence of the fresh TCP/443 listener no longer causes immediate rollback.
- The probe forces local IPv4 via `--resolve` and ignores proxy environment settings, while keeping certificate verification enabled. After a sustained failure it emits a safe diagnostic distinguishing absent TCP/443 listener from TLS/upstream failures, then retains the existing rollback behavior.
- Regression tests cover recovery after two refused attempts and a fail-closed result after 15 failures. This is a suspected reload race based on field logs; on-host retesting remains necessary.

## [0.16.4] - 2026-10-17

### Improved

- Backhaul guided flow offers an opt-in, explicitly confirmed display of the *existing* IR pairing secret when reusing a token and again after a successful local IR trial installation. No token rotation or overwrite is performed. Installed-code re-display verifies an active, owned IR trial journal; interactive TTY is mandatory and output is never automatic.
- Standard FRP `START HERE` can continue on KH to the port/XHTTP Path checklist and directly open Docker Sanaei 3x-UI Management, without leaving the tunnel workflow. On IR, after applying the Smite UI TCP tunnel and verifying the KH inbound, it can continue into the guarded IR `PORT + PATH` publisher with explicit consent.
- Smite UI tunnel creation and Sanaei inbound creation remain manual; no silent Nginx, Docker or gateway changes were added to navigation.

### Limits

- Independent Backhaul Sidecar still requires the Smite Standard/HTTPS/FRP-control baseline and KH Xray. Standalone Backhaul without Smite is **NOT IMPLEMENTED** and needs a separate architecture/installer with its own TLS, pairing, validation and rollback gates.
- CI tests are synthetic; live fresh-host installation, traffic and rollback still require on-VPS testing. Keep snapshots before any rebuild.

## [0.16.3] - 2026-10-16

### Fixed

- Backhaul Sidecar KH guided install no longer assumes `3xui-kh.kolbe1.ir`. The exact KH Sanaei HTTPS vhost is derived from the validated foreign hostname (e.g. `01kh.kolbe1.ir`) across preflight, offline preparation, immutable resource reconciliation, deployment journal/rollback checks and installed read-only audits.
- Journal replay/rollback is tied to the current verified local Smite foreign domain and refuses unknown, mismatched or unsafe Nginx destinations. Snapshot/test-host approvals and all existing FRP/Smite protections remain required.
- Regression coverage includes custom KH hostnames, strict site-path rejection, trial journal verification and existing rollback checks. GitHub CI is synthetic; field connectivity and rollback on fresh VPSs still require separate verification.

## [0.16.2] - 2026-10-16

### Changed: ACTUAL FRP menu implementation

- Replaced the 9-option primary Standard FRP Wizard with four functional beginner actions: **1 START HERE** (Smite Standard state-aware install and opt-in HTTPS/443 Gateway), **2 PORT + PATH** (user-provided safe forwarded port/XHTTP Path, KH checklist-only and IR Nginx publication only with explicit confirmation), **3 VERIFY** (read-only XHTTP and client recipe), and **4 Advanced** (original 9 individual actions retained).
- Fresh-host FRP now displays **NOT INSTALLED (fresh host)** rather than a blank connection mode. It checks trusted Smite role and running containers, refuses partial installs and incompatible Private mode, and never silently reinstalls.
- Tunnel Management now accurately labels FRP EASY SETUP and Backhaul guided Sidecar START HERE. Backhaul retains independent TEST-host installation, custom profiles, pairing and read-only diagnostics.

### Validation and limits

- Synthetic tests actually enter all three beginner actions, the advanced menu, test a custom IR Path and KH no-op, reject unsafe namespaces, check fresh-host consent, wrong-role/mode refusal, and reject HTTP 200 without X-Padding and unsafe saved IR hostnames.
- The previous two-host field test passed authenticated VLESS for FRP and Backhaul with custom Path, good speeds, coexistence and sequential reboots. **A new v0.16.2 installation from main is NOT YET field tested.**
- Sidecar remains a guarded disposable-test-host flow. Smite Standard, KH Sanaei inbounds, real Smite web UI FRP TCP tunnel and TLS/443 must be configured; the wizard guides but does not automatically create those web UI resources.
- No non-Smite standalone Backhaul, safe in-place Sidecar Path reconfiguration, or certified crash rollback. Exact implemented menu: [v0.16.2 tunnel guide](docs/TUNNEL-QUICKSTART-0.16.2.md).


## [0.16.1] - 2026-10-16

### Added

- Unified Standard Tunnel Management for **FRP** and independent **Backhaul Sidecar**, with a beginner-oriented **START HERE** flow for Backhaul. The wizard checks private pairing status, asks for the user's own Xray port and XHTTP base Path, enforces disposable-host approval, and refuses to overwrite existing/partial installs.
- Custom XHTTP base Path per FRP forwarded port, persisted on IR and reconciled into exact/prefix HTTPS Nginx gateway locations without rewriting the request path. KH's wizard is clearly marked as a checklist; IR publishes the Nginx Path.
- Read-only Backhaul diagnostics for IR and KH including custom port/Path, local prerequisites, trial journal, installed profile and safe Nginx layout. Unauthenticated local checks never claim full end-to-end connectivity.
- FRP menu entry for read-only endpoint response-timing comparison.

### Fixed

- Backhaul pre-peer health audits now distinguish a valid IR control listener **waiting for KH** from a connected data port, retaining nonzero incomplete status and failing closed on unexpected listeners.
- Backhaul installer output now separates pairing, installation, and verification. Explicit status checks and backups remain required before and after a test-host install.
- FRP no longer calls a persisted Path "active" unless the managed Nginx routes are verified; invalid or colliding paths are refused.

### Field validation

- Operator verified FRP and independent Backhaul VLESS/XHTTP simultaneously with custom KH inbounds and paths: FRP **23005 /23005/web**; Backhaul **21235 /21235/tt**.
- Both Backhaul Sidecars installed with durable trial_active journals. KH then IR rebooted separately; Docker and Sidecar local readiness recovered on both hosts. Operator then confirmed working clients and good speeds.
- GitHub CI checks packaging, Bash/Python logic, safe Nginx ownership, experimental installation, and rollback guards. CI is **not** a substitute for testing new VPSs.

### Important limits

- **Backhaul Sidecar remains a guarded experimental test-host workflow**, requiring pre-existing Smite Standard roles, HTTPS/Nginx, KH Xray inbound, operator-managed snapshots, provider console and an independent explicit approval marker.
- Install separately on IR and KH. It does **not** create Sanaei inbounds, automate Smite UI FRP tunnel creation, offer standalone non-Smite Backhaul, or safely change an existing Backhaul Sidecar Path in place.
- Live two-host rollback/reinstall and fresh installs from main remain unverified. No production-readiness claim. Existing servers do not automatically switch from a pinned INSTALL_REF.


## [0.16.0] - 2026-10-12

### Added

- Released the opt-in Standard FRP IR/KH Setup Wizard under Docker Management -> Smite Management, alongside the unchanged 10-step Private Network Wizard.
- Added FRP v0.71.0 WSS/TCP443 routing through the existing IR Panel HTTPS hostname using the fixed `/~!frp` WebSocket path and local-only FRPS listener.
- Added atomic, validated IR Nginx XHTTP `/PORT/web` route reconciliation, including timer-driven persistence and protections against disappearing tunnel state.
- Added shared KH Smite Foreign Node control and Sanaei 3x-UI HTTPS/443 integration, with managed ACME/vhost and Repair rollback safeguards.
- Added backward-compatible first-upgrade bootstrap for Standard FRP module files absent from the v0.15.2 updater's fixed file list.

### Changed

- New installs package both Standard FRP modules; updated U-OPTI self-updates fetch and verify them. Legacy v0.15.2 upgrades prepare the missing pair upon relaunch.
- The Standard FRP WSS/TLS helper is explicitly opt-in and does not replace the upstream Smite image or modify the legacy Private Network Wizard.


### Validation

- Clean IR/KH rebuild, real FRP login, local XHTTP forwarding and authenticated v2rayN/VLESS traffic were validated on October 12, 2026.
- The operator confirmed healthy Smite panels and working FRP client connectivity after sequential reboots of IR and KH.
- Gateway client required explicit `ALPN=http/1.1`; other ALPN settings are not assumed compatible.
- CI covers Nginx shared-vhost cases, FRP persistence, Standard Wizard behavior and bootstrap packaging. Comprehensive Repair, renewal, allowlist and rollback regression is still recommended before claiming full production hardening.

### Scope

- No new Standard Backhaul transport is included in v0.16.0.
- Running installations pinned to a test `INSTALL_REF` are not automatically switched to `main`.

## [0.15.2] - 2026-10-05

### Added

- Added production Sanaei 3x-UI Docker Multi-Instance TLS certificate synchronization under Certificate Management option 6.
- Added registered Instance selection with domain/container/runtime status for `3xui-01`, `3xui-02`, and later instances.
- Added per-Instance Certbot deploy hooks that re-sync renewed certificates and restart only the affected container.

### Changed

- 3x-UI Docker TLS certificate management now uses `/opt/3x-ui/instances/<ID>/cert/` on the host and `/root/cert/` inside the selected container instead of assuming the legacy single-container layout.
- The existing legacy `3xui` certificate workflow remains available when no Multi-Instance registry exists.
- The U-OPTI installer and self-updater now package and validate the Multi-Instance certificate module.

### Security

- Certificate sync validates the certificate hostname and matching private key before activation.
- U-OPTI verifies that `/root/cert` is bound from the exact selected Instance directory before copying certificate material.
- Certificate and key files are replaced atomically, the private key remains mode `0600`, and renewed material is validated before the deploy hook activates it.


### Validation

- Live KH/Foreign testing passed for Instance `01` using an existing valid Let's Encrypt certificate.
- Host copy, container-visible files, certificate/key matching, current Let's Encrypt source matching, and the renewal deploy hook all passed verification.
- A VLESS/XHTTP inbound bound to loopback successfully used `/root/cert/fullchain.pem` and `/root/cert/privkey.pem` with TLS end to end through the Iran TCP/443 Smite/Backhaul path.

## [0.15.1] - 2026-10-05

### Added

- Added the production Smite Private Setup Wizard as the default Smite Management workflow.
- Added a live 10-step checklist covering Docker, Sanaei 3x-UI, EasyTier Foreign/Panel, Smite Panel/Iran and Foreign nodes, Panel 443 Gateway, Xray loopback, Backhaul, and final reboot validation.
- Added host-aware `Next` / `Then` guidance that switches between KH/Foreign and IR/Panel as the deployment progresses.
- Added compact Wizard controls: `1-10` for actions, `.1-.10` for read-only details, `n` for the next recommended step, and `r` for live progress refresh.
- Added a direct `u-opti-smite-setup` command installed by the production Wizard bootstrap.
- Added an upgrade-safe production Wizard bootstrap for v0.15.0 systems whose fixed-file updater does not yet know about the new Wizard module family.
- Added release notes under `docs/RELEASE-v0.15.1.md`.

### Changed

- Docker Management -> Smite Management now opens the verified 10-step Wizard directly while retaining the legacy Smite menu as a fallback if Wizard preparation fails.
- `[~]` is reserved for exactly one meaning: the next recommended setup step. Completed steps use `[✓]`; other pending steps use `[ ]`.
- Step 1 and Step 10 use local evidence on each server while peer-observable steps are inferred from EasyTier/Smite runtime state when possible.
- Step 10 wording now explicitly states that recording the reboot baseline does not itself reboot the host and that a real `reboot` must occur before validation.
- The preferred Private Mode order is gateway-first: Panel HTTPS/TCP443 is configured before the first Backhaul tunnel and `127.0.0.1:9443` is reserved for future RAW Backhaul data.

### Fixed

- Fixed IR-side workflow guidance that could incorrectly recommend KH-only Steps 2/3 again before the EasyTier overlay made peer state observable.
- Fixed Gateway ACME readiness checks that could fail locally immediately after a fresh Nginx install/reload even though the ACME webroot was valid.
- The hardened local ACME probe now bypasses proxy environment variables with `--noproxy '*'`, uses IPv4 loopback explicitly, retries for bounded Nginx startup/reload timing, and reloads once during the retry window.

### Security

- Step 8 only marks Xray/VLESS complete when the configured target port is actually listening on loopback (`127.0.0.1` or `::1`). A wildcard/public listener such as `*:10000` is intentionally rejected even if end-to-end traffic works.
- The Wizard does not request, persist, or print EasyTier secrets, Backhaul tokens, VLESS UUIDs, or other credentials.
- Public service exposure remains designed for TCP `80` and `443` only; Smite API/control, EasyTier backends, Backhaul data/control, and Xray targets remain private or loopback-bound as appropriate.


### Validation

- Completed a fresh two-server deployment through all 10 Wizard steps on KH/Foreign and IR/Panel.
- Verified live role switching and next-step guidance between KH and IR.
- Verified Gateway-first certificate issuance, public Panel HTTPS, Nginx stream/SNI routing, reserved RAW backend `127.0.0.1:9443`, and runtime logical-443 Backhaul attachment.
- Verified the Wizard detected an accidentally public Xray listener (`*:10000`) and refused Step 8 until the inbound was corrected to `127.0.0.1:10000`.
- Verified Backhaul tunnel creation, client configuration, and end-to-end connectivity after the loopback correction.
- Verified post-reboot persistence independently on Foreign and Iran and reached `Verified : 10 / 10` on both hosts.
- Final clean deployment testing also completed successfully on Ubuntu 26.x.

## [0.15.0] - 2026-10-04

### Added

- Added a provider-independent Smite Private Network implementation based on EasyTier v2.6.4 over WSS/TCP 443.
- Added managed overlay addresses `10.89.10.10/24` for Iran and `10.89.10.20/24` for Foreign.
- Added Foreign EasyTier initialization behind an existing U-OPTI-managed Nginx TLS/443 vhost with a generated hidden WebSocket path.
- Added checksum-verified EasyTier binary installation for x86_64 and arm64 release assets.
- Added explicit Pairing Details workflow with `SHOW` confirmation before revealing the network secret.
- Added EasyTier status, start/restart, connectivity test, migration, active-tunnel reapply, and repair workflows under Smite Private Network.
- Added an upgrade-safe EasyTier module-pair bootstrap for systems upgrading from fixed-file U-OPTI updaters that did not yet know about `smite-private-network.sh` and `smite-easytier.sh`.
- Added repository CI for Bash syntax, release metadata consistency, and EasyTier packaging checks.
- Added automatic GitHub release publication from the matching changelog section whenever a new VERSION reaches `main`.

### Changed

- Smite `Private Network` now uses EasyTier WSS/TCP443 as the supported provider-independent transport.
- The Foreign EasyTier role listens on loopback WebSocket backend `127.0.0.1:19020`; Iran connects through the Foreign TLS domain and hidden path on public TCP/443.
- The validated EasyTier profile disables UDP/STUN/UPnP/hole-punching/P2P behavior and keeps the real overlay transport on TCP/443.
- Docker/Smite loading treats `smite-private-network.sh` and `smite-easytier.sh` as one validated module pair and synchronizes them from the exact installed release tag when possible.
- The active `U_OPTI_BRANCH`/`main` source is used as the controlled fallback when the matching release tag is unavailable.
- The Private Network compatibility wrapper restores the caller's previous umask after leaving the EasyTier submenu.
- Documentation now describes the full EasyTier overlay, shared TCP/443 data path, upgrade behavior, and completed clean-room validation.

### Removed

- Removed the remaining Docker/Smite loader dependency on the retired experimental `smite-private-peer.sh` / WireGuard peer helper.
- Removed the branch-only/experimental framing from the Private Network entry point now that EasyTier is the supported v0.15.0 implementation.

### Security

- EasyTier release archives are SHA-256 verified before binaries are installed.
- Network secret, pairing data, and EasyTier configuration are stored under `/etc/u-opti/smite/easytier/` with restricted permissions.
- Pairing secret is not printed automatically.
- Nginx EasyTier integration backs up the selected vhost, inserts only at the expected U-OPTI marker, validates with `nginx -t`, and restores the backup if validation or reload fails.
- Bootstrap downloads must be non-empty, pass `bash -n`, and contain the expected `show_smite_private_network_menu()` / `show_smite_easytier_menu()` entry points before activation.
- Internal Smite ports `8000`, `8888`, and Backhaul control remain intended for private/internal reachability only; the validated provider firewall exposed public TCP `80` and `443` only.


### Validation

- Clean Ubuntu 24.04.5 rebuilds were completed for both Iran and Foreign servers.
- Docker installation passed on both hosts.
- Foreign Sanaei 3x-UI, Nginx, Let's Encrypt, and the required Xray loopback target passed clean installation and verification.
- EasyTier established the real transport from Iran to the Foreign public address on TCP/443 with no EasyTier UDP sockets.
- Overlay connectivity passed between `10.89.10.10` and `10.89.10.20`.
- Smite Panel + Iran and Foreign Node were installed directly in Private Network mode without a post-install network migration.
- Foreign registration used `10.89.10.10:8000`; Foreign control metadata used `10.89.10.20:8888`; Backhaul control used `10.89.10.10:3080`.
- A Backhaul tunnel with target `127.0.0.1:10000` passed before gateway activation and end-to-end VLESS connected successfully.
- U-OPTI gateway migration moved Backhaul data to `127.0.0.1:9443`, placed Nginx on public TCP/443, and kept Panel TLS on `127.0.0.1:8443`.
- Public Smite Panel HTTPS returned HTTP 200 and the existing VLESS client continued to work after gateway activation.
- Foreign reboot restored EasyTier, Smite node, persisted Backhaul client state, 3x-UI/Xray, and connectivity.
- Iran reboot restored EasyTier, Smite Panel/Iran node, Nginx shared 443 gateway, Backhaul control/data listeners, public Panel HTTPS, and end-to-end VLESS.
- Final hosts booted kernel `6.8.0-146-generic` successfully during persistence validation.

## [0.14.5] - 2026-10-03

### Added

- Added a first-class `Image Digest Migration` entry under Smite Compatibility Tools.
- Added the existing `smite-digest-migrate.sh` helper to clean U-OPTI installation packaging and feature verification.
- Added an upgrade-safe digest-helper bootstrap/synchronization path in Docker/Smite management for machines upgraded by older U-OPTI updaters that did not yet know about the helper file.

### Changed

- Smite Compatibility Tools now separates `Persistent 443 Compatibility` from `Image Digest Migration` instead of leaving the digest helper unreachable from the interactive menu.
- Digest-helper synchronization prefers the exact installed release tag when available and falls back to the active `U_OPTI_BRANCH`/`main` source for controlled branch testing or pre-release transitions.
- Removed the stale hard-coded Docker module release header and replaced the obsolete `planned for v0.13.0` runtime message with a version-neutral `not implemented yet` message.
- Documentation and feature catalog now describe the digest migration workflow and its upgrade/bootstrap behavior explicitly.

### Fixed

- Fixed a packaging gap where `modules/smite-digest-migrate.sh` existed in the repository and documentation but was not installed by a clean U-OPTI installation.
- Fixed the first-upgrade gap where a server using the legacy fixed-file updater could receive v0.14.5 code without receiving a newly introduced helper that the old updater did not know how to download.

### Safety

- Downloaded digest helpers must be non-empty, pass `bash -n`, and contain the expected `smite_digest_migrate_existing()` entry point before U-OPTI installs or sources them.
- If helper refresh fails but the existing local helper validates, U-OPTI keeps the validated local copy instead of replacing it with unverified content.
- Digest migration itself continues to verify the running image identity, back up the Compose file, validate `docker compose config`, attempt rollback on validation failure, and confirm that container identity/start time/ImageID remain unchanged.
- Digest migration does not restart/recreate Smite containers and does not modify X-UI PRO or Sanaei 3x-UI resources.


### Validation

- Modified `docker.sh` and `install.sh` passed Bash syntax validation before promotion.
- Installer consistency checks require both the digest helper and its Docker/Smite integration markers.
- The v0.14.5 changes do not modify the previously runtime-validated Smite Private Network, shared TCP/443, Backhaul, Nginx, Sanaei 3x-UI, or VLESS data paths.

## [0.14.4] - 2026-10-03

### Added

- Added a first-class Smite Private Network installation mode for both Panel + Iran Node and Foreign Node workflows.
- Added validated IPv4 input handling for private addresses and local-interface verification before applying a server's private address.
- Added managed Smite installation state fields for connection mode, Panel private IP, and Foreign private IP.
- Added optional `SMITE_CONTROL_ADDRESS` and `SMITE_BACKHAUL_ADDRESS` generation to the node environment when Private Network mode requires them.

### Changed

- Panel + Iran installation now lets the operator choose Standard / Local or Private Network mode.
- Private Network Panel installation binds the Panel API on `0.0.0.0:8000` so it remains reachable over the server's private interface, while the local Iran node continues to bootstrap through `127.0.0.1:8000`.
- Foreign installation now lets the operator choose Standard / HTTPS or Private Network transport.
- In Private Network mode, Foreign nodes register to the Panel over the private Panel address on port `8000`, fetch the Panel CA over private HTTP, and publish their own private node-control address on port `8888`.
- Standard installation behavior remains compatible with the previous flow: the Panel stays loopback-bound and Foreign nodes use the Panel domain on HTTPS/443.
- Interactive installer variables are function-local to avoid state leaking between menu workflows.

### Fixed

- Corrected the Sanaei 3x-UI Docker menu prompt so the displayed selection range now matches all available options (`0-12`).

### Safety

- Private IPv4 input must contain four numeric octets in the `0-255` range.
- The Iran private address and Foreign private address are checked against addresses actually configured on the corresponding local server before installation proceeds.
- Existing four-argument `smite_write_state` callers remain compatible because the new connection mode defaults to `standard` and private-address fields default to empty.
- Public ports `8000` and `8888` are still expected to remain blocked by the provider/firewall when Private Network mode is used.

### Validated

- Clean-room Panel + Iran installation completed successfully in Private Network mode with local Panel bootstrap, private Backhaul metadata, persistent compatibility overlays, and healthy Smite containers.
- Clean-room Foreign Node installation completed successfully in Private Network mode with Panel communication over the private network, private node-control metadata, CA retrieval, registration, and compatibility overlays.
- Installation state correctly persisted `private` mode and the expected private addresses on both servers.
- The resulting Private Network installation was subsequently validated with the shared TCP/443 gateway, private Backhaul control, Sanaei 3x-UI, end-to-end VLESS traffic, and reboot persistence.

## [0.14.3] - 2026-10-03

### Added

- Added Private Mode awareness to the Smite TCP/443 gateway.
- Added automatic Backhaul data-listener migration from public TCP/443 to loopback `127.0.0.1:9443` before Nginx takes ownership of public TCP/443.
- Added Private Mode runtime detection through `SMITE_CONNECTION_MODE` and a dedicated `SMITE_GATEWAY_PRIVATE_DATA_PORT` setting, defaulting to `9443`.
- Added transactional Smite database backup and rollback helpers for Private Mode gateway migration.

### Changed

- In Private Mode, Nginx stream routes the Smite Panel SNI to `127.0.0.1:8443` while no-SNI / RAW TCP traffic falls back to `127.0.0.1:9443`.
- Private Mode keeps the Iran node `PANEL_ADDRESS` unchanged instead of switching it to the public domain on TCP/443.
- Backhaul `listen_ip` is intentionally left unchanged during the data-listener migration so the Backhaul control listener remains reachable through the private network.
- Gateway status reports connection mode and Private Mode RAW backend state.
- Certificate renewal-hook installation is deferred until final gateway verification succeeds.

### Safety

- Private Backhaul migration requires exactly one active matching Backhaul mapping and refuses ambiguous states.
- Before changing the tunnel specification, U-OPTI backs up the Smite database, reapplies the panel, waits for health, and verifies the loopback Backhaul listener.
- Gateway failures restore Nginx files first to free public TCP/443, then restore the previous Smite database and Backhaul runtime.
- Re-running Configure / Repair on an already prepared Private Mode gateway is idempotent and avoids unnecessary tunnel-spec rewrites or Smite restarts.

### Validated

- Fresh automatic migration from Backhaul `*:443` to `127.0.0.1:9443` completed successfully through U-OPTI without manual SQLite changes.
- Nginx owned public TCP/443, Panel TLS remained on `127.0.0.1:8443`, Backhaul data remained on `127.0.0.1:9443`, and Backhaul control remained on port `3080`.
- The Iran node kept `PANEL_ADDRESS=127.0.0.1:8000` in Private Mode.
- Foreign Backhaul connections remained established over the private network and Xray remained loopback-bound.
- Panel HTTPS and the existing VLESS client configuration both remained working through the shared public TCP/443 entry.
- Reboot persistence was verified for Nginx, Smite Panel/nodes, Backhaul private control/data paths, Sanaei 3x-UI, and end-to-end VLESS connectivity.

## [0.14.2] - 2026-10-02

### Added

- Added optional `SMITE_BACKHAUL_ADDRESS` node metadata so Backhaul control traffic can use a dedicated private/internal address while the node keeps its normal public identity.
- Added persistent panel overlays for tunnel reapply and core-health paths so private Backhaul routing survives panel recreation, reapply, health repair, and reboot.

### Changed

- Backhaul client address generation prefers `backhaul_address` and falls back to the existing node IP when no private override is configured.
- The preference is applied across tunnel creation/update, panel startup restore, tunnel reapply, and core-health repair paths.

### Safety

- Private Backhaul patching is limited to Backhaul branches and validates expected replacement counts for the pinned Smite 0.1.7 source before writing.
- Patched Python source is compiled before persistence.
- Existing behavior remains unchanged when `SMITE_BACKHAUL_ADDRESS` is not set.

### Validated

- Panel communication, Foreign node control, Backhaul control, and end-to-end VLESS remained working with public control ports removed and private-network paths in use.

## [0.14.1] - 2026-10-02

### Fixed

- Smite Backhaul startup restore preserves an existing custom `ports` mapping instead of rebuilding it from `public_port` / `target_port`.
- Added a persistent `/app/main.py` compatibility overlay so the reboot fix survives panel container recreation and host reboot.

### Validated

- Custom Backhaul mapping remained intact after recreating `smite-panel` and end-to-end VLESS remained working after reboot.

## [0.14.0] - 2026-10-01

### Added

- Smite Management under Docker Management.
- Controlled Smite Panel + Iran and Foreign Node lifecycle workflows.
- Managed Smite state under `/etc/u-opti/smite/state.env` without control secrets.
- Smite Panel/Foreign TCP/443 gateway integration.
- Persistent Smite compatibility overlays under `/opt/u-opti-smite`.
- Explicit node control-address, HTTPS/443 node-to-panel, GOST/remote-port, tunnel-persistence, and image-digest compatibility helpers.
- `U_OPTI_BRANCH` override for controlled feature-branch testing.
- Smite Foreign lifecycle handoff to the existing Sanaei 3x-UI Multi-Instance installer.

### Changed

- Docker Management gained a dedicated Smite submenu.
- Smite and Sanaei 3x-UI remain independent subsystems; the Smite lifecycle reuses the existing 3x-UI installer.
- 3x-UI panel settings explicitly bind `webListen` to loopback together with the allocated web port.
- Fresh 3x-UI compatibility configuration applies instance-specific Panel/API/Subscription/Metrics settings before final Web Base Path verification.

### Fixed

- Fixed multi-instance 3x-UI startup/default subscription-port collisions.
- Fixed the mismatch between displayed loopback-only panel behavior and the actual Sanaei `webListen` setting.
- Improved failure diagnostics during 3x-UI compatibility configuration.

### Safety

- Smite runtime patching is context-checked and refuses unknown upstream code.
- Compose files are backed up and validated before compatibility activation.
- Digest migration validates running image identity and does not restart/recreate running services.
- 3x-UI public HTTPS continues to reuse U-OPTI Nginx/SSL logic.

### Validated

- Clean-room Smite Panel/Iran and Foreign installs, shared TCP/443 control paths, persistent overlays, Smite-to-Sanaei lifecycle handoff, and multiple Sanaei instances with independent ports were validated.

## [0.13.1] - 2026-09-17

### Added

- Automatic www/non-www alias handling for apex domains in Nginx/SSL and certificate requests.
- Repair Existing Domain workflow for adding missing www/non-www certificate coverage.

### Changed

- `docker-3xui-nginx.sh` uses shared server-name logic across conflict checks, ACME validation, and Certbot invocation.

## [0.13.0] - 2026-09-15

### Added

- Docker Management with Docker Engine/Compose, 3x-UI Multi-Instance, container/image/volume/network menu structure, cleanup, FakeSite, safe uninstall, and hostname management.
- Per-instance 3x-UI state, port allocation, compatibility helpers, Nginx/SSL integration, hidden Web Base Path, and generic Xray `/PORT/PATH` forwarding.

### Fixed

- Heavy Docker/Certbot operations can relaunch U-OPTI in a fresh pseudo-TTY to avoid terminal/menu corruption.
- Docker `0) Back` returns to the main menu.
- Installer/self-update downloads use cache-busting query parameters.

### Security

- U-OPTI uninstall requires confirmation and a final safety backup when state exists.
- Nginx site writes protect non-U-OPTI configurations and ACME paths are validated before certificate issuance.

## [0.12.0] - 2026-09-08

### Added

- Server update, system optimization, SSH/UFW/Fail2Ban security, X-UI PRO, certificate management, backup/restore, safe self-update, and safe uninstall foundations.

### Security

- SSH port changes validate configuration/listeners and roll back failures.
- Root key-only access requires an active session and at least one installed root public key.
- UFW protected operations use backup/restore safety.

## [0.11.1] - 2026-09-07

### Changed

- Improved time/date synchronization, menu Back handling, X-UI PRO uninstall, and self-update completion/restart behavior.

### Safety

- Added downloaded-module validation, Bash syntax checks, update backups, and rollback support.

## [0.11.0] - 2026-09-06

### Added

- SSH Access Management focused on Ed25519 keys, `authorized_keys`, SSH access backup/restore, password management, key-only root authentication, validation, and rollback.

## [0.10.0] and earlier

- Initial U-OPTI framework and interactive menu system.
- Early system optimization, SSH, firewall, X-UI PRO, and certificate-management utilities.
