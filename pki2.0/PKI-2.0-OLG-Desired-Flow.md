# OpenLAN Gateway (OLG): PKI 2.0 Desired Operational Flow & Verification Test Suite

---

## 1. End-to-End Operational Flow Diagram

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       END-TO-END PKI 2.0 FLOW IN OLG                                   │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘

 1. Factory Injection & Dedicated Partition (LABEL=OLG_CERTS)
    └── Isolated 32MB ext4 partition stores birth.key & birth.crt (CN = Hardware Serial)

 2. Cold Boot & Hypervisor Setup (startup_node.sh)
    └── Mounts OLG_CERTS (ro), bootstraps local NATS PKI, passes WAN to VyOS VM, exports VirtIO-FS

 3. WAN Egress Inversion & Upstream DHCP Relay
    └── VyOS gets WAN DHCP (Opt 138/224) ──► Relays to NATS (discovery_state) ──► SNAT Masquerade

 4. Dynamic Discovery & EST Server Resolution
    └── Host Discovery Agent verifies egress, resolves Controller & EST server (DHCP / CAA / CDS)

 5. RFC 7030 EST Enrollment (simpleenroll)
    └── Host EST client sends CSR via mTLS using birth.crt ──► Obtains operational.pem & CA chain

 6. Multi-Entity Distribution (Docker + VirtIO-FS)
    └── Populates /etc/olg/device-certs/ (real files) ──► Read by uCentral (Docker) & on-demand rtty in VyOS (VirtIO-FS)

 7. Cloud Operation & Validation
    └── uCentral connects over WebSocket mTLS (port 15002); VyOS verifies credential readiness for on-demand rtty; FSM marks state ONLINE

 8. Background Monitoring & Zero-Downtime Renewal (simplereenroll)
    └── Hourly timer probes expiry ──► Renews via EST using active operational.pem ──► 4-Phase Atomic Swap

 9. Full ISO Upgrade & Factory Reset Retention
    └── Installer formats only OS rootfs; preserves OLG_CERTS partition; fresh OS auto-re-enrolls
```

---

## 2. Detailed Operational Sequence & Technical Mechanisms

### Point 1: Dedicated Hardware Storage & Factory Birth Injection
* **The Operational Flow:** Every OLG appliance receives a permanent hardware cryptographic identity (Birth Key and Birth Certificate) tied to its serial number, along with the official OpenLAN root trust anchors.
* **How It Is Achieved:**
  * **Dedicated Partition (`OLG_CERTS`):** On the internal disk (NVMe/SATA identified via `/dev/disk/by-id/`), a dedicated 32MB partition formatted as `ext4` with filesystem label `OLG_CERTS` is created.
  * **Secretless Release ISO:** The standard Ubuntu installation ISO contains no private keys.
  * **Factory Injection Workflow & Cryptographically Authenticated Identity Hierarchy:**
    - DMI BIOS serial numbers and physical MAC addresses on commodity whitebox x86 motherboards or virtualized testbeds are frequently generic placeholders (e.g. "Default string", "To be filled by O.E.M.", "System Serial Number", or all zeros) and are **not strong trust anchors** when used alone.
    - Identity resolution strictly enforces an authoritative, cryptographically authenticated identity hierarchy:
      1. **Primary Authority: Cryptographically Authenticated Factory Manifest (`/etc/olg/factory/manifest.json`):** Stamped on the dedicated `OLG_CERTS` partition during manufacturing commissioning. Contains the authoritative hardware serial, chassis UUID, MAC addresses, and `birth.crt` public key fingerprint. Must be cryptographically authenticated via a detached digital signature (`manifest.sig`) verified against the offline manufacturing root public key (`/etc/olg/ca-bundle/manufacturing_root.pub`), or write-protected on a hardware-enforced read-only medium. A manifest lacking a valid cryptographic signature or integrity seal is rejected as unauthenticated.
      2. **Hardware Root of Trust / TPM 2.0 (if present):** Hardware Endorsement Key (EK) certificate or platform identity.
      3. **Secondary Correlation Checks (Not Standalone Roots of Trust):**
         - Validated DMI chassis serial (checked against an explicit blocklist of generic placeholder values; rejected if matching "Default string", "To be filled by O.E.M.", "System Serial Number", "0123456789", "None", or empty/whitespace).
         - Physical WAN burned-in MAC address (`ethtool -P <dev>`).
         - Both DMI serial and MAC addresses serve strictly as secondary correlation checks against the cryptographically signed manifest, never as unauthenticated trust roots.
    - The factory provisioning tool generates `/etc/olg/factory/birth.key` (mode `0400 root:root`) and `/etc/olg/factory/birth.crt` (mode `0444 root:root`) with Subject `CN = <SYS_SERIAL>` matching the cryptographically authenticated factory serial. Supports both RSA (2048/4096-bit) and ECDSA (NIST P-256 / secp256r1) key algorithms.
    - **Algorithm-Neutral Integrity Audit:** Keypair correspondence is evaluated via native Go public-key comparison (deriving public key from private key via `crypto.Signer.Public()`), avoiding RSA-specific modulus matching.
  * **CA Trust Bundles:** OpenLAN Root CA certificates (`insta.pem` and `openlan.pem`) are placed in `/etc/olg/ca-bundle/`.
  * **Persistent Mount & Isolation:** Mounted in `/etc/fstab` via:
    `LABEL=OLG_CERTS  /etc/olg/factory  ext4  defaults,ro,nofail  0  2` (mounted read-only to protect factory keys).
    The directory `/etc/olg/factory/` (mode `0700 root:root`) is **never** mounted or exported to Docker or VyOS.

---

### Point 2: Appliance Cold Boot & Hypervisor Virtualization
* **The Operational Flow:** On boot, the Ubuntu host initializes the local appliance infrastructure, starts internal secure messaging, and boots the VyOS router VM with shared certificate channels.
* **How It Is Achieved:**
  * **Service Trigger:** Systemd runs `olg-orchestrator.service` $\rightarrow$ `scripts/startup_node.sh`.
  * **Local Appliance PKI:** Uses `tools/pki_init` to self-generate the internal NATS JetStream Root CA, server certs, and Operator/Account/User JWT credentials (`orchestrator.creds`, `ucentral.creds`, `vyos_agent.creds`, `discovery.creds`).
  * **VFIO Passthrough:** Binds physical WAN NIC to `vfio-pci` using BDF driver overrides.
  * **VirtIO-FS Export:** Injects a read-only VirtIO-FS channel (`device_certs`) pointing host `/etc/olg/device-certs` directly into the VyOS VM XML definition. Inside VyOS, `vyos-nats-agent-prestart.sh` mounts it and symlinks `/etc/rtty` to it. On-demand `rtty` actions consume authoritative credentials from `/etc/rtty/cert.pem` and `key.pem` without maintaining a persistent background service.

---

### Point 3: WAN Egress Inversion & Upstream DHCP Option Relay
* **The Operational Flow:** The Ubuntu host has no physical WAN port. VyOS boots, acquires the upstream WAN DHCP lease, enables outbound Internet routing for the host, and forwards any discovered cloud options to the host over authenticated, least-privilege NATS messaging.
* **How It Is Achieved:**
  * **VyOS WAN Bring-up:** VyOS configures `br0` (physical WAN) with dynamic DHCP and activates SNAT Rule 100 (Masquerading traffic from management bridge `192.168.254.0/24`). This gives the Ubuntu host outbound Internet access.
  * **DHCP Option Sniffing & Relay:**
    - VyOS's DHCP client runs the exit hook (`/etc/dhcp/dhclient-exit-hooks.d/olg-discovery`), which resolves the authoritative WAN interface from `interface_map.json` (`mappings[]` with `role == "wan"`, following `/sys/class/net/<wan_port>/master` when bridged rather than hardcoding `br0`). Events from non-WAN interfaces or when WAN identity cannot be resolved are dropped (fail closed).
    - For valid WAN `BOUND`, `RENEW`, `REBIND`, `EXPIRE`, or `RELEASE` events, the hook extracts CAPWAP Option 138 (IP) and Private Option 224 (FQDN:port) and writes `/run/olg/wan_dhcp_lease.json`.
    - `vyos-nats-agent` publishes structured lease data to NATS JetStream KV bucket `discovery_state` under key `wan_dhcp`:
      ```json
      {
        "event_type": "BOUND",
        "lease_ip": "203.0.113.15",
        "lease_expiry": 1789134000,
        "option_138": "198.51.100.10:15002",
        "option_224": "controller.enterprise.org:15002",
        "timestamp": 1789126800
      }
      ```
  * **NATS KV Provisioning Ownership & Least-Privilege Security (Finding 5):**
    - The host orchestrator (`scripts/startup_node.sh` via `kv_config_init` / `pki_init`) owns the creation of `discovery_state` with `jetstream.FileStorage`, `History: 5`, and `TTL: 0` using `orchestrator.creds` prior to starting guest services.
    - `vyos-nats-agent` authenticates using `/etc/olg/guest-secrets/vyos_agent.creds` with least-privilege publish permissions strictly scoped to `$KV.discovery_state.wan_dhcp` and required JetStream stream info/ack subjects, preventing unauthorized access to other KV buckets.

---

### Point 4: Dynamic Cloud Discovery & EST Server Resolution
* **The Operational Flow:** The host discovery agent detects Internet readiness, consumes the gateway endpoint candidate from NATS KV, validates lease freshness, and resolves the authoritative RFC 7030 EST server.
* **How It Is Achieved:**
  * **Discovery Engine (`tools/pki2_discovery`):** Runs on the Ubuntu host as `olg-pki-discovery.service`. Verifies external reachability via DNS and HTTPS probes. Authenticates to NATS using read-only credentials (`discovery.creds`) scoped to subscribe to `$KV.discovery_state.>`.
  * **Retained Lease Validation:** When reading or replaying `wan_dhcp`, the discovery daemon verifies:
    1. Lifecycle state: must be `BOUND`, `RENEW`, or `REBIND`; `EXPIRE` or `RELEASE` events immediately purge candidate endpoints and re-enter `DISCOVER`.
    2. Freshness & active window: verifies `timestamp <= now < lease_expiry`. Stale or expired records are rejected and discarded.
    3. Authoritative WAN filtering is enforced upstream by `olg-discovery` (resolved from `interface_map.json` + sysfs bridge master; non-WAN events are never written to `/run/olg/wan_dhcp_lease.json`, so no hardcoded `wan_interface` field is carried in the payload).
  * **Priority Resolution & Option 138 Policy:**
    1. DHCP Option 224 / 138 (fetched from validated NATS KV `discovery_state`).
       - For Option 138 (IP), strict TLS verification mandates an `iPAddress` SAN on the controller certificate. No IP-SAN bypass toggle is supported; FQDN-only certificates must use Option 224, DNS, or CDS.
    2. Static flash gateway `/etc/olg/gateway.flash` (if present).
    3. Default local DNS `openwifi.wlan.local:15002`.
    4. Cloud Discovery Service (CDS) REST Redirector: Queries `https://discovery.open-lan.org/v1/devices/{SYS_SERIAL}`.
  * **EST Prerequisite Invariant for CDS & Failure Behavior (Finding 5):**
    - Querying the CDS redirector mandates mTLS using an active **Operational Certificate** (`operational.pem` + private key + `operational.ca`).
    - On first boot (or following a factory reset / fresh install where `operational.pem` does not exist), the discovery daemon **must** successfully complete EST `simpleenroll` before contacting the CDS redirector.
    - If the EST server is unreachable or fails on first boot, the system **cannot fall through to CDS**. Proceeding to CDS without an operational certificate is structurally impossible and blocked by design. The daemon logs `EST_BOOTSTRAP_PENDING`, enters an exponential backoff retry loop (10s–300s) for EST resolution, and continues polling local discovery candidates (DHCP 138/224, Flash, local DNS). CDS lookup is unblocked only after EST `simpleenroll` succeeds.
  * **EST Server Resolution Precedence:**
    1. Admin override: `$EST_SERVER` or `--est-server`.
    2. DNS CAA query: `dig +short CAA <controller_fqdn>`.
    3. Birth CA Issuer fallback: `OpenLAN Demo Birth CA` $\rightarrow$ `qaest.certificates.open-lan.org:8001`; `OpenLAN Birth Issuing CA` $\rightarrow$ `est.certificates.open-lan.org:443`.

---

### Point 5: RFC 7030 / RFC 8951 EST Enrollment (`simpleenroll`)
* **The Operational Flow:** The host EST client uses the immutable factory Birth Certificate to request a signed, short-lived Operational Certificate from the EST server, adhering to RFC 7030 wire encoding as updated by RFC 8951, with mandatory pre-installation cryptographic validation against pinned trust roots.
* **How It Is Achieved:**
  * **CSR Generation & Algorithm Support:** Native Go client (`tools/pki2_client`) generates a PKCS#10 CSR using the factory private key (`/etc/olg/factory/birth.key`) with `CN = <SYS_SERIAL>`. Supports both RSA (2048/4096-bit) and ECDSA (NIST P-256 / secp256r1).
  * **RFC 8951 Wire-Encoding POST:** Performs HTTPS POST to `https://<est_server>/.well-known/est/simpleenroll`:
    - Client mTLS: `--cert /etc/olg/factory/birth.crt --key /etc/olg/factory/birth.key`.
    - Trust Root: `/etc/olg/ca-bundle/insta.pem`.
    - Payload: DER-encoded PKCS#10 CSR represented as Base64 (RFC 4648) with `Content-Type: application/pkcs10` (no PEM armor headers).
    - Transfer Encoding Decoupling: In accordance with RFC 8951, `Content-Transfer-Encoding: base64` is **not** required; payload Base64 encoding is mandatory independently of HTTP headers. Tolerates valid Base64 whitespace.
  * **HTTP Response Handling:**
    - HTTP 200: Decodes Base64 body, parses `application/pkcs7-mime` (certs-only) CMS/PKCS#7 SignedData to extract candidate `operational.pem`.
    - HTTP 202: Parses `Retry-After` header (RFC 7231 / RFC 7030 Section 4.2.3), logs pending state, and re-polls after the delay.
  * **CA Chain Download (`/cacerts`):** Calls `GET /.well-known/est/cacerts` to fetch the intermediate CA certificates (`operational.ca`). Material from `/cacerts` is treated strictly as **candidate intermediate certificates** and appended with `/etc/olg/ca-bundle/openlan.pem`.
  * **Mandatory Pre-Installation Cryptographic Validation (Finding 3 & 8):**
    - Before installing candidate certificates or modifying active state, `pki2_client` evaluates in native Go:
      1. Algorithm-independent keypair match: derives public key from private key via `crypto.Signer.Public()` and compares with candidate certificate `PublicKey` (supporting RSA and ECDSA P-256).
      2. Authoritative pinned root verification: verifies certificate chain against pinned root `/etc/olg/ca-bundle/insta.pem` via Go `x509.Certificate.Verify`, treating `/cacerts` material strictly as candidate intermediates.
      3. Required Extended Key Usage (`clientAuth` present) and Key Usage (`digitalSignature`, `keyEncipherment` if RSA).
      4. Validity window (`notBefore <= now < notAfter`).
      5. Subject CN matching authoritative appliance serial.
    - If ANY pre-installation validation check fails (e.g. invalid signature, untrusted CA from `/cacerts`, missing `clientAuth` EKU, or key mismatch), candidate files are immediately deleted (`rm -f *.tmp`). The defective certificate is **rejected during staging, before installation**. Active certificates remain untouched, services are not restarted, and the error is logged to telemetry (`CANDIDATE_CERT_CRYPTOGRAPHIC_REJECTION`).

---

### Point 6: Multi-Entity Distribution via Docker & VirtIO-FS
* **The Operational Flow:** Newly enrolled certificates are atomically deployed into `/etc/olg/device-certs/` and simultaneously consumed by both the host Docker container (`ucentral-client`) and the guest router VM (`on-demand rtty`) without broken cross-filesystem symlinks or permanent key exposure.
* **How It Is Achieved:**
  * **Host Directory Population (Self-Contained Real Files & Key Isolation):**
    - The permanent master key `/etc/olg/factory/birth.key` remains isolated on `OLG_CERTS` (`ro`) and is never directly mounted to Docker or VyOS.
    - Writes `operational.pem` (mode `0644 root:root`) and `operational.ca` (mode `0644 root:root`).
    - **Model A (Default / Upstream Compatible - Key Reuse):** Preserves upstream key-reuse behavior and is expected to maximize compatibility with deployed OpenLAN EST servers and Cloud Discovery Services; copies `birth.key` into `/etc/olg/device-certs/key.pem` with mode `0600 root:root`.
      - *Process Permissions Verification:* The host file `/etc/olg/device-certs/key.pem` is owned by `root:root` with mode `0600`. The containerized `ucentral-client` executes as root (UID 0), permitting read access to `0600 root:root` files mounted `:ro`. VyOS on-demand `rtty` executes as root (UID 0) within the guest VM, reading files via VirtIO-FS `<readonly/>` root passthrough. If user-namespace remapping (`userns-remap`) or non-root container execution (e.g. UID 1000) is enforced in hardened profiles, permissions must be set to `0640 root:olg` with corresponding GID mapping.
      - *Documented Residual Risk of Model A:* Read-only mounts (`:ro` and `<readonly/>`) protect against host file *modification* or *deletion*, but **do not protect against key extraction**. Any compromised consumer process with authorized read access to `key.pem` (`ucentral-client` or VyOS `rtty`) can read and exfiltrate the permanent factory birth key. If extracted, an attacker could impersonate the device during future EST `simpleenroll` requests.
    - **Model B (Target Security Architecture - Decoupled Operational Key):** Generates a distinct, disposable operational private key (`operational.key`) during EST CSR generation, placed at `/etc/olg/device-certs/key.pem`. Completely eliminates the residual risk of Model A by keeping `birth.key` strictly isolated in `/etc/olg/factory/` where it is never exposed to Docker or VyOS.
    - Sets relative in-directory symlinks: `cert.pem -> operational.pem`, `ca.pem -> operational.ca`.
  * **Docker Consumption:** Generates `/etc/olg/client/config.json` with the discovered cloud URL and certificate paths. Starts `ucentral-client` container, which bind-mounts `/etc/olg/device-certs:/etc/olg/device-certs:ro`.
  * **VyOS VM Consumption:** Because `/etc/olg/device-certs` is exported via VirtIO-FS (`<readonly/>`), VyOS `/etc/rtty` accesses real files within its mount namespace without resolving broken out-of-tree symlinks. On-demand `rtty` reads authoritative credentials from `/etc/rtty/cert.pem` and `/etc/rtty/key.pem`; stale fallback paths must not silently override active operational credentials.

---

### Point 7: Live Cloud Connectivity & State Validation
* **The Operational Flow:** The gateway connects to the cloud controller and remote terminal server; the discovery state machine locks into `ONLINE`.
* **How It Is Achieved:**
  * **uCentral Handshake:** `ucentral-client` connects via WebSocket over mTLS to `wss://<controller>:15002` using `cert.pem` and `key.pem`.
  * **RTTY Credential Readiness:** VyOS verifies accessibility of `/etc/rtty/cert.pem` and `/etc/rtty/key.pem` via VirtIO-FS. When an interactive remote terminal console session is requested on demand by OWGW, `vyos-nats-agent` spawns `rtty`, connecting over mTLS to the cloud console gateway.
  * **Verification:** Discovery daemon monitors NATS subject `status.ucentral.connection` for `{"state": "connected"}` (or queries local health endpoint `/healthz`). Once verified within a 120-second timeout window, state transitions to `ONLINE` and writes `/etc/olg/discovery.state.json`.

---

### Point 8: Background Monitoring & Zero-Downtime Renewal (`simplereenroll`)
* **The Operational Flow:** Certificates are monitored continuously and automatically rotated before expiration without disconnecting active network routing, backed by durable disk sync and dual-consumer live acknowledgment.
* **How It Is Achieved:**
  * **Hourly Polling:** A systemd timer (`olg-pki-monitor.timer`) executes `openssl x509 -checkend 2592000` (evaluates if $< 30$ days remain).
  * **Automated `simplereenroll`:** Contacts EST `/.well-known/est/simplereenroll`. **Crucial:** Authenticates using the **active Operational Certificate**, not the Birth Certificate.
  * **4-Phase Atomic Swap with Directory Fsync & Live Probes:**
    1. **Phase 1 (Staging & Pre-Installation Validation):**
       - Stages candidate certificate to `operational.pem.tmp` and private key to `key.pem.tmp`.
       - **Pre-Installation Validation Invariant (Findings 3 & 8):** Prior to modifying active state or the transaction journal, `pki2_client` cryptographically verifies candidate keypair match via native Go algorithm-independent public-key comparison (supporting RSA 2048/4096 and ECDSA P-256), certificate path validation against pinned root `/etc/olg/ca-bundle/insta.pem` (treating `operational.ca.tmp` strictly as candidate intermediates), validity window, and required `clientAuth` EKU.
       - **Staging Rejection:** If ANY cryptographic check fails (e.g. key mismatch, untrusted CA, missing `clientAuth`), candidate files are **immediately unlinked** (`rm -f *.tmp`). The defective certificate is **rejected during staging, before installation**. Active credentials remain untouched, services are not restarted, and the journal never enters `PREPARED`.
       - Only if validation passes are candidate files committed durably with `fsync()`.
    2. **Phase 2 (Snapshot & PREPARED):** Snapshots current cert to `operational.pem.prev`; writes transaction journal (`PREPARED`); executes `fsync()` on journal.
    3. **Phase 3 (Atomic Installation & Directory Fsync):** Atomically moves `operational.pem.tmp` over `operational.pem`; opens `/etc/olg/device-certs/` directory and executes `fsync()` on the directory to commit metadata to disk. Updates journal to `FILES_INSTALLED`.
    4. **Phase 4 (Live Dual-Consumer Operational Probes & Rollback):**
       - **Probe 1 (Docker uCentral Structured Generation Acknowledgment):** Restarts container (`docker restart ucentral-client`). Rather than fragile free-form string matching in container logs, the orchestrator queries `ucentral-client`'s structured telemetry on NATS subject `status.ucentral.connection` (or local health endpoint `/healthz`), confirming `{"state": "connected", "cert_generation": N+1}` and zero authorization violations within a 15-second probe window.
       - **Probe 2 (VyOS Guest Credential-Readiness Verification):** Because RTTY is an on-demand process rather than a persistent service (`rtty.service`), rotation does **not** require an active RTTY session, systemd service restart, or live RTTY TCP socket verification. The orchestrator executes structured guest credential-readiness verification via QGA (or agent-local check):
         1. Confirms guest can access the read-only VirtIO-FS mount at `/etc/rtty/`.
         2. Confirms `/etc/rtty/cert.pem` contains the generation $N+1$ leaf certificate (matching staged leaf SHA-256 fingerprint).
         3. Confirms `/etc/rtty/key.pem` is readable by UID 0 (`root` passthrough).
         4. Confirms algorithm-neutral public key correspondence between `/etc/rtty/cert.pem` and `/etc/rtty/key.pem`.
         5. Reports successful guest credential readiness to the lifecycle manager.
       - **Active RTTY Session Behavior:** Pre-existing RTTY sessions established prior to rotation continue uninterrupted using their existing TLS socket until closed naturally. Newly spawned on-demand RTTY sessions launched after Phase 3 automatically consume generation $N+1$ credentials from `/etc/rtty/`, validated by OWGW on connect. Zero dataplane interruption and no VyOS VM reboot is required.
       - **Operational Rollback Trigger:** Because cryptographic defects are rejected in Phase 1, Phase 4 probes verify **live operational cloud handshakes** on uCentral and **guest credential readiness** on VyOS. If Probe 1 fails due to controller-side authorization rejection or revocation, or Probe 2 fails due to guest credential unreachability, the orchestrator rolls back to `.prev` snapshots, executes directory `fsync()`, restarts consumers, and transitions journal to `ROLLBACK_COMPLETED`.
    5. **Phase 5 (Commit Transition):** Once **both** Probe 1 (live uCentral activation) and Probe 2 (guest credential readiness) succeed, the journal transitions to `COMMITTED`, unlinks `.prev` snapshots, and executes `fsync()` on directory buffers. The lifecycle manager does **not** block rotation waiting for an on-demand RTTY session that may not exist.
  * **Decoupled Outage Handling & Crash Recovery:**
    - Temporary WAN or controller reachability failure does not trigger a rollback of valid certificates.
    - Cold-boot crash recovery restores `.prev` snapshots if power is lost prior to commit.

---

### Point 9: Full ISO Upgrades & Factory Reset Retention
* **The Operational Flow:** The appliance survives both software factory resets and complete destructive OS re-flashing from a new Ubuntu ISO, recovering its cloud connection with zero manual touch while preserving factory credentials and reserved storage space.
* **How It Is Achieved:**
  * **During ISO Upgrade (Re-flash & Preservation Contract):**
    - The Ubuntu autoinstall runner executes `early-commands` prior to storage configuration.
    - **Accurate Label Enumeration:** An early-command Python script runs `blkid -o device -t LABEL=OLG_CERTS` to enumerate all matching block devices without suppressing errors with `|| true`.
    - **Duplicate Identity Check:** If multiple devices report label `OLG_CERTS`, the installer aborts immediately (`DUPLICATE_FACTORY_IDENTITY_VOLUMES`).
    - **Strict Preservation Mode (Canonical Three-Partition Layout Only):** When exactly one matching `certs_dev` is found:
      - The script resolves its parent block device via `lsblk -no PKNAME "$CERTS_DEV"` and maps it to its canonical `/dev/disk/by-id/` hardware path (avoiding arbitrary `head -n1` defaults).
      - **Canonical Partition Layout Verification:** Inspects parent disk layout via read-only `lsblk -J` inspection (retrieving partitions from the target disk's `children` array). Confirms exact order and identities: Partition 1 (ESP, FAT32/vfat, GPT GUID `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`, 512MB), Partition 2 (Ubuntu RootFS, ext4, GPT GUID `0fc63daf-8483-4772-8e79-3d69d8477de4`, $\ge 48$ GB), and Partition 3 (`OLG_CERTS`, ext4, label `OLG_CERTS`, GPT GUID `0fc63daf-8483-4772-8e79-3d69d8477de4`, 32MB). Confirms `OLG_CERTS` belongs to the verified target disk at Partition 3. If any partition is missing, reordered, mismatched in filesystem type/size, corrupted, or ambiguous, the installer halts immediately (`sys.exit(1)`) before Curtin executes (`NONCANONICAL_PARTITION_LAYOUT_HALT`). No automatic resizing or legacy migration is performed.
      - Mounts the partition read-only, verifies cryptographic keypair match (`birth.crt` and `birth.key`) using algorithm-neutral public key comparison, and validates the authenticated factory manifest if present.
      - **Strict Fail-Closed Invariant:** If parent disk resolution, stable by-id mapping, canonical layout validation, or credential verification fails, the installer **halts immediately (`sys.exit(1)`)**. It **never falls back to a fresh installation** when an identity partition is present, preventing accidental key erasure.
      - Injects the Curtin **preservation storage layout** (`curtin-storage-preserve.yaml`) directly into `/autoinstall.yaml`.
      - Preservation reinstallation does not require separate fresh-install intent, as presence and validity of the factory credential partition establishes device provenance.
    - **Fresh Bare-Metal Installation Mode (Blank Disks Only):**
      - Evaluated only when zero `OLG_CERTS` partitions exist.
      - **Absence of `OLG_CERTS` is not authorization to format.**
      - **Controlled Manufacturing Authorization Contract:** Destructive fresh installation is permitted **only** when:
        1. The factory authorization profile is accessible in the live Subiquity installer environment before `early-commands` (e.g. at `/run/autoinstall/hardware-profile.json` or `/etc/olg/hardware-profile.json` via boot media or initramfs).
        2. Both Curtin storage templates (`curtin-storage-fresh.yaml` and `curtin-storage-preserve.yaml`) are available in the live installer environment before `early-commands` execute (e.g. in `/run/autoinstall/storage/` or `/opt/olg/installer/`).
        3. The profile specifies the target disk by stable hardware path (`storage.primary_disk_by_id`).
        4. A separate explicit fresh-install intent (`storage.factory_install_authorized: true`) is present in the profile. Specifying `primary_disk_by_id` alone does not authorize erasure.
        5. Fail-closed read-only preflight inspection (`wipefs -n`, `lsblk -n -o TYPE`, `blkid`, mount checks) confirms the target disk is certified blank (zero partition tables, filesystem superblocks, RAID, or LVM metadata). Any command execution failure or unexpected exit code causes an immediate abort.
      - **Zero Fallback Capacity Inspection:** The installer queries raw capacity via `blockdev --getsize64`. If detection fails, parses incorrectly, or indicates capacity below 64 GB minimum, the installer aborts immediately. Falling back to an assumed default root size is strictly prohibited. Confirms layout fits the drive safely before writing configuration.
      - If existing partitions or unrecognized data signatures are detected without authorization, or if live installer inputs are missing, the installer **halts immediately (`sys.exit(1)`)**.
    - **Subiquity Storage Reload & Execution:**
      - Upon completion of `early-commands`, Subiquity automatically re-reads `/autoinstall.yaml` and executes Curtin.
      - **3-Partition Geometry & Reserved Unallocated Space:** In fresh installation, Curtin creates Partition 1 (ESP, 512MB), Partition 2 (Ubuntu RootFS, explicitly sized at 64GB; never `size: -1`), and Partition 3 (`OLG_CERTS`, 32MB). The remaining disk capacity (~63.5GB on a 128GB SSD) is left unpartitioned and reserved for future application persistent data.
      - In preservation mode, Curtin marks `disk-target`, `part-certs`, and existing partition slices with `preserve: true`.
      - Curtin formats **only** the ESP partition (`part-esp`, FAT32) and the root partition (`part-root`, ext4).
      - Curtin **leaves `OLG_CERTS` completely unformatted and intact**, preserving the permanent factory birth key, certificate, and manifest.
      - Existing canonical partition boundaries and previously unallocated space are preserved untouched.
      - When the fresh OS boots, `/etc/fstab` mounts `LABEL=OLG_CERTS` to `/etc/olg/factory/`.
      - `startup_node.sh` sees the preserved `birth.crt` + `birth.key`, detects that the OS rootfs is fresh (missing operational certs), triggers an initial EST `simpleenroll`, and rejoins the cloud automatically.
  * **During Factory Reset (`reset_appliance.sh`):**
    - The script purges `/etc/olg/device-certs/` and `/etc/olg/client/`, but leaves `/etc/olg/factory/` untouched.
    - On reboot, the orchestrator auto-re-enrolls via EST and restores the operational state from scratch.

---

## 3. End-to-End Verification & Acceptance Test Suite

The following 24 test specifications define the formal validation criteria for the OLG PKI 2.0 subsystem.

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   PKI 2.0 ACCEPTANCE TEST MATRIX (24 SCENARIOS)                       │
├────────┬───────────────────────────────────────────┬────────┬──────────────────────────────────────────┤
│ ID     │ Scenario Title                            │ ID     │ Scenario Title                           │
├────────┼───────────────────────────────────────────┼────────┼──────────────────────────────────────────┤
│ TC-01  │ Fresh Installation on Blank Disk          │ TC-13  │ EST HTTP 202 Pending Issuance            │
│ TC-02  │ ISO Reinstall with Identity Retention     │ TC-14  │ Candidate Staging Rejection & Retries    │
│ TC-03  │ Non-Blank / Unauthorized Disk Halt        │ TC-15  │ Docker Credential Accessibility          │
│ TC-04  │ Duplicate Identity / Mismatched Disk Halt │ TC-16  │ VyOS VirtIO-FS Credential Accessibility  │
│ TC-05  │ Reused Factory Key Rejection              │ TC-17  │ Operational Certificate Renewal Flow     │
│ TC-06  │ Birth Cert / Private Key Mismatch         │ TC-18  │ Power Loss During Credential Rotation    │
│ TC-07  │ Tampered Certificate / Invalid Chain      │ TC-19  │ Consumer Activation Failure & Rollback   │
│ TC-08  │ Initial EST Enrollment Bootstrap          │ TC-20  │ Temporary WAN Outage During Renewal      │
│ TC-09  │ CDS-Only First Boot Onboarding            │ TC-21  │ NATS Subscriber Restart & State Replay   │
│ TC-10  │ DHCP Option 138 IP-Based Discovery        │ TC-22  │ WAN DHCP Lease Renewal & Expiry Flap     │
│ TC-11  │ DHCP Option 224 FQDN Discovery            │ TC-23  │ Software Factory Reset Retention         │
│ TC-12  │ TLS Server Identity Mismatch Rejection    │ TC-24  │ QA/Demo vs. Production Trust Isolation   │
└────────┴───────────────────────────────────────────┴────────┴──────────────────────────────────────────┘
```

---

### TC-01: Fresh Installation on a Blank Disk (with Fail-Closed Storage Preflight)
* **Scenario:** Bare-metal installation on a certified blank, unpartitioned NVMe/SATA SSD from the OLG Ubuntu ISO (Scenarios 1, 2, 8).
* **Preconditions:** Unpartitioned target disk confirmed blank via read-only inspection; factory authorization profile accessible in live installer environment (`/run/autoinstall/hardware-profile.json` or `/etc/olg/hardware-profile.json`) specifying `storage.primary_disk_by_id` AND explicit fresh-install intent `storage.factory_install_authorized: true`; Curtin storage templates available in live installer before `early-commands`.
* **Expected Behavior:**
  - Installer runs `blkid -o device -t LABEL=OLG_CERTS` and verifies zero identity partitions exist.
  - Validates explicit factory install authorization and separate fresh-install intent (`factory_install_authorized: true`) from the live hardware profile.
  - Executes non-destructive preflight probes with strict fail-closed exit-code handling:
    - `wipefs -n`: exit code 0 with empty stdout confirms zero signatures.
    - `lsblk -n -o TYPE`: confirms zero partition slices (`part`).
    - `blkid`: exit code 2 confirms no filesystem/RAID/LVM signatures.
    - `lsblk -n -o MOUNTPOINT`: confirms no active mountpoints.
    - `lsblk -d -n -o RM,RO`: confirms disk is fixed (not removable USB) and writable.
  - Queries disk capacity via `blockdev --getsize64` with **zero fallback policy**: if probe fails or capacity is below 64 GB, installer halts immediately.
  - Sizing policy calculates root partition size (50% capacity, min 48GB, max 96GB; e.g. 64GB on 128GB drive) and confirms layout fits safely within disk capacity.
  - Curtin creates exactly three partitions: ESP (512MB), Ubuntu RootFS (64GB, ext4), and persistent `OLG_CERTS` (32MB, ext4).
  - The remaining disk capacity (~63.5GB on 128GB SSD) is left unallocated and reserved for future application persistent data; no fourth partition or filesystem is created.
  - Formats `OLG_CERTS`, writes `/etc/fstab` mount entry, and completes installation.
* **Failure Handling:**
  - If `wipefs` returns non-zero error: installer aborts immediately (`STORAGE_PREFLIGHT_INSPECTION_FAILED`).
  - If `lsblk` probe returns non-zero error: installer aborts immediately (`STORAGE_PREFLIGHT_INSPECTION_FAILED`).
  - If `blkid` returns unexpected exit code (not 0 or 2): installer aborts immediately (`STORAGE_PREFLIGHT_INSPECTION_FAILED`).
  - If live profile or Curtin storage templates are missing from live installer: installer aborts immediately (`LIVE_INSTALLER_INPUTS_MISSING`).
  - If target disk is blank and `primary_disk_by_id` is set but `factory_install_authorized` intent is missing/false: installer aborts immediately (`MISSING_FRESH_INSTALL_INTENT`).
  - If disk-size detection fails, returns unparseable output, capacity is below 64 GB, or calculated geometry exceeds capacity: installer aborts immediately.
* **Acceptance Criteria:** `blkid -o device -t LABEL=OLG_CERTS` returns exit code 0; exactly three partitions exist; remaining disk capacity remains unpartitioned; `OLG_CERTS` is mounted read-only at `/etc/olg/factory` on first boot.

### TC-02: ISO Reinstallation with Factory Identity Retention
* **Scenario:** Re-imaging an existing appliance using a fresh Ubuntu ISO release (Scenarios 6, 9, 10).
* **Preconditions:** Appliance has exactly one initialized `OLG_CERTS` partition on primary disk (`/dev/disk/by-id/nvme-*` or `ata-*`) adhering to the canonical three-partition layout, containing valid `birth.key` and `birth.crt` (and authenticated manifest).
* **Expected Behavior:**
  - Subiquity autoinstall runner executes `early-commands` and enumerates `OLG_CERTS` partitions via `blkid -o device -t LABEL=OLG_CERTS` (detecting exactly 1 match).
  - Resolves parent block device of `OLG_CERTS` via `lsblk -no PKNAME` and maps it to its stable canonical `/dev/disk/by-id/` path.
  - **Canonical Layout Verification:** Inspects parent disk layout via read-only `lsblk -J` inspection (retrieving partitions from the target disk's `children` array). Confirms:
    1. Exactly three partitions exist in sequential order `[1, 2, 3]`.
    2. Partition 1 (ESP): `partn == 1`, filesystem `vfat`/`fat32`, GPT type GUID `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`, expected size ~512 MB.
    3. Partition 2 (RootFS): `partn == 2`, filesystem `ext4`, GPT type GUID `0fc63daf-8483-4772-8e79-3d69d8477de4`, expected size $\ge 48$ GB.
    4. Partition 3 (`OLG_CERTS`): `partn == 3`, filesystem `ext4`, label `OLG_CERTS`, GPT type GUID `0fc63daf-8483-4772-8e79-3d69d8477de4`, expected size ~32 MB.
    5. Confirms the enumerated `OLG_CERTS` volume belongs to Partition 3 of the verified target disk.
  - If any partition is missing, reordered, mismatched in filesystem type, unexpected in size, corrupted, or ambiguous, early-commands aborts immediately (`sys.exit(1)`) with `NONCANONICAL_PARTITION_LAYOUT_HALT`. No automatic resizing, moving, or arbitrary legacy migration is performed.
  - Mounts partition read-only, verifies cryptographic keypair public-key correspondence between `birth.crt` and `birth.key` (using algorithm-neutral verification), and validates manifest signature if present.
  - Injects Curtin preservation layout (`curtin-storage-preserve.yaml`) referencing existing partitions (`number: 1`, `number: 2`, `number: 3`) into `/autoinstall.yaml`; Subiquity reloads configuration.
  - Curtin config sets `path: <TARGET_DISK>` and `preserve: true` on disk partition table, `part-certs`, and `format-certs`.
  - Curtin formats only ESP (`part-esp`, FAT32) and RootFS (`part-root`, ext4); leaves `OLG_CERTS` completely unformatted and intact (`preserve: true`).
  - Previously unallocated reserved disk space remains completely untouched.
  - Preservation reinstallation does **not** require separate fresh-install authorization intent (`factory_install_authorized: true`), as existing factory identity on canonical layout establishes device provenance.
  - Fresh OS boots, mounts preserved `OLG_CERTS` via `/etc/fstab`, and triggers initial EST enrollment automatically.
* **Failure Handling:** If partition preservation check fails, parent disk resolution fails, disk layout is non-canonical or reordered, partition sizes/types mismatch, or credential verification fails, the installer halts immediately before modifying partition tables. It never falls back to fresh installation.
* **Acceptance Criteria:** Existing `birth.key` and `birth.crt` SHA-256 hashes on the newly installed OS exactly match pre-install hashes; existing canonical partition boundaries and reserved unallocated space are preserved intact.

### TC-03: Non-Blank Disk Without Identity, Missing Authorization, or Inspection Failure Halt
* **Scenario:** Installation attempt on a disk lacking `OLG_CERTS` that contains existing partitions or data, lacks factory authorization or explicit fresh-install intent, or encounters disk inspection errors (Scenarios 3, 4, 7).
* **Preconditions:** Target disk contains an existing Ubuntu installation, customer data, an unknown operating system, or a damaged factory partition without recognizable `OLG_CERTS` label; OR target disk is blank but lacks live installer profile, lacks explicit fresh-install intent (`factory_install_authorized: true`), or Curtin templates are missing; OR disk inspection probe fails.
* **Expected Behavior:**
  - The early-command script runs `blkid -o device -t LABEL=OLG_CERTS` and detects zero matching identity partitions.
  - Enforces the security invariant: *Absence of `OLG_CERTS` is never permission to erase a disk.*
  - **Live Installer Profile & Template Check:** If live installer profile or Curtin storage templates are missing before `early-commands`, installer halts immediately with `LIVE_INSTALLER_INPUTS_MISSING`.
  - **Explicit Intent Check:** If profile is present with `storage.primary_disk_by_id` but lacks `storage.factory_install_authorized: true`, installer halts immediately with `MISSING_FRESH_INSTALL_INTENT`. Identifying a disk path alone does not authorize erasure.
  - **Non-Blank Disk Check:** If authorization and intent are present, executes read-only inspection probes (`wipefs -n`, `lsblk -n -o TYPE`, `blkid`). Upon detecting any existing partition slice, filesystem superblock, RAID, or LVM metadata, the installer aborts immediately with non-zero exit code (`sys.exit(1)`) and logs `NON_BLANK_DISK_UNAUTHORIZED_FRESH_INSTALL`.
  - **Probe Error Check:** If multi-disk appliance presents ambiguous fixed drives without profile binding, or if disk probe encounters I/O errors (`wipefs`, `lsblk`, or `blkid` non-zero probe failures), the installer aborts immediately with `STORAGE_PREFLIGHT_INSPECTION_FAILED`. Probe failures are never treated as proof of a blank disk.
  - Refuses to run Curtin or write to disk without explicit manual decommissioning.
* **Failure Handling:** System halts closed before Curtin executes; block devices and filesystems remain completely untouched.
* **Acceptance Criteria:** Existing partition tables, filesystems, and data on all attached disks remain completely unaltered; zero partitions wiped or formatted.

### TC-04: Duplicate Identity Partition, Corrupted Credential, or Non-Canonical Layout Halt
* **Scenario:** Multiple block devices report filesystem label `OLG_CERTS`, factory credentials fail integrity verification, or partition layout is non-canonical, reordered, or mismatched (Scenario 5).
* **Preconditions:** Multiple partitions or drives claim `OLG_CERTS` (`len(certs_devs) > 1`), or single `OLG_CERTS` partition contains mismatched `birth.crt` and `birth.key`, or runtime cold boot discovers missing `OLG_CERTS`, or partition order, GPT GUID, filesystem type, or boundary size deviates from the canonical layout.
* **Expected Behavior:**
  - **Installer Duplicate Label Detection:** The early-command script enumerates devices via `blkid -o device -t LABEL=OLG_CERTS`. Detecting multiple matches, it logs `DUPLICATE_FACTORY_IDENTITY_VOLUMES` and immediately halts (`sys.exit(1)`). It refuses to guess between competing identity volumes.
  - **Installer Corrupted Credential Detection:** If exactly one `OLG_CERTS` partition is found but read-only preflight verification fails (missing keys, corrupted filesystem, or public-key mismatch between `birth.crt` and `birth.key`), the installer logs `CORRUPTED_IDENTITY_PRESERVATION_HALT` and halts (`sys.exit(1)`). It **never falls back to fresh installation**.
  - **Installer Non-Canonical / Reordered Layout Detection:** If `OLG_CERTS` is present on a disk with unexpected partition count ($\ne 3$), reordered partitions (e.g. `OLG_CERTS` at partition 1 or 2), wrong filesystem type, non-standard GPT partition type GUID, unexpected size boundaries (e.g. ESP $\ne 512$ MB, `OLG_CERTS` $\ne 32$ MB), or if `OLG_CERTS` does not resolve to Partition 3 of the target disk, the installer halts immediately with `NONCANONICAL_PARTITION_LAYOUT_HALT`.
  - **Runtime Missing Partition Handling:** If an installed system boots without an accessible `OLG_CERTS` partition, `startup_node.sh` fails to mount `/etc/olg/factory`, logs `FACTORY_IDENTITY_MISSING`, and halts network onboarding before launching cloud services.
* **Failure Handling:** Installer halts fail-closed before Curtin executes; runtime startup halts before launching Docker/VyOS cloud services.
* **Acceptance Criteria:** Zero write operations performed during installer halt; runtime orchestrator reports failure status; `ucentral-client` container is not launched with missing or corrupted credentials.

### TC-05: Reused Factory Private Key Rejection
* **Scenario:** Manufacturing audit detects an identical private key deployed across multiple appliances.
* **Preconditions:** Two test appliances configured with identical `birth.key` files.
* **Expected Behavior:** Manufacturing commissioning script or EST server rejects enrollment due to duplicate key registration.
* **Failure Handling:** Factory provisioning tool aborts appliance release.
* **Acceptance Criteria:** Appliance fails factory quality gate; error flagged in manufacturing log.

### TC-06: Birth Certificate and Private Key Mismatch (RSA & ECDSA P-256) & Untrusted DMI
* **Scenario:** A corrupted or mismatched `birth.crt` is paired with an unrelated `birth.key`, or DMI reports a blacklisted generic placeholder string ("Default string", "To be filled by O.E.M.").
* **Preconditions:** `birth.crt` public key differs from `birth.key` derived public key (tested for both RSA 2048/4096 and ECDSA P-256 keypairs), or chassis DMI contains generic placeholder.
* **Expected Behavior:** `startup_node.sh` cryptographic audit in native Go derives public key via `crypto.Signer.Public()`, compares with certificate `PublicKey`, and detects inequality across RSA or ECDSA keys without relying on RSA modulus matching. Falls back to signed Factory Identity Manifest (`/etc/olg/factory/manifest.json`); halts startup if identity cannot be cryptographically verified; logs `IDENTITY_VERIFICATION_FAILED`.
* **Failure Handling:** Halts before attempting EST connection.
* **Acceptance Criteria:** Process exits with non-zero status; zero network traffic sent to EST server for both RSA and ECDSA keypair mismatches.

### TC-07: Tampered Certificate, Unauthorized Intermediate CA & Trust Isolation
* **Scenario:** The birth certificate was signed by an untrusted CA, an EST server supplies an unauthorized intermediate CA through `/cacerts`, or a production certificate is presented under an unauthorized QA trust profile.
* **Preconditions:** Injected certificate has untrusted signature, or `/cacerts` returns an unauthorized root/intermediate CA.
* **Expected Behavior:** Native Go verification engine validates certificate chain strictly against pinned root trust anchors in `/etc/olg/ca-bundle/insta.pem` (or `openlan.pem`). Material from `/cacerts` is evaluated strictly as candidate intermediates; unauthorized CAs delivered over `/cacerts` are rejected. Production cert presented against QA trust profile is rejected. Startup halts and logs `CERTIFICATE_CHAIN_UNTRUSTED`.
* **Failure Handling:** `startup_node.sh` / `pki2_client` aborts and rejects candidate credentials.
* **Acceptance Criteria:** System enters safe emergency state; untrusted CA material from EST `/cacerts` is never installed into trusted root store; EST enrollment is refused.

### TC-08: Initial EST Enrollment Bootstrap & RFC 8951 Wire-Encoding Verification
* **Scenario:** Clean first boot with valid birth certificate; connects to official EST server, verifying RFC 8951 wire format.
* **Preconditions:** VyOS WAN has Internet egress; EST server reachable.
* **Expected Behavior:** Host EST client executes `simpleenroll` over mTLS using `birth.crt`:
  - Request body sends DER PKCS#10 CSR encoded in Base64 (RFC 4648) with `Content-Type: application/pkcs10` (no PEM armor headers).
  - Operates correctly whether `Content-Transfer-Encoding: base64` header is present or absent (RFC 8951).
  - Parses HTTP 200 `application/pkcs7-mime; smime-type=certs-only` response body; decodes Base64; extracts `operational.pem`.
  - Calls `/cacerts` to retrieve intermediate bundle; verifies path back to pinned root; populates `/etc/olg/device-certs/`.
* **Failure Handling:** Exponential backoff (2s–60s) if server is temporarily busy. Rejects malformed Base64 or invalid CMS/PKCS#7 payloads.
* **Acceptance Criteria:** Valid `operational.pem` and `operational.ca` created; certificate Subject CN matches `birth.crt` CN; enrollment succeeds with or without legacy transfer-encoding headers.

### TC-09: CDS-Only First Boot Onboarding
* **Scenario:** Network environment provides upstream Internet via DHCP, but provides no Option 138/224 or local DNS.
* **Preconditions:** Standard Internet DHCP; zero controller DHCP options.
* **Expected Behavior:** Discovery daemon detects no local controller; executes initial EST `simpleenroll` against default OpenLAN EST server; acquires operational cert; connects to `https://discovery.open-lan.org/v1/devices/{serial}` over mTLS; retrieves assigned controller endpoint; launches uCentral.
* **Failure Handling:** Enters `ORPHAN` state after 4 hours if CDS endpoint is unreachable.
* **Acceptance Criteria:** Successful end-to-end bootstrap with zero local controller configuration.

### TC-10: DHCP Option 138 IP-Based Discovery (Strict TLS Only)
* **Scenario:** Upstream DHCP server advertises CAPWAP Option 138 with raw IPv4 address (e.g. `198.51.100.10:15002`).
* **Preconditions:** DHCP lease on VyOS WAN contains Option 138.
* **Expected Behavior:** VyOS relays Option 138 to NATS `discovery_state`; host discovery daemon evaluates IP; attempts strict TLS handshake verifying IP against server certificate `iPAddress` SAN. If certificate has FQDN-only SAN, connection is refused.
* **Failure Handling:** Rejects connections lacking a matching `iPAddress` SAN (no bypass supported).
* **Acceptance Criteria:** Strict IP-SAN validation enforced with no bypass toggle.

### TC-11: DHCP Option 224 FQDN Discovery
* **Scenario:** Upstream DHCP server advertises Private Option 224 with enterprise FQDN (e.g. `controller.corp.net:15002`).
* **Preconditions:** DHCP lease contains Option 224.
* **Expected Behavior:** VyOS relays Option 224 to NATS; discovery daemon executes DNS CAA lookup on `controller.corp.net`; discovers enterprise EST server; executes `simpleenroll`; points `ucentral-client` to controller.
* **Failure Handling:** Falls back to default OpenLAN EST server if CAA lookup fails.
* **Acceptance Criteria:** `ucentral-client` connects to enterprise controller with FQDN-specific certificate.

### TC-12: TLS Server Identity Mismatch Rejection
* **Scenario:** Rogue controller presents a certificate whose CN/SAN does not match the discovered FQDN.
* **Preconditions:** Controller hostname `controller.example.com` presents certificate for `evil.com`.
* **Expected Behavior:** TLS client in `ucentral-client` detects hostname mismatch; terminates TLS connection immediately; logs `TLS_HOSTNAME_MISMATCH`.
* **Failure Handling:** Discovery state transitions to `DISCOVER` and blacklists candidate endpoint.
* **Acceptance Criteria:** No WebSocket frame or credentials transmitted over invalid TLS session.

### TC-13: EST HTTP 202 Pending Issuance
* **Scenario:** EST server cannot issue certificate immediately and returns HTTP 202 (Accepted) with `Retry-After: 60`.
* **Preconditions:** Mock EST server configured to return HTTP 202 on initial `simpleenroll`.
* **Expected Behavior:** `pki2_client` parses HTTP 202 status and `Retry-After: 60` header; logs `EST_ISSUANCE_PENDING`; sleeps for 60 seconds; re-polls endpoint; retrieves certificate on subsequent poll.
* **Failure Handling:** Fails after 5 consecutive pending intervals if issuance never completes.
* **Acceptance Criteria:** Successful enrollment without crashing or treating HTTP 202 as a hard failure.

### TC-14: Candidate Staging Cryptographic Validation Failure (RSA/ECDSA, EKU & Trust Anchor)
* **Scenario:** Mock EST server returns a candidate operational certificate with an invalid signature, missing `clientAuth` EKU, expired validity window, mismatched RSA or ECDSA private key, or unauthorized CA delivered via `/cacerts`.
* **Preconditions:** Appliance requests enrollment or re-enrollment; EST endpoint returns defective certificate payload.
* **Expected Behavior:** During Phase 1 (Staging), `pki2_client` evaluates algorithm-independent keypair match via `crypto.Signer.Public()`, path validation against pinned root `/etc/olg/ca-bundle/insta.pem`, validity window, and required EKU (`clientAuth`). Validation fails *prior to installation*. The lifecycle manager unlinks candidate files (`rm -f *.tmp`); the transaction journal never enters `PREPARED` or `FILES_INSTALLED`; existing active operational credentials remain completely untouched; consumer services (`ucentral-client`, `rtty`) are NOT restarted; logs `CANDIDATE_CERT_CRYPTOGRAPHIC_REJECTION`; enters exponential backoff retry.
* **Failure Handling:** Defective certificate is caught and rejected during staging; zero modification of runtime certificates.
* **Acceptance Criteria:** Defective certificate is NEVER installed into `/etc/olg/device-certs/`; active cloud session is unaffected; system fails closed.

### TC-15: Docker Credential Accessibility, Process Permissions & Isolation
* **Scenario:** Verify containerized `ucentral-client` reads mounted credentials without namespace or permission errors, while unable to access factory birth storage, and verify process permission enforcement.
* **Preconditions:** Operational credentials provisioned in `/etc/olg/device-certs/` (with `key.pem` mode `0600 root:root`); factory credentials in `/etc/olg/factory/` (mode `0700 root:root`).
* **Expected Behavior:** Docker launches `ucentral-client` running as UID 0 (`root`) with `/etc/olg/device-certs:/etc/olg/device-certs:ro`; client successfully reads `cert.pem`, `key.pem` (`0600`), and `ca.pem`. The container filesystem has no mount or path to `/etc/olg/factory/`. Under Model A, residual extraction risk is noted (container read access permits reading the birth key).
* **Failure Handling:** Container logs permission denied if mode/UID mapping is incorrect.
* **Acceptance Criteria:** `docker logs ucentral-client` confirms TLS credentials loaded successfully; container cannot modify or delete `key.pem`.

### TC-16: VyOS VirtIO-FS Credential Accessibility, Permissions & Isolation
* **Scenario:** Verify VyOS guest accesses operational certificates via VirtIO-FS in read-only mode for on-demand RTTY, with root (UID 0) execution and zero path to factory birth storage.
* **Preconditions:** Libvirt domain active with `device_certs` VirtIO-FS mount (`<readonly/>`); on-demand `rtty` executed as UID 0 (`root`) within guest.
* **Expected Behavior:** Inside VyOS, `/etc/rtty` symlinked to `/etc/olg/device-certs` provides readable access to `cert.pem` and `key.pem` (`0600 root:root` mapped via root passthrough). Attempts to write to `/etc/rtty/key.pem` inside VyOS return Read-Only Filesystem error. On-demand RTTY reads authoritative credentials from `/etc/rtty/`; fallback paths cannot override them.
* **Failure Handling:** QGA probe alerts if `/etc/rtty/cert.pem` or `key.pem` is unreadable or writable.
* **Acceptance Criteria:** `virsh qemu-agent-command vyos-router '{"execute":"guest-file-open", "arguments":{"path":"/etc/rtty/cert.pem","mode":"r"}}'` succeeds; guest cannot write to directory.

### TC-17: Operational Certificate Renewal Flow
* **Scenario:** System clock approaches operational certificate expiration window ($< 30$ days remaining).
* **Preconditions:** Active operational certificate expiring within 30 days.
* **Expected Behavior:** Hourly timer triggers `pki2_client reenroll`; client sends `simplereenroll` authenticated with current operational cert; stages candidate files; verifies key match; atomically installs new cert; restarts uCentral; confirms connection.
* **Failure Handling:** Retries hourly if renewal fails on first attempt.
* **Acceptance Criteria:** Operational certificate validity extended; zero interruption to VyOS dataplane routing.

### TC-18: Power Loss During Credential Rotation
* **Scenario:** Sudden power cut occurs exactly after `.tmp` files are installed but before verification probe commits.
* **Preconditions:** Journal in state `FILES_INSTALLED` with `.prev` snapshot present.
* **Expected Behavior:** On reboot, `startup_node.sh` journal recovery detects non-committed state; restores `.prev` snapshot files; reconciles state to baseline generation; restarts services cleanly.
* **Failure Handling:** Enforces fail-safe rollback.
* **Acceptance Criteria:** Journal recovers to `COMMITTED` at previous generation; system establishes cloud connection.

### TC-19: Operational Certificate Renewal Under On-Demand RTTY & Structured Dual Verification
* **Scenario:** Automated operational certificate rotation succeeds while RTTY is idle, verifying uCentral live activation, guest credential readiness, rotation commit without active RTTY sessions, subsequent on-demand session adoption, credential precedence enforcement, and pre-existing session non-interruption.
* **Preconditions:** Active operational certificate expiring within 30 days; candidate certificate passes Phase 1 cryptographic staging checks (valid signature, valid `clientAuth` EKU, matching public key, matching serial CN); candidate files installed atomically to active targets in Phase 3 (`operational.pem`, `key.pem`).
* **Expected Behavior:**
  - **Rotation When No RTTY Session Exists:**
    - The lifecycle manager installs generation $N+1$ into `/etc/olg/device-certs/` and updates journal to `FILES_INSTALLED`.
    - **Probe 1 (Docker uCentral Activation):** Restarts container (`docker restart ucentral-client`); queries structured telemetry on NATS subject `status.ucentral.connection` (or `/healthz`); confirms `{"state": "connected", "cert_generation": N+1}` and zero authorization violations.
    - **Probe 2 (VyOS Guest Credential-Readiness Verification):** Signals guest via QGA to verify credential readiness:
      1. Confirms `/etc/rtty/` VirtIO-FS mount is accessible.
      2. Confirms `/etc/rtty/cert.pem` contains the generation $N+1$ leaf certificate (matching staged SHA-256 fingerprint).
      3. Confirms `/etc/rtty/key.pem` is readable by UID 0.
      4. Confirms algorithm-neutral keypair correspondence between `/etc/rtty/cert.pem` and `/etc/rtty/key.pem`.
    - **Commit Without Active RTTY Sessions:** Once Probe 1 (uCentral activation) and Probe 2 (guest credential readiness) succeed, the journal transitions directly to `COMMITTED`, unlinks `.prev` snapshots, and fsyncs directory buffers. **Rotation commits without requiring or creating an active RTTY session.**
  - **Subsequent On-Demand RTTY Action:**
    - After rotation commits, OWGW initiates an on-demand remote terminal console session.
    - `vyos-nats-agent` spawns `rtty`, which consumes the new generation $N+1$ credentials directly from authoritative paths `/etc/rtty/cert.pem` and `/etc/rtty/key.pem`.
    - Session successfully connects over mTLS to OWGW.
  - **Authoritative Credential Precedence Enforcement:**
    - If legacy fallback credentials exist in `/etc/olg/secrets/` or `/etc/olg/client/`, the RTTY runner adheres to authoritative precedence: `/etc/rtty/` credentials take precedence, preventing stale fallback certificates from overriding active operational credentials.
    - If `/etc/rtty/` credentials are invalid, corrupted, or missing, on-demand session startup fails closed safely rather than silently adopting stale credentials.
  - **Pre-Existing RTTY Session Non-Interruption:**
    - If an active RTTY session is open when rotation occurs, the established terminal session is **not forcibly interrupted or killed**; it completes naturally using its existing TLS socket.
  - **Activation Failure & Rollback:**
    - If `ucentral-client` fails live mTLS handshake (e.g. controller-side revocation/CRL or account de-authorization), or if VyOS guest credential verification fails (e.g. mount unreadable or keypair mismatch), the orchestrator triggers immediate rollback: restores `.prev` operational credentials, executes directory `fsync()`, restarts consumers, and transitions journal to `ROLLBACK_COMPLETED`.
* **Failure Handling:** Logs operational activation failures to NATS telemetry. Transient network unreachability does not trigger rollback.
* **Acceptance Criteria:** Rotation commits cleanly with zero active RTTY sessions; guest credential readiness is verified; subsequent RTTY sessions adopt generation $N+1$; pre-existing RTTY sessions continue uninterrupted; operational rollback restores previous generation if activation fails.

### TC-20: Temporary WAN Outage During Renewal
* **Scenario:** Re-enrollment succeeds in fetching a valid certificate, but upstream WAN link drops during verification probe.
* **Preconditions:** Candidate certificate valid; WAN gateway simulated unreachable during Probe 1.
* **Expected Behavior:** Tool differentiates between cryptographic invalidity and network reachability; **does not** roll back valid certificate; remains in `FILES_INSTALLED`; retries probe upon link restoration.
* **Failure Handling:** Prevents premature rollback churn.
* **Acceptance Criteria:** Valid newly issued certificate is retained; commits once WAN link recovers.

### TC-21: NATS Bootstrap Provisioning, Discovery Subscriber & Stale Lease Invalidation
* **Scenario:** The host bootstrap creates `discovery_state` bucket, host discovery daemon connects and reads lease, daemon restarts while VyOS WAN is active, and expired lease handling is evaluated.
* **Preconditions:** `discovery_state` bucket provisioned by host orchestrator; VyOS publishes lease update; simulated daemon restart.
* **Expected Behavior:**
  - Host bootstrap creates `discovery_state` KV bucket (`jetstream.FileStorage`, `History: 5`, `TTL: 0`) using `orchestrator.creds` before starting services.
  - Host discovery daemon connects using read-only `discovery.creds` and watches `$KV.discovery_state.>`.
  - On daemon restart: queries `discovery_state` for key `wan_dhcp`; validates event freshness (`timestamp <= now < lease_expiry`); replays active lease immediately without waiting for DHCP renew.
  - If lease has expired (`now >= lease_expiry`) or was released (`event_type: "RELEASE"` / `"EXPIRE"`), the discovery daemon discards the entry, purges candidate controller endpoints, and returns to `DISCOVER`.
* **Failure Handling:** Falls back to flash gateway if KV bucket is empty or lease is expired; retries NATS connection with backoff if NATS is temporarily unavailable.
* **Acceptance Criteria:** Valid lease replayed within $< 2$ seconds; expired or released leases are strictly discarded; existing `cfg_desired` bucket behavior is unaffected.

### TC-22: WAN DHCP Lease Lifecycle, Expiry Flap & NATS ACL Enforcement
* **Scenario:** Upstream ISP DHCP lease renews, expires, or shifts controller endpoint IP; unauthorized NATS access attempt evaluated.
* **Preconditions:** DHCP lifecycle events occur on VyOS `br0`; mock unauthorized client tests subject permissions.
* **Expected Behavior:**
  - VyOS `dhclient-exit-hooks.d/olg-discovery` publishes `BOUND`/`RENEW` to NATS KV `discovery_state` under key `wan_dhcp`; discovery daemon updates controller endpoint.
  - When DHCP lease expires or releases, exit hook publishes `event_type: "RELEASE"` / `"EXPIRE"`; discovery daemon receives KV watch event, invalidates discovery state, and initiates graceful cloud disconnection.
  - **NATS ACL Enforcement:** An unauthorized client attempting to write to `$KV.discovery_state.wan_dhcp` without `vyos_agent.creds` is rejected with `Permissions Violation`. VyOS agent attempting to write to unauthorized KV buckets (e.g. `cfg_desired`) is denied write permissions.
* **Failure Handling:** Ignores renew events if endpoint parameters did not change; enforces strict subject denial on ACL violations.
* **Acceptance Criteria:** uCentral seamlessly reconnects to updated controller address on valid renewal; obsolete endpoints cleared on expiry; NATS ACL violations rejected.

### TC-23: Software Factory Reset Retention
* **Scenario:** Administrator executes `/opt/olg/scripts/reset_appliance.sh` to return appliance to clean factory state.
* **Preconditions:** Fully provisioned appliance with active operational credentials.
* **Expected Behavior:** Script purges `/etc/olg/device-certs/*` and `/etc/olg/client/*`; leaves `/etc/olg/factory/` untouched; reboots appliance; `startup_node.sh` triggers fresh EST enrollment; cloud connectivity restored.
* **Failure Handling:** Script aborts if factory partition is accidentally targeted.
* **Acceptance Criteria:** Factory credentials preserved; appliance successfully re-enrolls on subsequent boot.

### TC-24: QA/Demo vs. Production Trust Isolation
* **Scenario:** Developer attempts to connect an appliance with a production Birth Certificate to the QA EST server, or vice versa.
* **Preconditions:** Production birth certificate with issuer `OpenLAN Birth Issuing CA`.
* **Expected Behavior:** Issuer resolution maps production cert strictly to `est.certificates.open-lan.org:443`; cross-connecting to `qaest.certificates.open-lan.org` is rejected by TLS trust anchors.
* **Failure Handling:** Connection fails with TLS certificate untrusted error.
* **Acceptance Criteria:** Absolute cryptographic segregation between QA and Production trust domains.

