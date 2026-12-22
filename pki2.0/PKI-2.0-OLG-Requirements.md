# OpenLAN Gateway (OLG) Ubuntu Orchestrator: PKI 2.0 Architecture & Functional Requirements

---

## 1. Executive Summary & Problem Context

The **OpenLAN Gateway (OLG) Ubuntu Orchestrator** is an automated zero-touch virtualization, deployment, and boot reconciliation system designed for x86_64 gateway appliances running Ubuntu. It orchestrates KVM/QEMU for a virtualized VyOS router, Netplan management bridges, VFIO PCI passthrough for physical WAN NICs, NATS JetStream for local microservice IPC, and containerized cloud services (`ucentral-client`).

### 1.1 The Two Cryptographic Spheres in OLG
A critical architectural invariant in the OLG platform is the strict separation between internal appliance messaging security and external cloud identity:

| Dimension | Local Appliance PKI (Existing & Operational) | Cloud / Device Identity PKI 2.0 (Target Subsystem) |
| :--- | :--- | :--- |
| **Scope** | Internal IPC between Host, Docker, and VyOS VM | External mTLS between Appliance and OpenWiFi Cloud |
| **Trust Root** | Ephemeral, locally generated self-signed Root CA (`ca.crt`) | Telecom Infra Project (TIP) / Insta OpenLAN Root CA (20-year trust) |
| **Mechanisms** | NATS Operator/Account/User JWTs & NKeys (`pki_init.go`) | RFC 7030 EST (`simpleenroll`/`simplereenroll`), Cloud Discovery Service (CDS) |
| **Certificates** | `ca.crt`, `nats-server.crt`, `.creds` files | Birth Certificate (`birth.crt`), Operational Certificate (`operational.pem`) |
| **Current Status** | **Fully Implemented & Operational** | **Manual / Static Placeholder** (hardcoded in `build.yaml` / `/etc/olg/device-certs/`) |

> [!IMPORTANT]
> The internal Local Appliance PKI (NATS JetStream CA, server certs, user JWTs, and credential rotation journal) is fully functional and must remain independent. PKI 2.0 addresses external appliance identity, dynamic controller onboarding, and automated cloud mTLS certificate lifecycle management.

### 1.2 Problem Statement
Currently, cloud-facing mTLS credentials in `olg-ubuntu-orchestrator` are statically injected during image building (`build.yaml`) or manually copied into `/etc/olg/device-certs/` post-boot. The controller endpoint is hardcoded to `wss://openwifi3.routerarchitects.com:15002` in `config/ucentral_client_template.json`. There is no automated Cloud Discovery Service (CDS) integration, no RFC 7030 Enrollment over Secure Transport (EST) client, no distinction between hardware Birth Certificates and short-lived Operational Certificates, and no automated certificate renewal mechanism.

Implementing **PKI 2.0** brings dynamic zero-touch cloud onboarding, cryptographic hardware identity binding, and automated certificate lifecycle management to the OLG SDK while adapting OpenWiFi's embedded AP architecture to an x86 hypervisor environment.

---

## 2. Upstream OpenWiFi PKI 2.0 Reference Context

Based on the source-code analysis of `wlan-ap/feeds/tip/` documented in `PKI-2.0-OpenLAN-Design.md`, PKI 2.0 establishes a decoupled, two-certificate architecture:
1. **Birth Certificate (`cert.pem`, `key.pem`):** Injected at the factory, valid for 10–20 years. Subject CN matches the hardware serial number. Used exclusively to authenticate to the EST server during `simpleenroll`.
2. **Operational Certificate (`operational.pem`, `operational.ca`):** Issued dynamically post-boot via RFC 7030 EST. Valid for 1–5 years (production) or 30–90 days (demo). Reused for daily cloud WebSocket mTLS (`ucentral-client`), remote terminal console (`rtty`), and CDS queries.
3. **Cloud Discovery Engine:** Prioritizes DHCP Option 138/224, fallback to flash gateway, standard local FQDN (`openwifi.wlan.local`), and global Cloud Discovery Service (CDS) REST lookup.
4. **Lifecycle Management:** Hourly background expiry monitoring triggering automated re-enrollment (`simplereenroll`).

---

## 3. Architectural Gap Analysis: Gateway SDK vs. OpenWrt AP

The reference PKI 2.0 implementation in OpenWiFi was written for monolithic embedded OpenWrt Access Points (`ucode`, `ubus`, `uci`, raw flash MTD/UBI partitions). The **OpenLAN Gateway (OLG)** differs fundamentally across four architectural dimensions:

```text
┌────────────────────────────────────── HOST UBUNTU ────────────────────────────────┐
│                                                                                    │
│   [ISP Modem] ──► Physical WAN NIC ──(VFIO PCI)──────────────────┐                 │
│                                                                  │                 │
│   ┌─── Management Network (br-mgmt / 192.168.254.0/24) ──────┐   │                 │
│   │                                                          │   │                 │
│   │   Host OS (192.168.254.2, Default GW: 192.168.254.1)     │   │                 │
│   │   - olg-orchestrator.service / startup_node.sh           │   │                 │
│   │   - [TARGET] olg-pki-client / discovery daemon           │   │                 │
│   │   - Persistent Mount: LABEL=OLG_CERTS ──► /etc/olg/factory│   │                 │
│   │   - Docker Compose:                                      │   │                 │
│   │       ├── nats-server (TLS :4222)                        │   │                 │
│   │       └── ucentral-client (/etc/olg/device-certs :ro)    │   │                 │
│   │                                                          │   │                 │
│   │   VirtIO-FS Channels:                                    │   │                 │
│   │   - guest_secrets ──► /etc/olg/secrets (RO)              │   │                 │
│   │   - device_certs  ──► /etc/olg/device-certs (RO) ────┐   │   │                 │
│   └──────────────────────────────────────────────────────┼───┼───┘                 │
│                                                          │   │                     │
│ ┌─────────────────────────────── VYOS VM ────────────┼───┼───────────────┐         │
│ │                                                    │   ▼               │         │
│ │   WAN Interface (br0 / eth0):                      │  eth0 (VFIO PCI)  │         │
│ │   - Receives Upstream DHCP Lease + Options 138/224 │                   │         │
│ │   - SNAT Masquerade Rule 100                       │                   │         │
│ │                                                    │                   │         │
│ │   Management Interface (mgmt0 / 192.168.254.1):    │                   │         │
│ │   - Default router for Host OS                     │                   │         │
│ │                                                    │                   │         │
│ │   VyOS Daemons:                                    │                   │         │
│ │   - vyos-nats-agent (relays WAN DHCP options)      │                   │         │
│ │   - rtty (/etc/rtty ──► /etc/olg/device-certs) ◄───┘                   │         │
│ └────────────────────────────────────────────────────────────────────────┘         │
└────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 The WAN Egress Inversion
* **OpenWrt AP:** Kernel directly owns the physical WAN interface from early boot. Internet egress is immediately available.
* **OLG Gateway:** The Ubuntu host has **no direct physical WAN interface**. Physical WAN NICs are passed through to the VyOS VM via VFIO PCI. The host's default route points to VyOS (`192.168.254.1`). Egress to external DNS, EST servers, and CDS is impossible until VyOS completes boot, initializes WAN bridge `br0`, receives an upstream DHCP lease, and activates SNAT Rule 100.
* **Architectural Invariant:** Host discovery and EST enrollment daemons must be gated on confirmed external Internet reachability (DNS resolution + HTTPS ping), not merely local host-to-VM ping.

### 3.2 The Virtualization Boundary for WAN DHCP Options
* **OpenWrt AP:** `udhcpc` runs on the local kernel; script `/etc/udhcpc.user.d/cloud_discovery` writes directly to `/tmp/cloud.json`.
* **OLG Gateway:** The upstream WAN DHCP lease is negotiated by **VyOS's DHCP client (`dhclient`)**. The host cannot inspect WAN DHCP frames directly.
* **Architectural Invariant:** VyOS must extract DHCP Options 138 and 224 and relay them across the hypervisor boundary to the host discovery engine via NATS JetStream (`status.discovery.dhcp`).

### 3.3 Storage: Block Devices (GPT/ext4) vs. Embedded Flash (MTD/UBI)
* **OpenWrt AP:** Uses raw NOR/NAND flash drivers (`mount_certs`, `store_certs`, U-Boot `fw_printenv`, A/B `insta1`/`insta2` toggles).
* **OLG Gateway:** Runs on standard x86 server storage (NVMe, SATA SSD, eMMC) managed by GPT partition tables and Linux block filesystems (ext4).
* **Architectural Invariant:** Flash-specific logic (MTD, UBI, U-Boot env) is completely inapplicable. OLG must use a dedicated, persistent GPT partition (`LABEL=OLG_CERTS`) with deterministic disk selection (`/dev/disk/by-id/` or `/dev/disk/by-path/`) and installer preservation rules.

### 3.4 Multi-Consumer Distribution (Docker & VirtIO-FS)
* **OpenWrt AP:** All daemons run directly in a shared root filesystem.
* **OLG Gateway:** Consumers are isolated across virtualization and container boundaries:
  - `ucentral-client` runs in an unprivileged Docker container bind-mounting `/etc/olg/device-certs:ro`.
  - `rtty` runs inside the VyOS KVM guest VM accessing `/etc/olg/device-certs` via a VirtIO-FS share.
* **Symlink Failure Risk:** An absolute symlink on the host (e.g. `/etc/olg/device-certs/key.pem -> /etc/olg/factory/birth.key`) **fails** inside Docker and VyOS because `/etc/olg/factory` is not mounted inside those namespaces.
* **Architectural Invariant:** The host lifecycle manager must maintain `/etc/olg/device-certs/` as a **self-contained directory** with real files or relative mounts.

---

## 4. Fresh Requirements for PKI 2.0 in `olg-ubuntu-orchestrator`

```text
                                  PKI 2.0 REQUIREMENTS MATRIX
┌────────────────────────┬─────────────────────────────────────────────────────────────────────────┐
│ Section                │ Scope                                                                   │
├────────────────────────┼─────────────────────────────────────────────────────────────────────────┤
│ REQ-OLG-PKI-01         │ OpenLAN PKI 2.0 Cryptographic Profiles & CA Trust Bundles               │
│ REQ-OLG-MFG-02         │ Factory Birth Provisioning, Hardware Binding & Secretless ISOs          │
│ REQ-OLG-STR-03         │ Persistent Partition Architecture & ISO Reinstallation Preservation     │
│ REQ-OLG-EST-04         │ WAN Egress-Aware RFC 7030 EST Client Engine                             │
│ REQ-OLG-DISC-05        │ Cloud Discovery State Machine & VyOS WAN DHCP Option Relay              │
│ REQ-OLG-APP-06         │ Microservice & Guest Consumption Pipeline (Docker, RTTY, VirtIO-FS)     │
│ REQ-OLG-REN-07         │ Automated Expiry Monitoring, 4-Phase Atomic Rotation & Rollback         │
│ REQ-OLG-BLD-08         │ Appliance Builder & Declarative Manifest Integration (build.sh/yaml)    │
└────────────────────────┴─────────────────────────────────────────────────────────────────────────┘
```

---

### Phase 1: Cryptographic Profiles & CA Hierarchy (REQ-OLG-PKI-01)

* **REQ-OLG-PKI-01.1 (Trust Hierarchy & Environment Isolation):** Initial CA trust is **manually provisioned** into `/etc/olg/factory/birth.ca` (mode `0444 root:root` on `OLG_CERTS`) rather than embedding device-provider CA bundles inside the generic ISO. `birth.ca` must contain **authorized root trust anchors only**; intermediate CA certificates must be carried separately in the leaf chain (`birth.crt`) rather than promoted to trust anchors. Operational CA trust obtained or staged during EST enrollment is persisted to `/etc/olg/device-certs/operational.ca` (and `ca.pem` symlink), anchored strictly against authorized trust bundles.
  * Production and QA/Demo/Staging environments must remain strictly isolated: certificates issued under QA/Demo/Staging CAs must be rejected in Production trust contexts and vice versa.
  * Manufacturing manifest verification relies on an independent manufacturing authority verification key rather than device Birth/Operational CA chains.
* **REQ-OLG-PKI-01.2 (Key & Signature Algorithms):** 
  * For **Birth and Operational device certificates**, support RSA 2048/4096-bit and ECC NIST P-256 (secp256r1) keypairs, and SHA-256 or SHA-384 signatures (default for device key generation: RSA 2048 with SHA-256).
  * Root and issuing CA certificates participating in the selected certificate path are validated under standard Go X.509 chain verification and the authorized trust-anchor policy without imposing device-specific key size, curve, or signature restrictions on the CA hierarchy (e.g., an otherwise valid RSA 3072 or ECDSA P-384 issuing CA is accepted).
* **REQ-OLG-PKI-01.3 (Certificate Profiles & Key Usage):**
  * **Birth Certificate (`birth.crt`):**
    * `KeyUsage`: `digitalSignature, keyEncipherment` for RSA certificates; `digitalSignature` for ECDSA certificates.
    * `ExtendedKeyUsage`: `clientAuth`
    * Validity: 10 to 20 years.
  * **Operational Certificate (`operational.pem`):**
    * `KeyUsage`: `digitalSignature, keyEncipherment` for RSA certificates; `digitalSignature` for ECDSA certificates.
    * `ExtendedKeyUsage`: `clientAuth`
    * Validity: 1 to 5 years (production) or 30 to 90 days (staging/demo).
* **REQ-OLG-PKI-01.4 (Subject DN Standard):**
  * The `CommonName` (CN) of both Birth and Operational certificates must match the authoritative appliance serial number:
    `CN = <SYS_SERIAL>` (e.g. `CN = 9602497672` or standardized uppercase MAC without colons `CN = 001122334455`).
  * `O = OpenLAN` or `O = Telecom Infra Project`.

---

### Phase 2: Factory Birth Provisioning & Hardware Binding (REQ-OLG-MFG-02)

* **REQ-OLG-MFG-02.1 (Secretless Production ISO Contract):**
  * Common production ISO images (`build/output/olg-enterprise-appliance.iso`) and golden VyOS images (`vyos-golden.qcow2`) must be **secretless**.
  * No private keys, appliance birth certificates, or device-specific credentials may be baked into `build.yaml` release manifests or ISO filesystems.
* **REQ-OLG-MFG-02.2 (Factory Credential Injection Workflow):**
  * Injected on the manufacturing line or during secure commissioning directly onto the persistent partition (`LABEL=OLG_CERTS`):
    * `/etc/olg/factory/birth.key` (mode `0400 root:root`)
    * `/etc/olg/factory/birth.crt` (mode `0444 root:root`)
    * `/etc/olg/factory/birth.ca` (mode `0444 root:root`, manually provisioned Birth/Operational CA trust bundle)
    * `/etc/olg/factory/serial.txt` (mode `0444 root:root`)
* **REQ-OLG-MFG-02.3 (Algorithm-Neutral Cryptographic Correspondence & Integrity Verification):**
  * On every cold boot, `startup_node.sh` and the PKI subsystem (`/opt/olg/tools/pki2_client --mode verify-factory`) must verify:
    1. **Algorithm-Independent Keypair Matching:**
       - Rather than relying on RSA-specific modulus matching (`openssl x509 -modulus` / `openssl rsa -modulus`) or MD5 hashing which fails for ECDSA, the verification engine in native Go implements algorithm-neutral public-key correspondence:
         - Parses the private key from `/etc/olg/factory/birth.key` using `x509.ParsePKCS8PrivateKey`, `x509.ParsePKCS1PrivateKey`, or `x509.ParseECPrivateKey`.
         - Derives the expected public key from the private key via `crypto.Signer.Public()`.
         - Parses the certificate from `/etc/olg/factory/birth.crt` using `x509.ParseCertificate`.
         - Compares the derived public key against the certificate's `PublicKey` using standard public-key equality (`*rsa.PublicKey.Equal()` / `*ecdsa.PublicKey.Equal()` or DER-encoded `SubjectPublicKeyInfo` comparison via `x509.MarshalPKIXPublicKey`).
         - Supports both RSA (2048/4096-bit) and ECDSA (NIST P-256 / secp256r1) key algorithms.
         - Any key mismatch, unsupported algorithm, or parsing error causes immediate verification failure.
    2. **Authoritative Pinned Root Verification:**
       - Chain validation is evaluated using native Go `x509.Certificate.Verify` with `VerifyOptions.Roots` loaded strictly from the manually provisioned trust bundle in `/etc/olg/factory/birth.ca`.
       - Enforces strict trust isolation: production birth certificates must resolve strictly to the production root; demo/QA certificates must resolve strictly to the isolated QA root.
    3. **Validity Window:** `notBefore <= current_time < notAfter`.
    4. **Key Usage & Extended Key Usage:**
       - Key Usage: `digitalSignature` (and `keyEncipherment` if RSA).
       - Extended Key Usage: `clientAuth` (`x509.ExtKeyUsageClientAuth`).
    5. **Subject Binding:** Subject CommonName (CN) must match the authenticated appliance serial from `manifest.json`.
* **REQ-OLG-MFG-02.4 (Cryptographically Authenticated Factory Manifest & DMI Safeguards):**
  * DMI BIOS serial numbers and physical MAC addresses on commodity x86 hardware, development mini-PCs, or virtualized environments are **not strong trust anchors** when used alone. DMI fields frequently contain generic placeholder strings (e.g. "Default string", "To be filled by O.E.M.", "System Serial Number", "0123456789", or all zeros) and MAC addresses can be reconfigured or spoofed.
  * To establish authentic appliance identity, the system must maintain an authoritative, cryptographically authenticated identity hierarchy:
    1. **Primary Authority: Cryptographically Authenticated Factory Manifest (`/etc/olg/factory/manifest.json`):**
       - Stamped and stored on the dedicated, read-only `OLG_CERTS` partition during manufacturing commissioning.
       - Contains the authoritative hardware serial, `environment` (`production`, `qa`, or `development`), chassis UUID, MAC addresses, and `birth_public_key_fingerprint` (SHA-256 of DER `SubjectPublicKeyInfo`).
       - Must be cryptographically authenticated via a detached ECDSA P-256 SHA-256 ASN.1 DER signature (`manifest.sig`) over the exact raw bytes of `manifest.json`, verified against the offline manufacturing root public key (`/etc/olg/ca-bundle/manufacturing_root.pub`), or write-protected on a hardware-enforced read-only medium. A manifest lacking a valid cryptographic signature or integrity seal is rejected as unauthenticated.
    2. **Hardware Root of Trust / TPM 2.0 (if present):** Hardware Endorsement Key (EK) certificate or platform identity.
    3. **Secondary Correlation Checks (Not Standalone Roots of Trust):**
       - **Validated DMI Chassis Serial:** Derived from `dmidecode -s system-serial-number` or `system-uuid`. Evaluated against an explicit blocklist of generic placeholder values. If it matches a placeholder ("Default string", "To be filled by O.E.M.", "System Serial Number", "0123456789", "None", or empty/whitespace), it is rejected as untrusted.
       - **Physical WAN Burned-in MAC Address & Same-Boot VFIO Record:** Read via `ethtool -P <dev>` before `vfio-pci` binding and persisted to `/run/olg/factory-verification.json` (`0600`, bound to `/proc/sys/kernel/random/boot_id`, PCI BDF, and manifest SHA-256) for VFIO restarts. All OLG appliance serials are derived exclusively from the permanent WAN MAC in canonical 12-character lowercase hexadecimal format (`08:97:98:EE:B4:50` → `089798eeb450`); invalid, all-zero, broadcast, and non-MAC serials are rejected during OLG factory verification.
       - Both DMI serial and MAC addresses serve strictly as secondary correlation checks against the cryptographically signed manifest, never as unauthenticated trust roots.
  * **Binding Audit Invariant:** The Birth Certificate Subject `CommonName` (CN) must strictly match the cryptographically authenticated factory serial. If `/etc/ucentral/interface_map.json` or any runtime configuration file attempts to declare a serial differing from the cryptographic `CN` of `birth.crt`, the system must **fail closed**, log `IDENTITY_TAMPER_DETECTED`, and halt cloud onboarding.
* **REQ-OLG-MFG-02.5 (Demo/QA Trust Isolation):**
  * In demo or lab environments, a locally self-signed certificate must **never** be assumed trusted by external EST endpoints (`qaest.certificates.open-lan.org`).
  * Demo deployments must either:
    - Use credentials officially issued by the OpenLAN Demo Birth Issuing CA, or
    - Deploy an isolated local test CA and private EST server explicitly configured to trust the local test CA.
  * Enabling demo/development identity mode must be strictly prohibited on production builds (`build_mode: production`).

---

### Phase 3: Persistent Partition Architecture & ISO Reinstallation (REQ-OLG-STR-03)

* **REQ-OLG-STR-03.1 (Dedicated Persistent GPT Partition Layout & Reserved Unallocated Space):**
  To survive destructive operating system reinstallation and ensure future upgrade extensibility, the storage layout isolates permanent factory identity and reserves unallocated disk capacity:

```text
┌─────────────────┬───────────────────────────────┬──────────────────────┬──────────────────────────────┐
│  ESP (/boot/efi)│       Ubuntu Rootfs (/)       │  OLG_CERTS (ext4)    │      Unallocated Space       │
│     512 MB      │             ~64 GB            │   32 MB (PRESERVED)  │   ~63.5 GB (128 GB SSD)      │
│  (/dev/disk-p1) │         (/dev/disk-p2)        │    (/dev/disk-p3)    │ (Reserved for Future Data)   │
└─────────────────┴───────────────────────────────┴──────────────────────┴──────────────────────────────┘
```

  * **Storage Allocation Architecture (128 GB SSD Reference Appliance):**
    | Disk Area / Partition | Example Allocation | Filesystem | Mount Point | Lifecycle & Preservation Behavior | Purpose |
    |---|---|---|---|---|---|
    | **Partition 1: ESP** (`/dev/disk-p1`) | 512 MB | FAT32 | `/boot/efi` | Re-formatted on ISO install & reinstall (`preserve: false`) | UEFI System Partition (ESP), boot flag, GRUB bootloader |
    | **Partition 2: Ubuntu RootFS** (`/dev/disk-p2`) | ~64 GB (explicit) | ext4 | `/` | Re-formatted on ISO install & reinstall (`preserve: false`) | Ubuntu host OS, Docker engine, VyOS VM image, and runtime services |
    | **Partition 3: `OLG_CERTS`** (`/dev/disk-p3`) | 32 MB | ext4 | `/etc/olg/factory` | **PRESERVED** across ISO reinstall & factory reset (`preserve: true`) | Factory cryptographic identity (`birth.crt`, `birth.key`, `birth.ca`, authenticated manifest) |
    | **Unallocated Space** | ~63.5 GB (remaining) | None | None | **PRESERVED** (unpartitioned block device region untouched) | Unallocated disk capacity reserved for future application persistent data |

  * **Geometry & Sizing Policy:**
    - **Three Actual Partitions Only:** The storage architecture defines **exactly three partitions and one unallocated region**. No fourth partition, filesystem, or persistence daemon is created during PKI 2.0 provisioning.
    - **Explicit Sizing Policy (No Blind `size: -1`):** The Ubuntu root filesystem must never allocate the entirety of remaining disk space via `size: -1`. Instead, rootfs receives an explicit sizing policy: approximately 64 GB on a standard 128 GB SSD (or ~50% of disk capacity, with a mandatory minimum of 48 GB). Appliances with larger drives (256 GB, 512 GB) allocate 64 GB to 96 GB for the OS rootfs, leaving all remaining capacity unallocated.
    - **Capacity Verification:** The installer must verify that the target disk has sufficient capacity to safely accommodate the required partitions (minimum 64 GB). If the target disk cannot accommodate the minimum geometry, the installer halts immediately.
    - **Preservation of Existing Layouts (No Silent Resizing):** On existing appliances where an older installation already allocated the full drive to the root partition (`size: -1`), preservation reinstallation reuses the existing partition slices as-is (`preserve: true`) without attempting to shrink, move, or recreate partitions destructively. Safe non-destructive partition shrinking or layout migration is formally deferred.

* **REQ-OLG-STR-03.2 (Deterministic Disk Selection Policy):**
  * Automated installation scripts and cloud-init autoinstall (`user-data`) must identify target storage devices using **stable hardware identifiers**:
    - Primary: Canonical path in `/dev/disk/by-id/` (e.g. `/dev/disk/by-id/nvme-*` or `/dev/disk/by-id/ata-*` matching the target hardware profile).
    - Secondary: `/dev/disk/by-path/pci-*` topology paths.
  * Disks must never be selected by volatile kernel designations (e.g., `/dev/sda` or `/dev/nvme0n1`), which reorder across reboots, kernel updates, and USB installation media attachments. Installer USB media must be explicitly filtered out based on device properties (e.g., `RM=="1"`, read-only status, or active ISO mount paths).

* **REQ-OLG-STR-03.3 (Subiquity / Curtin Storage Configuration & Safe Preservation Contract):**
  * **Operational Authorization & Fail-Closed Storage Boundary:**
    > **Booting the controlled OLG installation ISO authorizes fresh installation onto a single eligible internal disk when no `OLG_CERTS` partition exists; an existing `OLG_CERTS` partition must always be preserved (or the installer must abort).**
    The installer must never silently guess between multiple `OLG_CERTS` volumes, multiple eligible internal disks, or a damaged OLG-like 3-partition layout missing the `OLG_CERTS` label.

  * **Accurate Device Enumeration for `OLG_CERTS` Detection:**
    - The installer enumerates all block devices matching the factory label using:
      ```bash
      blkid -o device -t LABEL=OLG_CERTS
      ```
    - This command returns all matching block devices (one per line) or exits with code 2 if no match is found.
    - The installer parses this output to differentiate three mutually exclusive states:
      1. **Multiple Matches (`> 1`):** More than one device reports label `OLG_CERTS`. The installer must abort immediately (`DUPLICATE_FACTORY_PARTITIONS`).
      2. **Exactly One Match (`== 1`):** A unique candidate factory partition exists. The installer enters **Preservation Mode** (validates canonical layout; never falls back to fresh installation).
      3. **Zero Matches (`== 0`):** No `OLG_CERTS` label exists on the system. The installer enters **Fresh Installation Preflight**, selecting the sole eligible internal disk (`>= 64 GiB`, non-USB, non-removable, non-read-only, unmounted, not installer media) after verifying it does not resemble a damaged OLG 3-partition layout.
    - **Probe Error Handling:** Probe errors must never be suppressed with `|| true` in a manner that falls through to fresh installation. Any command execution error, unreadable partition table, or non-zero exit code (other than standard "token not found" exit code 2) must be treated as a fatal preflight failure that halts the installer.

  * **Formal Installer Decision Matrix:**
    | Storage Condition | Required Behavior | Action Taken by Early-Command Preflight |
    |---|---|---|
    | **Exactly one `OLG_CERTS` and verified canonical 3-partition layout** | **Preservation reinstall** | Resolve parent disk by stable `/dev/disk/by-id/`, verify canonical 3-partition layout, inject Curtin preservation template (`preserve: true`, no `wipe`, no `format-certs`, no `mount-certs`). Re-format only ESP and RootFS (reusing partition 2 geometry). Preserves unallocated space and `OLG_CERTS` regardless of credential state. |
    | **No `OLG_CERTS`, exactly one eligible internal disk, no damaged OLG layout** | **Fresh installation** | Exclude installer media, removable/USB/read-only/mounted disks, and `< 64 GiB` disks. Verify no damaged 3-partition OLG-like layout (`SUSPECTED_DAMAGED_FACTORY_PARTITION`), resolve stable `/dev/disk/by-id/`, compute `root_size = clamp(floor(disk_size / 2), 48 GiB, 96 GiB)`, and inject Curtin fresh template (no `mount-certs`). |
    | **Multiple `OLG_CERTS` partitions** | **Abort (`sys.exit(1)`)** | Halt immediately (`DUPLICATE_FACTORY_PARTITIONS`). Refuse to guess between competing identity volumes. |
    | **No `OLG_CERTS`, zero or multiple eligible internal disks** | **Abort (`sys.exit(1)`)** | Halt immediately (`NO_ELIGIBLE_INSTALL_DISK` / `AMBIGUOUS_INSTALL_DISKS`). Never guess among multiple disks. |
    | **No `OLG_CERTS`, but OLG-like 3-partition layout** | **Abort (`sys.exit(1)`)** | Halt immediately (`SUSPECTED_DAMAGED_FACTORY_PARTITION`). Refuse to wipe a partition 3 whose `OLG_CERTS` label was damaged. |
    | **Existing `OLG_CERTS` with non-canonical partition layout** | **Abort (`sys.exit(1)`)** | Halt immediately (`NONCANONICAL_LAYOUT`). Only canonical 3-partition layout is supported; no automatic shrinking or migration. |
    | **Incomplete or failed disk inspection** | **Abort (`sys.exit(1)`)** | Halt immediately (`STORAGE_INSPECTION_FAILED`). Treat inconclusive probes as a fatal fail-closed boundary. |

  * **Detailed Execution Flows:**
    1. **Preservation Reinstallation Flow (Canonical Three-Partition Layout Only):**
       - Booting the controlled OLG installer authorizes installation; no separate installer mode flag, `factory_install_authorized` flag, or preconfigured `primary_disk_by_id` is required.
       - The installer locates the persistent partition via `blkid -o device -t LABEL=OLG_CERTS` (aborting on multiple devices or unexpected exit codes).
       - From the single validated `certs_dev`, it resolves the parent block device via `lsblk -no PKNAME "$CERTS_DEV"` and maps it to a stable `/dev/disk/by-id/` path (`nvme-*`, `ata-*`, `virtio-*`, or `scsi-*`; rejecting `usb-*`, `-partN`, and installer media).
       - **Canonical Partition Layout Verification (`NONCANONICAL_LAYOUT`):**
         - Inspects `lsblk -J -b -o NAME,KNAME,PATH,TYPE,PARTN,PARTTYPE,FSTYPE,LABEL,SIZE,MOUNTPOINTS,RO` on the parent disk:
           1. Exactly three sequential partitions (`[1, 2, 3]`), none mounted.
           2. Partition 1: EFI GPT GUID, `vfat`/`fat32`, `480–550 MiB`.
           3. Partition 2: Linux filesystem GPT GUID, `ext4`, `>= 48 GiB`.
           4. Partition 3: Linux filesystem GPT GUID, `ext4`, label `OLG_CERTS`, `28–40 MiB`, matching `certs_dev`.
       - **Storage-Only Preservation Boundary:**
         - Phase 3 preserves partition 3 (`OLG_CERTS`) regardless of whether it is empty, unprovisioned, or holds invalid credentials. Factory credential validation happens **after boot** in Phase 2 (`startup_node.sh` / `pki2_client --mode verify-factory`), which blocks cloud onboarding if invalid.
         - Selects `curtin-storage-preserve.yaml` (`preserve: true` on disk and all 3 partitions, no `wipe`, no `format-certs`, no `mount-certs`, reusing partition 2's geometry).
         - `finish_install.sh` creates `/target/etc/olg/factory`, strips any prior `/etc/olg/factory` fstab lines, and writes `LABEL=OLG_CERTS /etc/olg/factory ext4 defaults,ro,nofail 0 2`. Manual commissioning temporarily remounts `rw` when provisioning.
    2. **Fresh Bare-Metal Installation Flow (Zero `OLG_CERTS` Partitions):**
       - Enumerates whole internal disks, excluding installer media (`/cdrom`/`/run/live`), removable (`RM!=0`), USB (`TRAN=usb`), read-only (`RO!=0`), loop/CD/DM devices, mounted disks, and disks `< 64 GiB`.
       - Requires **exactly one** eligible internal disk (`NO_ELIGIBLE_INSTALL_DISK` if zero, `AMBIGUOUS_INSTALL_DISKS` if multiple).
       - **Missing-Label Protection (`SUSPECTED_DAMAGED_FACTORY_PARTITION`):** If the selected disk has a 3-partition layout resembling OLG (ESP + `>= 48 GiB` ext4 + `28–40 MiB` ext4) lacking the `OLG_CERTS` label, aborts without wiping.
       - Resolves the disk's stable `/dev/disk/by-id/` path, calculates `root_size = clamp(floor(disk_size / 2), 48 GiB, 96 GiB)`, renders `curtin-storage-fresh.yaml` (no `mount-certs`), and atomically replaces `autoinstall.storage` in `/autoinstall.yaml`.

  * **Dynamic Subiquity Integration (`early-commands` & `/autoinstall.yaml` Reload):**
    In Ubuntu Subiquity autoinstall, the installer loads `/autoinstall.yaml` and executes `early-commands` *before* evaluating storage. Crucially, **Subiquity automatically re-reads `/autoinstall.yaml` upon completion of `early-commands`**.
    The early-command script runs a native Python script that executes the complete preflight decision matrix, resolves `target_disk`, injects the schema-compliant Curtin storage configuration directly into `/autoinstall.yaml`, and writes it back to disk for Subiquity to parse:
    ```yaml
    # /autoinstall/user-data snippet:
    early-commands:
      - |
        python3 - <<'EOF'
        import os, sys, subprocess, json, yaml

        def run_cmd(cmd):
            res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            return res.returncode, res.stdout.strip(), res.stderr.strip()

        # Define candidate paths available inside live Subiquity installer environment
        PROFILE_CANDIDATES = [
            "/run/autoinstall/hardware-profile.json",
            "/etc/olg/hardware-profile.json"
        ]
        TEMPLATE_DIR_CANDIDATES = [
            "/run/autoinstall/storage",
            "/opt/olg/installer"
        ]

        # 1. Enumerate OLG_CERTS partitions across all block devices
        code, out, err = run_cmd("blkid -o device -t LABEL=OLG_CERTS")
        if code not in (0, 2):
            print(f"FATAL: blkid inspection failed with unexpected exit code {code}: {err}", file=sys.stderr)
            sys.exit(1)

        certs_devs = [line.strip() for line in out.splitlines() if line.strip()] if code == 0 else []

        target_disk = None
        install_mode = None
        root_size = None

        if len(certs_devs) > 1:
            print(f"FATAL: Multiple block devices report filesystem label OLG_CERTS ({certs_devs}); halting to prevent data corruption.", file=sys.stderr)
            sys.exit(1)

        if len(certs_devs) == 1:
            certs_dev = certs_devs[0]
            print(f"Detected existing factory partition: {certs_dev}. Entering PRESERVATION installation mode.", file=sys.stderr)

            # Resolve parent disk block device
            code, parent_dev, err = run_cmd(f"lsblk -no PKNAME '{certs_dev}'")
            if code != 0 or not parent_dev:
                print(f"FATAL: Failed to resolve parent disk of {certs_dev} (code {code}): {err}", file=sys.stderr)
                print("ABORTING: Preservation mode will NEVER fall back to fresh installation.", file=sys.stderr)
                sys.exit(1)

            parent_path = os.path.realpath(f"/dev/{parent_dev}")

            # Map to stable hardware identifier in /dev/disk/by-id
            by_id_dir = "/dev/disk/by-id"
            if not os.path.exists(by_id_dir):
                print("FATAL: /dev/disk/by-id directory missing; cannot deterministically identify target disk.", file=sys.stderr)
                sys.exit(1)

            candidates = [
                os.path.join(by_id_dir, f) for f in os.listdir(by_id_dir)
                if "-part" not in f and not f.startswith("usb-")
            ]
            for c in candidates:
                if os.path.realpath(c) == parent_path:
                    target_disk = c
                    break

            if not target_disk:
                print(f"FATAL: Could not map parent disk {parent_path} to a stable /dev/disk/by-id hardware path.", file=sys.stderr)
                print("ABORTING: Preservation mode will NEVER fall back to fresh installation.", file=sys.stderr)
                sys.exit(1)

            # Verify canonical three-partition layout on target disk via read-only inspection
            code, layout_json, err = run_cmd(f"lsblk -J -b -o NAME,PARTN,KNAME,PATH,TYPE,FSTYPE,LABEL,SIZE,PARTTYPE '{parent_path}'")
            if code != 0:
                print(f"FATAL: Failed to query partition layout on {parent_path} (code {code}): {err}", file=sys.stderr)
                sys.exit(1)

            try:
                raw_data = json.loads(layout_json)
                bdevs = raw_data.get("blockdevices", [])
                if not bdevs or not isinstance(bdevs, list):
                    print(f"FATAL: Malformed lsblk output for {parent_path}; missing blockdevices list.", file=sys.stderr)
                    sys.exit(1)

                matching_disks = []
                for d in bdevs:
                    kname = d.get("kname") or ""
                    d_path = os.path.realpath(d.get("path") or f"/dev/{kname}")
                    if d.get("type") == "disk" and d_path == parent_path:
                        matching_disks.append(d)

                if len(matching_disks) == 0:
                    print(f"FATAL: Target disk {parent_path} (type=disk) not found or mismatched in lsblk blockdevices list; aborting.", file=sys.stderr)
                    sys.exit(1)
                if len(matching_disks) > 1:
                    print(f"FATAL: Ambiguous target disk entries ({len(matching_disks)}) found matching {parent_path} in lsblk output; aborting.", file=sys.stderr)
                    sys.exit(1)

                disk_entry = matching_disks[0]

                children = disk_entry.get("children", [])
                if not children or not isinstance(children, list):
                    print(f"FATAL: Target disk {parent_path} has no partition children in lsblk output; aborting.", file=sys.stderr)
                    sys.exit(1)

                parts = [c for c in children if c.get("type") == "part"]
            except Exception as e:
                print(f"FATAL: Failed to parse partition layout for {parent_path}: {e}", file=sys.stderr)
                sys.exit(1)

            if len(parts) != 3:
                print(f"FATAL: Target disk {parent_path} has non-canonical partition count ({len(parts)}; expected exactly 3); aborting.", file=sys.stderr)
                sys.exit(1)

            try:
                parts_by_num = {int(p.get("partn")): p for p in parts if p.get("partn") is not None}
            except (ValueError, TypeError):
                print(f"FATAL: Non-integer partition number detected on {parent_path}; aborting.", file=sys.stderr)
                sys.exit(1)

            if sorted(parts_by_num.keys()) != [1, 2, 3]:
                print(f"FATAL: Partitions reordered or missing on {parent_path} (detected {list(parts_by_num.keys())}; expected [1, 2, 3]); aborting.", file=sys.stderr)
                sys.exit(1)

            p1, p2, p3 = parts_by_num[1], parts_by_num[2], parts_by_num[3]

            # 1. Partition 1: EFI System Partition (512 MB, FAT32/vfat, GPT GUID c12a7328-f81f-11d2-ba4b-00a0c93ec93b)
            p1_fstype = (p1.get("fstype") or "").lower()
            p1_type = (p1.get("parttype") or "").lower()
            p1_size = int(p1.get("size") or 0)
            if p1_fstype not in ("vfat", "fat32"):
                print(f"FATAL: Partition 1 filesystem is '{p1_fstype}' (expected vfat/fat32); aborting.", file=sys.stderr)
                sys.exit(1)
            if p1_type and p1_type != "c12a7328-f81f-11d2-ba4b-00a0c93ec93b":
                print(f"FATAL: Partition 1 GPT type GUID is '{p1_type}' (expected c12a7328-f81f-11d2-ba4b-00a0c93ec93b); aborting.", file=sys.stderr)
                sys.exit(1)
            if not (480 * 1024 * 1024 <= p1_size <= 550 * 1024 * 1024):
                print(f"FATAL: Partition 1 size is {p1_size // (1024*1024)} MB (expected 512 MB); aborting.", file=sys.stderr)
                sys.exit(1)

            # 2. Partition 2: Ubuntu RootFS (ext4, GPT GUID 0fc63daf-8483-4772-8e79-3d69d8477de4, >= 48 GB)
            p2_fstype = (p2.get("fstype") or "").lower()
            p2_type = (p2.get("parttype") or "").lower()
            p2_size = int(p2.get("size") or 0)
            if p2_fstype != "ext4":
                print(f"FATAL: Partition 2 filesystem is '{p2_fstype}' (expected ext4); aborting.", file=sys.stderr)
                sys.exit(1)
            if p2_type and p2_type != "0fc63daf-8483-4772-8e79-3d69d8477de4":
                print(f"FATAL: Partition 2 GPT type GUID is '{p2_type}' (expected 0fc63daf-8483-4772-8e79-3d69d8477de4); aborting.", file=sys.stderr)
                sys.exit(1)
            min_rootfs_bytes = 48 * 1024 * 1024 * 1024  # 48 GB minimum
            if p2_size < min_rootfs_bytes:
                print(f"FATAL: Partition 2 size is {p2_size // (1024**3)} GB (expected >= 48 GB); aborting.", file=sys.stderr)
                sys.exit(1)

            # 3. Partition 3: OLG_CERTS (32 MB, ext4, LABEL=OLG_CERTS, GPT GUID 0fc63daf-8483-4772-8e79-3d69d8477de4)
            p3_fstype = (p3.get("fstype") or "").lower()
            p3_label = p3.get("label") or ""
            p3_type = (p3.get("parttype") or "").lower()
            p3_size = int(p3.get("size") or 0)
            p3_real = os.path.realpath(p3.get("path") or f"/dev/{p3.get('kname')}")

            if p3_fstype != "ext4":
                print(f"FATAL: Partition 3 filesystem is '{p3_fstype}' (expected ext4); aborting.", file=sys.stderr)
                sys.exit(1)
            if p3_label != "OLG_CERTS":
                print(f"FATAL: Partition 3 label is '{p3_label}' (expected OLG_CERTS); aborting.", file=sys.stderr)
                sys.exit(1)
            if p3_type and p3_type != "0fc63daf-8483-4772-8e79-3d69d8477de4":
                print(f"FATAL: Partition 3 GPT type GUID is '{p3_type}' (expected 0fc63daf-8483-4772-8e79-3d69d8477de4); aborting.", file=sys.stderr)
                sys.exit(1)
            if not (28 * 1024 * 1024 <= p3_size <= 40 * 1024 * 1024):
                print(f"FATAL: Partition 3 size is {p3_size // (1024*1024)} MB (expected 32 MB); aborting.", file=sys.stderr)
                sys.exit(1)

            # Confirm OLG_CERTS volume belongs to the verified target disk at Partition 3
            if os.path.realpath(certs_dev) != p3_real:
                print(f"FATAL: OLG_CERTS volume ({certs_dev}) does not match Partition 3 ({p3_real}) on target disk; aborting.", file=sys.stderr)
                sys.exit(1)

            # Mount read-only and verify credential presence & cryptographic integrity
            os.makedirs("/tmp/chk_certs", exist_ok=True)
            mount_res = subprocess.run(f"mount -o ro '{certs_dev}' /tmp/chk_certs", shell=True)
            if mount_res.returncode != 0:
                print(f"FATAL: Failed to mount {certs_dev} read-only for verification; aborting.", file=sys.stderr)
                sys.exit(1)

            has_crt = os.path.isfile("/tmp/chk_certs/birth.crt")
            has_key = os.path.isfile("/tmp/chk_certs/birth.key")

            keypair_ok = False
            if has_crt and has_key:
                # Algorithm-neutral public-key correspondence check (supports both RSA and ECDSA)
                pub_crt = subprocess.run("openssl x509 -noout -pubkey -in /tmp/chk_certs/birth.crt", shell=True, capture_output=True, text=True)
                pub_key = subprocess.run("openssl pkey -pubout -in /tmp/chk_certs/birth.key", shell=True, capture_output=True, text=True)
                if pub_crt.returncode == 0 and pub_key.returncode == 0 and pub_crt.stdout.strip() == pub_key.stdout.strip() and bool(pub_crt.stdout.strip()):
                    keypair_ok = True

            subprocess.run("umount /tmp/chk_certs", shell=True)

            if not (has_crt and has_key and keypair_ok):
                print("FATAL: OLG_CERTS partition exists but birth credentials are missing, corrupted, or mismatched; aborting.", file=sys.stderr)
                print("ABORTING: Preservation mode will NEVER fall back to fresh installation.", file=sys.stderr)
                sys.exit(1)

            install_mode = "preserve"

        else:
            # ONLY reached when len(certs_devs) == 0 (no OLG_CERTS partition exists anywhere)
            # Revised Phase 3: select the sole eligible internal disk (>= 64 GiB, non-USB,
            # non-removable, non-read-only, unmounted, not installer media), verify it does
            # not resemble a damaged OLG 3-partition layout missing OLG_CERTS, resolve its
            # stable /dev/disk/by-id/ path, and compute root_size = clamp(floor(disk/2), 48 GiB, 96 GiB).
            target_disk, disk_size_bytes = select_fresh_target_disk()
            root_size = calculate_root_size_bytes(disk_size_bytes)
            install_mode = "fresh"
                sys.exit(1)

            # Strict disk capacity verification (zero fallback policy)
            code, size_bytes_str, size_err = run_cmd(f"blockdev --getsize64 '{target_real}'")
            if code != 0:
                print(f"FATAL: Failed to inspect capacity of {target_disk} (code {code}): {size_err}", file=sys.stderr)
                sys.exit(1)
            try:
                size_bytes = int(size_bytes_str.strip())
            except Exception as e:
                print(f"FATAL: Failed to parse capacity output '{size_bytes_str}': {e}", file=sys.stderr)
                sys.exit(1)

            min_required_bytes = 64 * 1024 * 1024 * 1024  # 64 GiB minimum
            if size_bytes < min_required_bytes:
                print(f"FATAL: Target disk capacity ({size_bytes // (1024**3)} GB) is below 64 GB minimum; aborting.", file=sys.stderr)
                sys.exit(1)

            # Calculate root partition size: 50% capacity, min 48GB, max 96GB (e.g. 64GB on 128GB SSD)
            calc_gb = max(48, min(96, (size_bytes // (1024**3)) // 2))
            root_size = f"{calc_gb}GB"

            # Confirm complete layout fits safely: ESP (512MB) + RootFS (calc_gb) + OLG_CERTS (32MB) + GPT overhead (~100MB)
            required_bytes = (512 + (calc_gb * 1024) + 32 + 100) * 1024 * 1024
            if required_bytes > size_bytes:
                print(f"FATAL: Calculated storage geometry ({required_bytes // (1024**2)} MB) exceeds disk capacity ({size_bytes // (1024**2)} MB); aborting.", file=sys.stderr)
                sys.exit(1)

            install_mode = "fresh"

        print(f"Target disk: {target_disk}, Install mode: {install_mode}, Root size: {root_size}")

        # 2. Select Curtin Storage Template from live installer environment
        template_file = None
        for d in TEMPLATE_DIR_CANDIDATES:
            cand = os.path.join(d, f"curtin-storage-{install_mode}.yaml")
            if os.path.isfile(cand):
                template_file = cand
                break

        if not template_file:
            print(f"FATAL: Curtin storage template curtin-storage-{install_mode}.yaml missing from live installer (checked {TEMPLATE_DIR_CANDIDATES}); aborting.", file=sys.stderr)
            sys.exit(1)

        with open(template_file, "r") as f:
            storage_yaml = yaml.safe_load(f)

        # Inject concrete resolved stable disk path and explicit root partition size
        for item in storage_yaml["storage"]["config"]:
            if item.get("type") == "disk" and item.get("id") == "disk-target":
                item["path"] = target_disk
            if item.get("type") == "partition" and item.get("id") == "part-root" and install_mode == "fresh":
                item["size"] = root_size

        # 3. Inject into /autoinstall.yaml and write back for Subiquity reload
        autoinstall_file = "/autoinstall.yaml"
        with open(autoinstall_file, "r") as f:
            data = yaml.safe_load(f) or {}

        if "autoinstall" not in data:
            data["autoinstall"] = {}
        data["autoinstall"]["storage"] = storage_yaml["storage"]

        with open(autoinstall_file, "w") as f:
            yaml.dump(data, f)
        print("Successfully injected storage configuration into /autoinstall.yaml")
        EOF
    ```
  * **Reference Curtin Storage Layout A (Design Specification for Fresh Bare-Metal Installation):**
    ```yaml
    storage:
      version: 2
      config:
        - id: disk-target
          type: disk
          path: /dev/disk/by-id/nvme-PLACEHOLDER  # Injected dynamically by early-commands
          ptable: gpt
          wipe: superblock-recursive
          preserve: false
        - id: part-esp
          type: partition
          device: disk-target
          size: 512MB
          flag: boot
          grub_device: true
          preserve: false
        - id: part-root
          type: partition
          device: disk-target
          size: 64GB              # Explicit sizing policy (not size: -1); leaves remaining capacity unallocated
          flag: linux
          preserve: false
        - id: part-certs
          type: partition
          device: disk-target
          size: 32MB
          flag: linux
          preserve: false
        - id: format-esp
          type: format
          fstype: fat32
          volume: part-esp
          preserve: false
        - id: format-root
          type: format
          fstype: ext4
          volume: part-root
          preserve: false
        - id: format-certs
          type: format
          fstype: ext4
          label: OLG_CERTS
          extra_options: ["-J", "size=4"]
          volume: part-certs
          preserve: false
        - id: mount-root
          type: mount
          device: format-root
          path: /
        - id: mount-esp
          type: mount
          device: format-esp
          path: /boot/efi
    ```
  * **Reference Curtin Storage Layout B (Design Specification for ISO Reinstallation with Partition Preservation):**
    ```yaml
    storage:
      version: 2
      config:
        - id: disk-target
          type: disk
          path: /dev/disk/by-id/nvme-PLACEHOLDER  # Injected dynamically by early-commands
          ptable: gpt
          preserve: true          # PRESERVED: Prohibits partition table wiping or re-creation
        - id: part-esp
          type: partition
          device: disk-target
          number: 1
          preserve: true          # Reuse verified existing Partition 1 (512MB ESP)
        - id: part-root
          type: partition
          device: disk-target
          number: 2
          preserve: true          # Reuse verified existing Partition 2 (Ubuntu RootFS)
        - id: part-certs
          type: partition
          device: disk-target
          number: 3
          preserve: true          # PRESERVED: Retain verified existing Partition 3 (32MB OLG_CERTS)
        - id: format-esp
          type: format
          fstype: fat32
          volume: part-esp
          preserve: false         # REFORMAT: Install clean EFI bootloader
        - id: format-root
          type: format
          fstype: ext4
          volume: part-root
          preserve: false         # REFORMAT: Install clean Ubuntu rootfs
        - id: mount-root
          type: mount
          device: format-root
          path: /
        - id: mount-esp
          type: mount
          device: format-esp
          path: /boot/efi
    ```
  * **Scope Boundaries (Included in PKI 2.0 vs. Deferred to Future Task):**
    - **Included in PKI 2.0 Scope:**
      - Dedicated factory identity storage and persistent GPT partition layout (`OLG_CERTS`).
      - Safe whole-disk ISO reinstallation with partition preservation regardless of credential state (post-boot Phase 2 validates credentials).
      - Storage preflight decision logic enforcing deterministic single-disk/stable-ID resolution, installer-media exclusion, and missing-label protection (`SUSPECTED_DAMAGED_FACTORY_PARTITION`).
      - Fail-closed security boundaries: duplicate `OLG_CERTS`, multiple eligible disks, non-canonical preservation layouts, or failed storage probes halt installation.
      - 3-partition geometry leaving remaining capacity unallocated and reserved for future persistence.
      - Reinstallation preservation compatibility that leaves unallocated space untouched and avoids destructive resizing of legacy layouts.
    - **Deferred to Dedicated Future Persistent Data Task:**
      - Creating a 4th GPT partition or mounting a persistent data filesystem.
      - Defining persistent application data directory structures (e.g. `/var/lib/olg/data` or `/opt/olg/data`).
      - Classifying application configurations, telemetry, logs, or databases that survive OS upgrades.
      - Persistent data backup, snapshot, and restore workflows.
      - Operating system / firmware upgrade orchestration.
      - Non-destructive online partition shrinking or migration tooling for older appliances deployed with full-disk rootfs layouts.
  * **Fail-Safe Integrity Check & Validation Scope:**
    - If the installer cannot deterministically identify the target disk, if multiple disks claim `OLG_CERTS`, or if partition boundaries overlap an existing `OLG_CERTS` volume, the installer must **fail closed and halt**, refusing to write to disk.
    - Curtin's `preserve: true` flags on `disk-target`, `part-certs`, and `format-certs` ensure that the factory identity partition is physically protected against formatting or table destruction during whole-disk ISO reinstallation.
    - **Test Validation Requirement:** The Curtin storage schemas and early-command dynamic injection logic documented above represent the architectural design specification for OLG. While syntactically aligned with Curtin V2 and Subiquity autoinstall lifecycle semantics, this storage automation must be formally validated in an automated Subiquity test harness across target NVMe and SATA SSD controllers as part of the installer implementation task before claiming production execution readiness.
* **REQ-OLG-STR-03.4 (Host Filesystem Mount Contract):**
  * In `/etc/fstab`, the persistent partition must be mounted by filesystem label:
    ```text
    LABEL=OLG_CERTS   /etc/olg/factory   ext4   defaults,ro,nofail   0   2
    ```
  * **Read-Only Enforced (`ro`):** Factory keys are mounted read-only to prevent tampering by root processes or container exploits. Remounted `rw` only during authorized factory commissioning.
* **REQ-OLG-STR-03.5 (Factory Reset Retention):**
  * When an appliance reset is executed (`/opt/olg/scripts/reset_appliance.sh`):
    - All operational certificates (`/etc/olg/device-certs/*`) and client configs (`/etc/olg/client/*`) are deleted.
    - `/etc/olg/factory/` remains untouched on `OLG_CERTS`.
    - On reboot, `startup_node.sh` detects the clean rootfs, detects the intact factory birth credentials, and automatically triggers initial EST enrollment.

---

### Phase 4: WAN Egress-Aware RFC 7030 EST Client (REQ-OLG-EST-04)

* **REQ-OLG-EST-04.1 (Native Go Implementation):**
  * Implemented as a compiled, standalone Go binary (`/opt/olg/tools/pki2_client`) on the Ubuntu host.
  * Must utilize native Go `crypto/tls`, `crypto/x509`, and `encoding/asn1`, eliminating brittle shell pipelines and `curl`/`openssl` subprocesses.
* **REQ-OLG-EST-04.2 (WAN Egress Readiness Gate):**
  * Because the Ubuntu host relies on VyOS for upstream SNAT routing, the EST client must verify full outbound Internet reachability before initiating network requests:
    1. Verify default route points to VyOS (`192.168.254.1`).
    2. Verify DNS resolution against public root servers or upstream ISP servers.
    3. Perform HTTPS connectivity probe to the resolved EST server endpoint.
  * If egress is unconfirmed, back off exponentially (2s, 4s, 8s ... up to 60s, timeout 5m) rather than failing immediately.
* **REQ-OLG-EST-04.3 (Dynamic EST Server Resolution & Precedence):**
  The EST server endpoint must be resolved using this strict priority order:
  1. **Administrative CLI / Environment Override:** Flag `--est-server <host:port>` or `$EST_SERVER`. Must take absolute precedence over all other discovery mechanisms.
  2. **DNS CAA Record Query:** When a controller FQDN is discovered, perform a DNS CAA query:
     ```sh
     dig +short CAA <controller_fqdn>
     ```
     Parse issue/issuewild declarations and extract declared EST server endpoints.
  3. **Birth CA Issuer Fallback:** Inspect the Issuer DN of `/etc/olg/factory/birth.crt`:
     * If matches `/OpenLAN Demo Birth CA/` $\rightarrow$ `qaest.certificates.open-lan.org:8001`
     * If matches `/OpenLAN Birth Issuing CA/` $\rightarrow$ `est.certificates.open-lan.org:443`
     * Default $\rightarrow$ `est.certificates.open-lan.org:443`
* **REQ-OLG-EST-04.4 (RFC 7030 Protocol Handling & RFC 8951 Wire-Encoding Specification):**
  * **Request Headers & Payload Wire Format (RFC 8951 Compliance):**
    - `POST /.well-known/est/simpleenroll` and `simplereenroll` must set `Content-Type: application/pkcs10`.
    - `Accept: application/pkcs7-mime; smime-type=certs-only, application/pkcs7-mime`.
    - **Payload Encoding:** Body must be a DER-encoded PKCS#10 Certificate Signing Request (CSR) represented in Base64 (RFC 4648) without PEM armor headers (no `-----BEGIN CERTIFICATE REQUEST-----`).
    - **RFC 8951 Header Decoupling:** In accordance with RFC 8951 (which updates RFC 7030 Section 4.2):
      - Clients and servers **MUST NOT** require the `Content-Transfer-Encoding: base64` HTTP header. Base64 payload encoding is mandatory independently of any transfer-encoding header.
      - Receivers must accept request/response bodies whether the `Content-Transfer-Encoding` header is present or absent (if present, it must be ignored).
      - Parsers must tolerate permitted RFC 4648 whitespace (e.g. CRLF, LF, spaces).
      - Malformed Base64, unexpected Content-Types, or invalid ASN.1 DER structures must be rejected with explicit error logging.
  * **Response Status Codes & Payload Parsing:**
    - **HTTP 200 (OK):** Validate `Content-Type: application/pkcs7-mime` (with or without `smime-type=certs-only`). Decode the Base64 response body, parse the DER CMS/PKCS#7 `SignedData` certs-only structure, and extract the issued candidate X.509 certificate.
    - **HTTP 202 (Accepted / Pending):** Parse `Retry-After` header (RFC 7231 / RFC 7030 Section 4.2.3). Log pending state, sleep for the specified duration (or default 60s), and re-poll endpoint without treating the delay as a fatal error.
    - **HTTP 4xx / 5xx:** Log error payload, back off exponentially, and fail cleanly.
  * **CA Chain Download (`/cacerts`) & Pinned Trust Anchor Policy:**
    - `GET /.well-known/est/cacerts`.
    - Accept: `application/pkcs7-mime; smime-type=certs-only`.
    - Decode Base64 payload and unpack PKCS#7 bundle.
    - **Trust-Anchor Policy (Pinned Root vs. EST `/cacerts`):** When `--operational-ca` (`OperationalCAPath`) or `/usr/share/olg/pki2/operational_roots.ca` is present, downloaded CA certificates from `/cacerts` are treated strictly as candidate intermediate certificates (`VerifyOptions.Intermediates`) and validated against that pinned root bundle. When no separate operational root bundle is configured, operational certificates are validated against the CA chain returned by the Birth-authenticated EST `/cacerts` endpoint (persisted in `operational.ca`) together with `/etc/olg/factory/birth.ca`.
* **REQ-OLG-EST-04.5 (Enrollment Authentication Contract):**
  * **`simpleenroll` (Initial Enrollment):** mTLS authenticated strictly using the **Birth Certificate** (`birth.crt`) and private key.
  * **`simplereenroll` (Renewal):** mTLS authenticated strictly using the **current, active Operational Certificate** (`operational.pem`) and private key.

---

### Phase 5: Cloud Discovery & VyOS WAN DHCP Option Relay (REQ-OLG-DISC-05)

* **REQ-OLG-DISC-05.1 (VyOS WAN DHCP Option Extraction, NATS Discovery Transport & State Validation):**
  * In VyOS, a `dhclient` exit hook (`/etc/dhcp/dhclient-exit-hooks.d/olg-discovery`) executes on every `BOUND`, `RENEW`, `REBIND`, `EXPIRE`, or `RELEASE` event on WAN bridge `br0`.
  * The hook parses CAPWAP Option 138 (IPv4) and Private Option 224 (FQDN string).
  * `vyos-nats-agent` publishes structured lease data to NATS JetStream KV bucket `discovery_state` under key `wan_dhcp`:
    ```json
    {
      "event_type": "BOUND",
      "wan_interface": "br0",
      "lease_ip": "203.0.113.15",
      "lease_expiry": 1789134000,
      "option_138": "198.51.100.10:15002",
      "option_224": "controller.enterprise.org:15002",
      "timestamp": 1789126800
    }
    ```
  * **NATS JetStream `discovery_state` KV Bucket Provisioning & Security Architecture (Finding 5):**
    1. **Bucket Creation Ownership:**
       - The host node orchestrator (`scripts/startup_node.sh` via `kv_config_init` / `pki_init`) owns the creation and lifecycle of the `discovery_state` KV bucket, executing before the VyOS VM or host discovery daemon starts.
       - Configuration:
         - Bucket name: `discovery_state` (backing JetStream stream: `KV_discovery_state`).
         - Description: `"OLG WAN DHCP Cloud Discovery State Bucket"`.
         - Storage: `jetstream.FileStorage` (persistent disk storage under `/opt/olg/data/nats`).
         - History: `5` (retains recent lease events for auditing).
         - TTL: `0` (retained until updated or invalidated by lease lifecycle state).
       - Idempotent provisioning: Uses `CreateOrUpdateKeyValue`. If the bucket already exists, it is accessed safely without data destruction.
       - Startup dependency & retry: Orchestrator probes NATS JetStream readiness (`MAX_PROBE_WAIT_SECS=20`); if unavailable, retries with backoff.
       - Existing `cfg_desired` bucket provisioning, permissions, and declarative templates remain completely unaffected.
    2. **Least-Privilege NATS Access Control (Two Distinct Roles):**
       - **Role A: VyOS Publisher (`vyos_agent.creds` under account `OLG`):**
         - Stored in `/etc/olg/guest-secrets/vyos_agent.creds` and exported read-only into VyOS.
         - Permitted subjects for DHCP discovery state:
           - Pub Allow: `$KV.discovery_state.wan_dhcp`, `$JS.API.STREAM.INFO.KV_discovery_state`, `$JS.API.DIRECT.GET.KV_discovery_state.>`, `$JS.ACK.KV_discovery_state.>`, `_INBOX.>`.
           - Sub Allow: `_INBOX.>` (along with existing command subscriptions).
         - Cannot write or alter any other keys in `discovery_state` or access unrelated KV buckets.
       - **Role B: Host Discovery Reader (`discovery.creds` / orchestrator user under account `OLG`):**
         - Stored in `/etc/olg/client/discovery.creds` (or orchestrator credentials).
         - Permitted subjects for reading/watching discovery state:
           - Sub Allow: `$KV.discovery_state.>`, `_INBOX.>`.
           - Pub Allow: `$JS.API.STREAM.INFO.KV_discovery_state`, `$JS.API.DIRECT.GET.KV_discovery_state.>`, `$JS.API.CONSUMER.CREATE.KV_discovery_state.>`, `$JS.API.CONSUMER.INFO.KV_discovery_state.>`, `$JS.API.CONSUMER.MSG.NEXT.KV_discovery_state.>`, `$JS.API.CONSUMER.DELETE.KV_discovery_state.>`, `$JS.ACK.KV_discovery_state.>`, `_INBOX.>`.
         - Read-only; cannot publish to `$KV.discovery_state.>` or execute stream administration.
    3. **Retained Lease Validation & Stale State Elimination:**
       - Storing in a NATS KV bucket enables persistent replay: if `pki2_discovery` restarts, it fetches the current active lease without waiting for a new DHCP cycle.
       - However, a retained record is not automatically a valid active lease. Before acting on `wan_dhcp`, `pki2_discovery` enforces:
         1. **Lifecycle Event Validation:** `event_type` must be `BOUND`, `RENEW`, or `REBIND`. If `event_type` is `EXPIRE` or `RELEASE`, the discovery daemon purges candidate endpoints and returns to `DISCOVER`.
         2. **Freshness & Expiry Audit:** Verifies `timestamp <= current_time < lease_expiry`. If `current_time >= lease_expiry`, the record is treated as stale/expired and discarded.
         3. **Interface Binding Check:** Verifies `wan_interface == "br0"`.
         4. **Changed Endpoint Detection:** If `option_138` or `option_224` changed from the previous lease, triggers re-validation / reconnection.
* **REQ-OLG-DISC-05.2 (Discovery State Machine & Priority Order):**
  The host discovery daemon (`/opt/olg/tools/pki2_discovery`) implements the 5-state FSM:
  `DISCOVER (0)` $\rightarrow$ `VALIDATING (1)` $\rightarrow$ `ONLINE (2)` $\rightarrow$ `OFFLINE (3)` $\rightarrow$ `ORPHAN (4)`.
  The discovery loop resolves controller endpoints in strict priority:
  1. **DHCP Option 224 / 138 (from NATS KV `discovery_state`):**
     - Option 224 (FQDN): Resolved via DNS, triggers EST enrollment, transitions to `VALIDATING`.
     - Option 138 (IP): See REQ-OLG-DISC-05.3.
  2. **Static Flash Gateway:** Check `/etc/olg/gateway.flash` or `cloud_gateway_url` in `/etc/olg/image_details.json`.
  3. **Standard Local FQDN:** Resolve `openwifi.wlan.local:15002`.
  4. **Cloud Discovery Service (CDS) HTTPS REST Redirector:**
     - Query: `https://discovery.open-lan.org/v1/devices/{SYS_SERIAL}` (or `discovery-qa.open-lan.org`).
     - **Architectural Ordering Invariant:** The discovery engine **must** execute EST `simpleenroll` to obtain `operational.pem` **before** querying CDS, because the CDS REST API mandates mTLS using an active Operational Certificate (`operational.pem` + private key + `operational.ca`) and rejects connections lacking one.
     - **EST Failure Handling on First Boot (Finding 5):** If the EST server is unreachable or enrollment fails on first boot (or following a factory reset / fresh ISO install where `operational.pem` does not exist), the discovery engine **cannot and must not proceed to CDS**. Attempting CDS queries without an operational certificate is structurally impossible and will fail with client certificate errors. In this scenario, the discovery engine must:
       1. Log `EST_BOOTSTRAP_PENDING` and block CDS redirector queries completely.
       2. Enter an exponential backoff retry loop (10s $\rightarrow$ 300s) attempting to resolve and reach the EST server (via CAA or Birth Issuer fallback).
       3. Continue evaluating local candidate discovery mechanisms (DHCP Option 138/224, Flash gateway, local FQDN) to detect whether a local enterprise controller or private EST endpoint is advertised.
       4. Transition to CDS queries **only after** EST `simpleenroll` successfully completes and delivers `operational.pem` and `operational.ca`.
* **REQ-OLG-DISC-05.3 (Option 138 TLS Security & Field Compatibility Policy):**
  * **Upstream Reality & Field Compatibility Challenge:** In many existing OpenWiFi and MangoCloud deployments, Option 138 delivers raw IP addresses, but cloud gateway TLS certificates are issued only for FQDNs or wildcards, lacking an `iPAddress` Subject Alternative Name (SAN). Blindly enforcing strict IP-SAN validation would immediately break existing field deployments upon upgrade to OLG.
  * **Two-Tier Security Policy:**
    1. **Strict Production Policy (Default):**
       - TLS server certificates must be verified against the discovered endpoint. For Option 138 IP endpoints, the server certificate must include a matching `iPAddress` SAN.
       - Alternatively, enterprise deployments should utilize DHCP Option 224 (FQDN), enabling standard DNS hostname validation.
       - If the certificate lacks a matching IP SAN, connection is refused.
    2. **Field / Legacy Compatibility Policy (`allow_insecure_ip_discovery: true`):**
       - To preserve operational continuity in deployments with FQDN-only certificates, administrators can explicitly configure `allow_insecure_ip_discovery: true` in `/etc/olg/hardware-profile.json` or `/etc/olg/client/config.json`.
       - When enabled, `hostname_validate: 0` is passed to `ucentral-client` (matching upstream OpenWiFi behavior), but the system emits an audible warning in logs (`SECURITY_WARNING: TLS hostname validation bypassed for Option 138 IP discovery`).
       - Automatic or silent fallback to unverified TLS is strictly prohibited—any bypass requires deliberate, auditable configuration.

---

### Phase 6: Microservice & Guest Consumption Pipeline (REQ-OLG-APP-06)

* **REQ-OLG-APP-06.1 (Self-Contained Credential Directory Structure & Isolation Boundaries):**
  * To prevent symlink traversal failures across Docker container namespaces and KVM VirtIO-FS mounts, `/etc/olg/device-certs/` must be a self-contained directory populated with real files.
  * **Strict Isolation of the Permanent Birth Key:**
    - The permanent factory birth key (`/etc/olg/factory/birth.key`) is stored exclusively on the dedicated `OLG_CERTS` partition, mounted read-only (`ro`) with mode `0400 root:root`.
    - The directory `/etc/olg/factory/` (mode `0700 root:root`) is **never** mounted into Docker or exported to VyOS. Neither consumer has any filesystem path to the physical factory storage.
    - `/etc/olg/device-certs/` is exported to Docker strictly read-only (`:ro`) and to VyOS VirtIO-FS strictly read-only (`<readonly/>`).

```text
/etc/olg/
├── factory/                    # Mode 0700 root:root (Mounted from LABEL=OLG_CERTS, ro)
│   ├── birth.key               # Factory Private Key (0400 root:root, permanent)
│   ├── birth.crt               # Factory Birth Certificate (0444 root:root, permanent)
│   ├── birth.ca                # Manually provisioned CA trust bundle (0444 root:root, permanent)
│   ├── serial.txt              # Commissioned device serial (0444 root:root; must match signed manifest.json)
│   ├── manifest.json           # Authoritative Hardware Manifest (0444 root:root)
│   └── manifest.sig            # Detached signature from Manufacturing Root (0444 root:root)
├── ca-bundle/                  # Mode 0755 root:root (Manufacturing verification key only; no provider CA certs in ISO)
│   └── manufacturing_root.pub  # Manufacturing manifest public key (0644 root:root)
├── device-certs/               # Mode 0755 root:root (VirtIO-FS & Docker Export Directory, RO to guests)
│   ├── operational.pem         # Actively provisioned operational cert (0644 root:root)
│   ├── operational.ca          # Full CA chain downloaded via EST (0644 root:root)
│   ├── key.pem                 # Isolated runtime private key (0600 root:root on host, ro to consumers)
│   ├── cert.pem                # In-directory relative symlink -> operational.pem
│   └── ca.pem                  # In-directory relative symlink -> operational.ca
└── client/
    ├── config.json             # Dynamic uCentral client configuration (0600 root:root)
    └── ucentral.creds          # Local NATS credentials (0600 root:root)
```

* **REQ-OLG-APP-06.2 (Key Delivery Architecture, Process Permissions & Residual Risk):**
  * **Consumer Process Ownership & Permissions Verification:**
    - On the Ubuntu host, `/etc/olg/device-certs/key.pem` is owned by `root:root` with mode `0600`.
    - **Docker `ucentral-client`:** The container process executes as UID 0 (`root`), permitting read access to `0600 root:root` files mounted via `:ro`. If user-namespace remapping (`userns-remap`) or non-root container execution (e.g. UID 1000) is enforced in hardened profiles, permissions must be set to `0640 root:olg` with corresponding GID mapping.
    - **VyOS `rtty`:** The daemon runs as `root` (UID 0) within the VyOS guest. VirtIO-FS exports with default root passthrough mapping, allowing guest UID 0 to read `0600 root:root` files over `<readonly/>` mounts.
  * **Model A (Default / Upstream Compatible - Private Key Reuse):**
    - Preserves upstream key-reuse behavior and is expected to maximize compatibility with deployed OpenLAN EST servers and Cloud Discovery Services.
    - The host lifecycle manager copies `/etc/olg/factory/birth.key` into `/etc/olg/device-certs/key.pem` with mode `0600 root:root`.
    - **Documented Residual Risk of Model A:** Read-only mounts (`:ro` and `<readonly/>`) protect against host file *modification* or *deletion*, but **do not protect against key extraction**. Any compromised consumer process with authorized read access to `key.pem` (`ucentral-client` or VyOS `rtty`) can read and exfiltrate the permanent factory birth key. If extracted, an attacker could impersonate the device during future EST `simpleenroll` requests.
  * **Model B (Target Security Architecture - Separate Operational Key):**
    - To eliminate the residual risk of Model A, Model B generates a distinct, disposable operational private key (`operational.key`) during EST CSR generation.
    - `operational.key` is placed at `/etc/olg/device-certs/key.pem` and rotated with operational certificates.
    - The permanent `birth.key` remains strictly isolated within `/etc/olg/factory/` and is never exposed to Docker or VyOS.
    - *Policy Constraint:* Model B is the target hardened architecture; Model A remains the active default pending server-side CA policy confirmation.
* **REQ-OLG-APP-06.3 (Docker uCentral Client Binding):**
  * In `config/docker-compose.yml`, `ucentral-client` mounts `/etc/olg/device-certs:/etc/olg/device-certs:ro`.
  * Dynamic configuration `/etc/olg/client/config.json` points to:
    - `tls.ca_file: "/etc/olg/device-certs/ca.pem"`
    - `tls.client_cert_file: "/etc/olg/device-certs/cert.pem"`
    - `tls.client_key_file: "/etc/olg/device-certs/key.pem"`
* **REQ-OLG-APP-06.4 (VyOS VirtIO-FS Guest Mounting & On-Demand RTTY Lifecycle):**
  * In `scripts/startup_node.sh`, the Libvirt domain XML exports `/etc/olg/device-certs` via VirtIO-FS tagged `device_certs` with `<readonly/>`.
  * In VyOS, `/usr/local/bin/vyos-nats-agent-prestart.sh` mounts `device_certs` to `/etc/olg/device-certs` and creates `/etc/rtty -> /etc/olg/device-certs`.
  * **On-Demand RTTY Execution Lifecycle:**
    - RTTY in VyOS (`routerarchitects/TIP-olg-server-vyos-client-natsagent`) does **not** run as a persistent systemd service. It is an on-demand utility invoked by `vyos-nats-agent` only when an interactive remote console session is requested by OpenWiFi Gateway (OWGW).
    - When not in active use, zero RTTY processes run in the guest VM.
  * **Authoritative Credential Paths & Path Precedence Contract:**
    - The authoritative credentials for RTTY are the shared operational credentials at `/etc/rtty/cert.pem` and `/etc/rtty/key.pem` (mapped via VirtIO-FS to host `/etc/olg/device-certs/`).
    - *Reviewer Finding on Existing Lookup Order:* Reviewer observation of `TIP-olg-server-vyos-client-natsagent` (`internal/actions/vyos_rtty.go`) identified that the current lookup checks: (1) `/etc/olg/secrets/`, (2) `/etc/rtty/`, (3) `/etc/olg/client/`. This precedence poses a defect where stale credentials in legacy fallback paths could silently override rotated operational credentials.
    - *Contract Requirement:* `/etc/rtty/cert.pem` and `/etc/rtty/key.pem` are strictly authoritative for all new RTTY sessions. Stale legacy fallback credentials must never override the active operational pair. If `/etc/rtty/` credentials are missing, corrupted, or unreadable, on-demand session launch must fail closed.
    - *Implementation Ownership:* The code modification to correct credential lookup precedence belongs in `TIP-olg-server-vyos-client-natsagent`, not this orchestrator documentation PR.

---

### Phase 7: Automated Lifecycle, Expiry Monitoring & Rollback (REQ-OLG-REN-07)

* **REQ-OLG-REN-07.1 (Hourly Expiry Audit):**
  * An automated systemd timer (`olg-pki-monitor.timer`) executes `/opt/olg/tools/pki2_client --mode check-expiry` once every hour.
  * Evaluates: `openssl x509 -checkend 2592000 -noout -in /etc/olg/device-certs/operational.pem` (30 days in production, 3 days in demo).
  * If validity is below threshold, triggers transactional re-enrollment.
* **REQ-OLG-REN-07.2 (Transactional 4-Phase Rotation Journal with Dual-Consumer Acknowledgment):**
  Certificate renewal must integrate into the appliance credential transaction journal (`/etc/olg/credential-generation.json`):
  1. **Phase 1 (Staging, Pre-Installation Validation & Durable Writes):**
     - EST client executes `simplereenroll`. Stages candidate files with `.tmp` suffixes in `/etc/olg/device-certs/`:
       `operational.pem.tmp`, `operational.ca.tmp`, `key.pem.tmp`.
     - **Mandatory Pre-Installation Cryptographic & Attribute Validation:** Prior to modifying the transaction journal or active certificates, the lifecycle manager performs strict validation on candidate files using native Go `crypto` and `crypto/x509`:
       1. **Algorithm-Independent Keypair Matching:** Derives the expected public key from `key.pem.tmp` via `crypto.Signer.Public()` and compares against candidate certificate `PublicKey` via standard public-key equality (`*rsa.PublicKey.Equal()` / `*ecdsa.PublicKey.Equal()` or DER-encoded `SubjectPublicKeyInfo` equality via `x509.MarshalPKIXPublicKey`). Supports both RSA (2048/4096-bit) and ECDSA (NIST P-256 / secp256r1). RSA-only modulus matching (`openssl rsa -modulus`) is prohibited.
       2. **Authoritative Root Verification:** Evaluates certificate path validation using native Go `x509.Certificate.Verify` with `VerifyOptions.Roots` loaded from `--operational-ca` / `/usr/share/olg/pki2/operational_roots.ca` when pinned, or from `operational.ca.tmp` + `/etc/olg/factory/birth.ca` when no separate operational root bundle is configured.
       3. **Key Usage & EKU check:** Verifies `KeyUsage` contains `digitalSignature` (and `keyEncipherment` if RSA), and `ExtendedKeyUsage` contains `clientAuth` (`x509.ExtKeyUsageClientAuth`).
       4. **Validity window check:** `notBefore <= current_time < notAfter`.
       5. **Subject CN check:** Subject `CN` matches authoritative device serial from `manifest.json`.
     - **Staging Rejection Invariant (Finding 8):** If ANY of these pre-installation checks fail (e.g. invalid signature, missing `clientAuth` EKU, serial mismatch, or modulus divergence), candidate files are **immediately unlinked** (`rm -f *.tmp`). The defective certificate is **rejected during staging, before installation**. The transaction journal NEVER transitions to `PREPARED` or `FILES_INSTALLED`. Existing active credentials remain completely untouched, consumer daemons are NOT restarted, and the event is logged to telemetry as `CANDIDATE_CERT_CRYPTOGRAPHIC_REJECTION`.
     - Only upon passing all cryptographic checks are candidate files committed durably via `fsync()` before proceeding to Phase 2.
  2. **Phase 2 (Snapshot & PREPARED):**
     - Snapshots current active files to `.prev` copies.
     - Writes transaction journal: `state: "PREPARED"`, `generation: N+1`, `participants: ["operational.pem", "operational.ca", "key.pem"]`.
     - Executes `fsync()` on journal file and parent directory.
  3. **Phase 3 (Atomic Installation & Directory Sync):**
     - Atomically renames `.tmp` files over active targets via `renameat2` / atomic `mv`.
     - Opens `/etc/olg/device-certs/` directory descriptor and executes `fsync()` on the directory to ensure directory metadata is committed durably to disk.
     - Updates journal state to `FILES_INSTALLED` and fsyncs journal.
  4. **Phase 4 (Dual-Consumer Signaling & Structured Verification Probes):**
     - **Probe 1 (Docker uCentral Structured Generation Acknowledgment):**
       - Restarts container: `docker restart ucentral-client`.
       - Structured status check: Rather than relying on fragile free-form string matching in container logs, the orchestrator queries `ucentral-client`'s structured telemetry on NATS subject `status.ucentral.connection` (or local health endpoint `/healthz`).
       - Verification criteria: Confirms `{"state": "connected", "cert_generation": N+1}` and zero authorization violations within a 15-second probe window.
     - **Probe 2 (VyOS Guest Credential-Readiness Verification):**
       - Because RTTY is an on-demand process rather than a persistent service (`rtty.service`), rotation does **not** require an active RTTY session, systemd service restart, or live RTTY TCP socket verification.
       - The orchestrator executes a structured guest credential-readiness verification via QEMU Guest Agent (QGA) or agent-local status check:
         1. Verifies guest can access the read-only VirtIO-FS mount at `/etc/rtty/`.
         2. Verifies `/etc/rtty/cert.pem` contains the generation $N+1$ leaf certificate (matching the staged leaf SHA-256 fingerprint).
         3. Verifies `/etc/rtty/key.pem` is readable by UID 0 (`root` passthrough).
         4. Verifies algorithm-neutral public key correspondence between `/etc/rtty/cert.pem` and `/etc/rtty/key.pem`.
         5. Reports successful guest credential readiness to the lifecycle manager.
       - *Crucial Distinction:* This probe verifies **guest credential readiness**, not an active RTTY TLS connection. No active RTTY process or session is required.
     - **Active RTTY Session Behavior:**
       - Any pre-existing RTTY session established prior to rotation continues uninterrupted using its existing TLS socket until closed naturally.
       - Any newly spawned on-demand RTTY session launched after Phase 3 automatically consumes the generation $N+1$ credentials from `/etc/rtty/`, validated by OWGW on connect.
       - Zero dataplane interruption and no VyOS VM reboot is required.
     - **Commit Transition:** Once **Probe 1 (live uCentral activation)** and **Probe 2 (guest credential readiness)** both succeed, the transaction journal transitions to `COMMITTED`, followed by unlinking `.prev` snapshots and an `fsync()` on directory buffers. The lifecycle manager does **not** block rotation waiting for an on-demand RTTY session that may not exist.
* **REQ-OLG-REN-07.3 (Decoupled Rollback & Crash Recovery):**
  * **Cold-Boot Crash Recovery:** If power is lost at any point during `PREPARED` or `FILES_INSTALLED`, `startup_node.sh` on subsequent boot detects non-committed journal state, restores the `.prev` snapshot files, executes `fsync()` on directory buffers, transitions state to `ROLLBACK_COMPLETED`, and restarts daemons cleanly.
  * **Operational Handshake Failure vs. Transient Outage Decoupling:**
    - Because cryptographic defects (signatures, EKU, modulus) are intercepted and rejected during Phase 1 staging, Phase 4 activation probes monitor **operational mTLS handshakes** on persistent services (e.g. uCentral controller connection) and **guest credential readiness** on VyOS. If Probe 1 fails due to an operational handshake rejection (controller-side CRL/OCSP revocation or account de-authorization) or Probe 2 fails due to guest filesystem unreachability, the orchestrator triggers immediate rollback to `.prev`.
    - **Transient Outage Invariant:** If Probe 1 fails solely because the upstream WAN or cloud controller is temporarily unreachable (network outage), the system **must not** roll back validly enrolled certificates. It remains in `FILES_INSTALLED` and retries connection probes once WAN egress is restored.
* **REQ-OLG-REN-07.4 (Zero-Downtime VyOS Routing):**
  * Certificate rotation updates **must never** restart the VyOS VM, reload dataplane bridges, or interrupt WAN/LAN packet forwarding. All certificate updates are strictly confined to user-space management daemons.

---

### Phase 8: Appliance Builder & Declarative Manifest Integration (REQ-OLG-BLD-08)

* **REQ-OLG-BLD-08.1 (`build.yaml` Manifest Schema Extension):**
  The declarative build manifest schema must be extended with the `pki2` configuration block:
  ```yaml
  pki2:
    enabled: true
    environment: "production" # production | qa | development
    est_url: "https://est.certificates.open-lan.org:443"
  ```
* **REQ-OLG-BLD-08.2 (ISO Installer Integration):**
  * `build.sh` packages the compiled `pki2_client` and `pki2_discovery` Go binaries into `/opt/olg/tools/`.
  * `finish_install.sh` enables `olg-pki-discovery.service` and `olg-pki-monitor.timer`.
  * `finish_install.sh` configures the `/etc/fstab` entry for `LABEL=OLG_CERTS`.
* **REQ-OLG-BLD-08.3 (Downgrade Prevention Check):**
  * In the OLG host upgrade pipeline, ensure that update packages inspect the target image metadata for `"pki2_supported": true`.
  * Upgrades to legacy images lacking PKI 2.0 support must be rejected to prevent isolating the appliance from cloud orchestration.

---

## 5. Software Architecture Design & Code Structure

```text
olg-ubuntu-orchestrator/
├── tools/
│   ├── pki_init.go                 # [Existing] Local NATS PKI & JWT generator
│   ├── kv_config_init.go           # [Existing] NATS KV configuration seeder
│   ├── pki2_client.go              # [NEW] RFC 7030 EST client (simpleenroll, simplereenroll, cacerts)
│   └── pki2_discovery.go           # [NEW] Multi-source cloud discovery daemon & FSM
├── config/
│   ├── ucentral_client_template.json # [Existing] Dynamic /etc/olg/device-certs/ consumer
│   └── docker-compose.yml          # [Existing] ucentral-client mounting device-certs:ro
├── scripts/
│   ├── startup_node.sh             # [Existing] Phase 4 & 7 updated for PKI 2.0 gating
│   └── reset_appliance.sh          # [Existing] Reset script preserving OLG_CERTS
└── systemd/
    ├── olg-orchestrator.service    # [Existing] Master local boot orchestrator (local readiness only)
    ├── olg-pki2.service            # [NEW] Independent PKI 2.0 & cloud onboarding lifecycle service
    ├── olg-pki-discovery.service   # [NEW] Background cloud discovery daemon
    └── olg-pki-monitor.timer       # [NEW] Hourly certificate expiration timer
```

### 5.1 Component Responsibilities
* **`olg-orchestrator.service` (`scripts/startup_node.sh`):** Owns **local readiness only** (factory verification, hardware/interface mapping, NATS, VFIO binding, and VyOS startup/reconciliation). Cloud/EST/Docker isolation failures never fail or restart `olg-orchestrator.service`; instead it records `/run/olg/local-state.json` (`READY`) and `/run/olg/boot-pki2-context.json` and triggers `olg-pki2.service` asynchronously.
* **`olg-pki2.service` (`pki2_client --mode lifecycle`):** Independently supervised service (`Type=simple`, `Restart=on-failure`) owning cloud onboarding:
  - Enforces single-worker locking (`/run/olg/pki2-lifecycle.lock`) and verifies current-boot factory identity (`factory_verified == true`) and bounded `ucentral-client` isolation (`ISOLATION_FAILURE` retries independently with backoff without affecting VyOS).
  - Reuses valid existing operational credentials on reboot without contacting EST.
  - Performs WAN-aware EST enrollment with durable HTTP `202` state (`/etc/olg/device-certs/pending-enroll.json`, preserving the same CSR and `Retry-After` across restarts/600s+), exponential backoff (capped at 60s) for transient errors (WAN/DNS/503/timeout), and immediate park (`ENROLLMENT_BLOCKED`) for permanent errors (`400/401/403/404`, invalid cert, invalid factory identity).
  - Exposes separated diagnostics via `/run/olg/local-state.json`, `/run/olg/cloud-state.json`, and `pki2_client --mode status`.
  - **Reset interaction (`scripts/reset_appliance.sh`):** Reset sets `/run/olg/reboot-required`, acquires `/run/olg/orchestrator.lock`, stops `olg-pki2`, `olg-orchestrator`, and `ucentral-client`, and clears `/etc/olg/device-certs/*` (including `pending-enroll.json`) and `/run/olg/{boot-pki2-context,cloud-state,local-state}.json`. In-flight EST responses check `/run/olg/reboot-required`, context cancellation, and `boot_id` before installing credentials or starting `ucentral-client`.
* **`tools/pki2_client.go`:** Native Go CLI implementing RFC 7030 EST, lifecycle supervision (`--mode lifecycle`), and separated diagnostics (`--mode status`).
* **`tools/pki2_discovery.go`:** Native Go daemon. Subscribes to NATS JetStream bucket `discovery_state` for WAN DHCP options, runs the 5-state discovery FSM, queries DNS CAA records, coordinates EST enrollment, updates `/etc/olg/client/config.json`, and manages Docker container lifecycles.
* **VyOS DHCP Hook (`/etc/dhcp/dhclient-exit-hooks.d/olg-discovery`):** Shell hook executed by `dhclient` inside VyOS. Captures Options 138 and 224, writing them to a shared state file.
* **`vyos-nats-agent`:** Reads the DHCP state file and publishes updates to NATS JetStream KV bucket `discovery_state`.

---

## 6. Failure Recovery & Edge Case Matrices

| Failure Scenario | Immediate System Reaction | Recovery / Fallback Behavior | Final Security State |
| :--- | :--- | :--- | :--- |
| **Upstream WAN Down at Boot** | VyOS WAN DHCP fails; host egress gate detects no connectivity. | Backs off exponentially (2s–60s). Retries indefinitely; does not halt local routing. | Safe waiting. No insecure bypass. |
| **DNS Resolution Failure** | CAA and FQDN lookups fail. | Falls back to Birth CA Issuer string to select default OpenLAN EST server. | Uses authenticated IP/FQDN from fallback. |
| **EST Server Unreachable (First Boot / Fresh Install)** | mTLS handshake to EST server times out; no operational cert exists on disk. | **CDS lookup is strictly blocked** (CDS requires operational cert). Enters exponential backoff (10s–300s) retrying EST resolution. Continues polling local options (DHCP 138/224, Flash, local FQDN). | Fails closed in `DISCOVER`. Prevents unauthenticated redirector queries. |
| **EST Server Unreachable (Subsequent Boot / Reconnect)** | EST renewal fails; existing valid operational certificate present in `/etc/olg/device-certs/`. | Continues using active operational cert for controller mTLS and CDS redirector queries; retries renewal on next hourly schedule. | Preserves active cloud session without downtime. |
| **Defective Candidate Certificate (Invalid Signature / EKU)** | Mock or rogue EST returns candidate cert with invalid signature, missing `clientAuth` EKU, or key mismatch. | Pre-installation validation in Phase 1 rejects candidate immediately; unlinks `.tmp` files. Active certs untouched; zero consumer restarts. | Fails closed during staging. Prevents defective certificate installation. |
| **EST Returns HTTP 202** | Server returns `Retry-After: 120`. | Client parses header, logs `EST_ISSUANCE_PENDING`, sleeps 120s, re-checks. | Clean RFC 7030 compliance. |
| **EST Rejects Enrollment (403)**| EST server rejects CSR (e.g. unknown serial).| Halts onboarding, logs `ENROLLMENT_REJECTED`, emits NATS telemetry alert. | Fails closed. Prevents rogue onboarding. |
| **CDS Redirector Down** | mTLS query to `discovery.open-lan.org` fails. | Transitions to `ORPHAN` state after 4 hours; restarts discovery loop. | Retains operational cert; re-scans. |
| **Operational Cert Expired** | Cert validity $< 0$; cloud rejects WebSocket. | Daemon invokes EST `simplereenroll` using active cert (or `simpleenroll` fallback).| Restores connection upon issuance. |
| **Power Loss During Rotation** | Power cut during `FILES_INSTALLED` state. | On next boot, `startup_node.sh` journal recovery restores `.prev` snapshot. | Automated crash recovery restores previous valid certificate generation. |
| **Corrupted `OLG_CERTS` Volume** | Filesystem unmountable; missing `birth.key`. | System halts boot, logs `FACTORY_IDENTITY_CORRUPT`, refuses network startup. | Fails closed. Requires re-commissioning. |
