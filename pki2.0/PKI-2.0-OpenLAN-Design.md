# OpenLAN PKI 2.0 Reference Architecture & Upstream Implementation Analysis

---

## 1. Executive Summary: What is PKI 2.0 in OpenWiFi?

In OpenWiFi and the broader **Telecom Infra Project (TIP) / OpenLAN** initiative, **PKI 2.0** represents a comprehensive overhaul of device identity, trust infrastructure, and certificate lifecycle management.

### Historical Context & Motivation
* **Legacy PKI 1.0 Deprecation:** The initial implementation relied on DigiCert-issued certificates and a legacy `firstcontact` daemon. As PKI 1.0 certificates approached expiration and end-of-life, the TIP community designed a modern, multi-vendor, long-term cryptographic foundation.
* **OpenLAN Trust Model:** TIP partnered with **Insta** as the official managed PKI provider, establishing an **OpenLAN Root CA** with a 20-year lifetime and dedicated subordinate issuing CAs (*OpenLAN Birth CA*, *Device CA*, and *Server Issuing CA*).
* **Decoupled Architecture:** PKI 2.0 decouples controller discovery from the Certificate Authority, introducing the **Cloud Discovery Service (CDS)** and **RFC 7030 EST (Enrollment over Secure Transport)**.
* **Two-Certificate Lifecycle:** Devices distinguish between a factory-installed, long-lived **Birth Certificate** (hardware root of trust) and a dynamically provisioned, short-lived **Operational Certificate** (used for day-to-day controller communication and mTLS).

---

## 2. Upstream Architecture & Certificate Hierarchy

```text
                       +--------------------------------------------------+
                       |           OPENLAN ROOT CA (20-Year Trust)        |
                       +--------------------------------------------------+
                                                  |
                       +-------------------------+------------------------+
                       |                                                  |
                       v                                                  v
      +-----------------------------------+             +-----------------------------------+
      |      OpenLAN Birth Issuing CA     |             |    OpenLAN Device / Server CA     |
      +-----------------------------------+             +-----------------------------------+
                       |                                                  |
           [Factory Injection]                                 [Dynamic RFC 7030 EST]
                       |                                                  |
                       v                                                  v
      +-----------------------------------+             +-----------------------------------+
      |        BIRTH CERTIFICATE          |             |      OPERATIONAL CERTIFICATE      |
      | - /etc/ucentral/cert.pem          |             | - /etc/ucentral/operational.pem   |
      | - /etc/ucentral/key.pem           |             | - /etc/ucentral/operational.ca    |
      | - CN = Device Serial / MAC        |             | - CN = Device Serial / MAC        |
      | - Validity: 10–20 Years           |             | - Validity: 1–5 Years             |
      | - Purpose: Authenticate to EST    |             | - Purpose: mTLS to Cloud Gateway, |
      |   server simpleenroll only        |             |   rtty, & CDS lookup              |
      +-----------------------------------+             +-----------------------------------+
```

| Certificate / Key | Upstream Path | Issued By | Upstream Purpose |
| :--- | :--- | :--- | :--- |
| **Birth Private Key** | `/etc/ucentral/key.pem` | Factory Line Injection | Permanent private key generated during manufacturing. |
| **Birth Certificate** | `/etc/ucentral/cert.pem` | *OpenLAN Birth Issuing CA* (or *Demo Birth CA*) | Hardware identity certificate; Subject CN is the device Serial/MAC. Used solely for client mTLS to the EST server during enrollment. |
| **Operational Certificate** | `/etc/ucentral/operational.pem` (or `<controller-fqdn>.pem`) | *OpenLAN Device Issuing CA* | Dynamically issued post-boot via EST `simpleenroll`. Used for secure WebSocket connection to controller, `rtty`, and CDS lookups. |
| **Operational CA Chain** | `/etc/ucentral/operational.ca` (or `<controller-fqdn>.ca`) | OpenLAN Root / Sub CAs | Retrieved via EST `/.well-known/est/cacerts`. Used to validate controller TLS certificates. |
| **Trust Bundles** | `/etc/ucentral/insta.pem`, `/etc/ucentral/openlan.pem` | OpenLAN Root CA / Legacy TIP CA | Bundled into firmware (`tip-defaults`) so the device trusts EST and CDS endpoints. |

---

## 3. Source-Code Verification of Upstream Implementation

An in-depth inspection of the upstream `wlan-ap` source code in `feeds/tip/` reveals the concrete mechanisms implementing PKI 2.0.

```text
wlan-ap/feeds/tip/
├── certificates/         # Hardware partition mounting, flash storage & early-boot migration
│   ├── files/usr/bin/mount_certs       # Board-specific mounting, dual-bank fallback, squashfs/UBI
│   ├── files/usr/bin/store_certs       # Writes operational certs to flash/devinfo/insta partitions
│   └── files/etc/init.d/early_boot     # S09 boot script restoring certs to /etc/ucentral
├── cloud_discovery/      # Discovery daemon & RFC 7030 EST client
│   ├── files/usr/bin/est_client        # ucode script implementing RFC 7030 EST client
│   ├── files/usr/bin/cloud_discovery   # ucode daemon running discovery finite state machine
│   ├── files/usr/share/ucentral/cloud_discovery.uc # udhcpc hook for DHCP Options 138 & 224
│   └── files/etc/udhcpc.user.d/cloud_discovery    # Hook invocation script
└── tip-defaults/         # Ships insta.pem & openlan.pem CA bundles
```

### 3.1 Factory Birth Identity & Provisioning
* **Verified Code Behavior:** The factory birth key and certificate are located at `/certificates/key.pem` and `/certificates/cert.pem` on persistent storage (UBI, eMMC, or SquashFS MTD).
* **Early Boot Synchronization:** Script `early_boot` (init level `S09`) executes `/usr/bin/mount_certs` and invokes `copy_certificates()`, copying `/certificates/*.pem` and `*.ca` into `/etc/ucentral/` with ownership `root:network` and mode `0440`.
* **Identity Check (`check_cert`):** `est_client check` executes:
  ```sh
  openssl x509 -in /etc/ucentral/cert.pem -noout -subject -nameopt multiline | grep commonName | awk '{ print $3 }'
  ```
  It compares the lowercase CN against `uci get ucentral.config.serial`. If mismatched, it exits non-zero.

### 3.2 Private Key Reuse for Operational Certificates
* **Verified Code Behavior:** In `est_client`, the function `generate_csr()` reuses the **birth private key** `/etc/ucentral/key.pem` to generate the CSR:
  ```sh
  openssl req -subj "${subject}" -new -key /etc/ucentral/key.pem -out /tmp/csr.p10
  ```
* **No Separate Operational Key:** The upstream codebase contains no logic for generating a distinct operational private key. Both the birth certificate and operational certificate share the exact same private key.
* **Architectural Implications & Residual Extraction Risk:** While reusing the factory birth key preserves upstream key-continuity behavior and is expected to maximize compatibility with deployed OpenLAN EST servers and Cloud Discovery Services, it introduces an inherent security compromise: the permanent birth private key must be exposed as a runtime key to consumer services (such as `ucentral-client` or VyOS `rtty`). In containerized and virtualized environments, read-only filesystem mounts (`:ro` and `<readonly/>`) prevent host file *modification* or *deletion*, but **do not protect against key extraction** if a consumer process is compromised. If extracted, an attacker could impersonate the device during future EST `simpleenroll` requests. Consequently, while Model A (key reuse) is retained as the default to ensure upstream interoperability, a decoupled operational key architecture (Model B) is defined as the forward-compatible target architecture.

### 3.3 Dynamic EST Server Discovery & Precedence
* **Verified Code Behavior:** In `est_client`, the EST server is resolved as follows:
  1. `discover_est_server_via_caa()` executes a DNS CAA lookup on the controller hostname extracted from `/tmp/cloud.json`:
     ```sh
     dig @localhost ${controller_fqdn} CAA +short | cut -d'"' -f2
     ```
  2. Fallback to Birth Certificate Issuer: If no CAA record is found, `est_client` parses `/etc/ucentral/cert.pem`:
     * If Issuer matches `/OpenLAN Demo Birth CA/` $\rightarrow$ `qaest.certificates.open-lan.org:8001`
     * If Issuer matches `/OpenLAN Birth Issuing CA/` $\rightarrow$ `est.certificates.open-lan.org:443`
     * Else $\rightarrow$ defaults to `est.certificates.open-lan.org`.
* **Observed Code Limitation / Precedence Bug:** `est_client` sets `if (getenv('EST_SERVER')) est_server = getenv('EST_SERVER');` at global scope (line 92). However, functions `call_est_server()` and `load_operational_ca()` call `set_est_server()`, which unconditionally executes the CAA lookup and issuer fallback, **overwriting the `EST_SERVER` environment variable**.

### 3.4 RFC 7030 EST Client Implementation (`est_client`)
* **`simpleenroll`:**
  * Extracts Subject from `/etc/ucentral/cert.pem`.
  * Generates PKCS#10 CSR without armor headers (`/tmp/csr.nohdr.p10`).
  * Executes `curl` over mTLS authenticated by the Birth Certificate:
    ```sh
    curl -m 10 -X POST https://${est_server}/.well-known/est/simpleenroll \
         -d @/tmp/csr.nohdr.p10 -H "Content-Type: application/pkcs10" \
         --cert /etc/ucentral/cert.pem --key /etc/ucentral/key.pem \
         --cacert /etc/ucentral/insta.pem -o /tmp/operational.nohdr.p7
    ```
  * Converts PKCS#7 to PEM using `openssl pkcs7 -outform PEM -print_certs`.
* **`load_operational_ca` (`/cacerts`):**
  * Queries `GET https://${est_server}/.well-known/est/cacerts`.
  * Authenticates using the newly acquired operational certificate: `--cert /etc/ucentral/${cert_prefix}.pem --key /etc/ucentral/key.pem --cacert /etc/ucentral/insta.pem`.
  * Appends `/etc/ucentral/openlan.pem` to the downloaded CA chain (`operational.ca`).
* **`simplereenroll`:**
  * Contacts `POST https://${est_server}/.well-known/est/simplereenroll`.
  * Authenticates using the **current operational certificate** (`--cert /etc/ucentral/${cert_prefix}.pem --key /etc/ucentral/key.pem`).
  * Calls `store_certs` to persist to flash and restarts uCentral client.
* **Observed Protocol Gaps:**
  * Upstream `est_client` uses a fixed 10-second curl timeout (`-m 10`).
  * It does not parse or handle HTTP 202 (Accepted) with `Retry-After` headers as defined in RFC 7030 Section 4.2.3.
  * It assumes HTTP 200 with raw PKCS#7 content; any non-zero exit from `curl` is treated as an immediate hard failure.
  * **RFC 8951 Wire-Encoding Gap:** Upstream shell script relies on curl with raw file posts without adhering to RFC 8951 Base64 transfer-encoding decoupling, content-type parameter parsing (`smime-type=certs-only`), or Base64 whitespace tolerance.
  * **Trust Anchor Gap:** Upstream unconditionally appends `openlan.pem` to downloaded `/cacerts` payloads without evaluating intermediate path validity against pinned root trust anchors.

### 3.5 Cloud Discovery State Machine (`cloud_discovery`)
* **State Machine States:** `DISCOVER (0)`, `VALIDATING (1)`, `ONLINE (2)`, `OFFLINE (3)`, `ORPHAN (4)`.
* **Enrollment Ordering Relative to CDS (Crucial Finding):**
  In `interval_handler()` of `cloud_discovery`:
  ```javascript
  discovery_method = DISCOVER_DHCP;
  if (!is_discover_method_blacked() && discover_dhcp())
      return;

  if (system('/usr/bin/est_client enroll'))
      return;

  discovery_method = DISCOVER_FLASH;
  if (!is_discover_method_blacked() && !discover_flash())
      return;

  discovery_method = DISCOVER_FQDN;
  if (!is_discover_method_blacked() && discover_standard_fqdn())
      return;

  discovery_method = DISCOVER_LOOKUP;
  redirector_lookup();
  ```
  **Verification:** The code explicitly calls `/usr/bin/est_client enroll` **before** attempting `DISCOVER_FLASH`, `DISCOVER_FQDN`, or `DISCOVER_LOOKUP` (CDS redirector).
  **Reason:** The CDS redirector query (`redirector_lookup()`) executes:
  ```sh
  curl -k --cert /etc/ucentral/operational.pem --key /etc/ucentral/key.pem \
          --cacert /etc/ucentral/operational.ca https://${cds_server}/v1/devices/${serial}
  ```
  The CDS REST API mandates mTLS using the **Operational Certificate**. Thus, operational enrollment is an absolute prerequisite to CDS redirector querying.
* **Verified Code Reality for EST Failure (Finding 5):**
  Notice the guard in `interval_handler()`:
  ```javascript
  if (system('/usr/bin/est_client enroll'))
      return;
  ```
  In ucode/C, `system()` returns the command exit code (0 on success, non-zero on failure). When `est_client enroll` fails (returns non-zero), `interval_handler()` **returns immediately**. It never executes `redirector_lookup()`.
  This confirms that upstream code explicitly prevents CDS lookups when EST enrollment has not succeeded. On a freshly booted or factory-reset device where `operational.pem` does not exist, proceeding to CDS is both impossible (CDS mandates client mTLS with `operational.pem`) and explicitly halted by code.

### 3.6 DHCP Options 138/224 and Hostname Validation Bypass
* **Option 138 (CAPWAP AC IPv4):** Extracted by `cloud_discovery.uc`. When present:
  ```javascript
  cloud.dhcp_server = dhcp[0];
  cloud.dhcp_port = dhcp[1] ?? 15002;
  cloud.no_validation = true;
  ```
* **Option 224 (Private FQDN:port):** Extracted by `cloud_discovery.uc`. Does not set `no_validation`.
* **Security Finding (`no_validation = true`) & Real-World Compatibility:**
  When Option 138 is received, `cloud_discovery` writes `hostname_validate: 0` into `/etc/ucentral/gateway.json`. This tells `ucentral-client` to disable TLS hostname verification. In upstream deployments, this was done because many existing field controllers present certificates issued for FQDNs without an `iPAddress` SAN matching Option 138's raw IP. However, because DHCP is an unauthenticated broadcast protocol, this creates an active Man-In-The-Middle (MITM) vulnerability if an attacker injects a rogue DHCP Option 138. OLG enforces **strict TLS hostname/IP-SAN verification only** and does **not** support any IP-SAN bypass toggle. Deployments with FQDN-only certificates must use Option 224 (FQDN), DNS, or CDS.

### 3.7 Periodic Expiry Monitoring & Rotation
* **Interval:** Scheduled via `uloop.interval(3600000, expiry_handler)` (runs hourly).
* **Expiry Check:** Evaluates `openssl x509 -checkend ${threshold} -noout -in /etc/ucentral/operational.pem`.
  * Production threshold: 1 year (`31536000` seconds).
  * Demo threshold: 3 days (`259200` seconds).
* **Re-enrollment Action:** Calls `trigger_reenroll()`, runs `est_client reenroll`, executes `/etc/init.d/ucentral stop`, and transitions state to `DISCOVER`.

---

## 4. Implementation Classification Matrix

To maintain rigorous architectural clarity, all observed PKI 2.0 mechanisms are classified below:

| Mechanism | Upstream Code Reality | Documented TIP Policy | OLG Architectural Requirement | Classification |
| :--- | :--- | :--- | :--- | :--- |
| **Two-Certificate Hierarchy** | Separate Birth & Operational certs | Decouple factory identity from controller | Preserve model; host lifecycle manager | **Verified Upstream Implementation** |
| **Birth Key Reuse** | `generate_csr()` uses `/etc/ucentral/key.pem` | Single hardware root of trust | Preserves upstream key-reuse behavior and is expected to maximize compatibility; support separate key model if CA permits | **Verified Upstream Implementation** |
| **EST Server CAA Lookup** | `dig CAA +short` on controller FQDN | Enterprise dynamic EST discovery | Retain DNS CAA lookup on host | **Verified Upstream Implementation** |
| **EST_SERVER Precedence** | Overwritten by `set_est_server()` | Admin environment override | Fix precedence: Admin override > CAA > Issuer | **Upstream Limitation / OLG Fix** |
| **Enrollment before CDS** | `est_client enroll` called before CDS; fails exit if enroll fails | CDS authenticated via operational cert | Enforce bootstrap order: Egress $\rightarrow$ EST $\rightarrow$ CDS. If EST fails on first boot, CDS query is blocked; retry EST with backoff | **Verified Upstream Implementation** |
| **Option 138 Validation** | Sets `no_validation = true` | Supports IP-based CAPWAP controllers | Strict TLS default (IP-SAN); explicit legacy toggle | **Security Risk / OLG Hardening** |
| **Birth Identity Validation** | Only checks CN == serial | Hardware identity protection | Validate cert chain, validity, key match, DMI serial | **Upstream Limitation / OLG Hardening** |
| **EST HTTP 202 Handling** | Missing; fails on non-200 | RFC 7030 Section 4.2.3 compliance | Add full HTTP 202 & `Retry-After` handling | **RFC Gap / OLG Hardening** |
| **RFC 8951 Wire Encoding** | Relies on raw curl without header decoupling | RFC 7030 updated by RFC 8951 | Decouple Content-Transfer-Encoding header, mandatory Base64, whitespace tolerance | **RFC Gap / OLG Hardening** |
| **Trust Anchor Isolation** | Promotes downloaded /cacerts directly | Authoritative root validation | Downloaded /cacerts treated strictly as candidate intermediates; verified against pinned roots | **Security Risk / OLG Hardening** |
| **Certificate Persistence** | Board-specific MTD/UBI/U-Boot env | Hardware partition survival | Dedicated GPT partition (`LABEL=OLG_CERTS`) | **OLG-Specific Adaptation** |
| **Consumer Distribution** | Monolithic local `/etc/ucentral/` | Local daemon consumption | Multi-entity sync (Docker bind + VirtIO-FS) | **OLG-Specific Adaptation** |

---

## 5. Security & Architectural Limitations of Upstream

1. **Unauthenticated Option 138 TLS Bypass:** Upstream completely turns off hostname checking when Option 138 supplies an IP address. OLG must enforce server certificate verification against IP Subject Alternative Names (SANs) or require explicit administrative authorization for insecure modes.
2. **Fragile Shell and Curl Pipes:** Upstream relies on piping `openssl` CLI commands and parsing text output via `awk`/`cut`. OLG implements these interactions via native compiled Go (`crypto/tls`, `crypto/x509`) to prevent injection and silent parsing failures.
3. **Lack of Transaction Atomicity:** Upstream writes files directly into `/certificates/` and calls `store_certs`. If power cuts during flash write, the tarball or MTD partition can corrupt. OLG integrates certificate rotation into its existing 4-phase transaction journal (`credential-generation.json`).
4. **Symlink Traversal Across Boundaries:** Upstream assumes all daemons share one root filesystem. In OLG, Docker container namespaces and KVM VirtIO-FS channels break out-of-directory symlinks, necessitating a self-contained credential delivery architecture.
5. **Birth Private Key Exposure via Key Reuse (Residual Extraction Risk):** Upstream's key-reuse design forces the permanent birth private key to be exposed directly to runtime consumer daemons. In a containerized or virtualized environment like OLG, read-only filesystem mounts protect against file modification or deletion, but do not prevent key extraction by a compromised consumer process. OLG documents this residual risk under Model A, enforces strict process permissions (`0600 root:root` on host, `:ro` bind-mounts), and defines Model B (separate operational key) as the forward-compatible target architecture.
6. **Weak Hardware Identity Anchors:** Relying on unauthenticated BIOS/DMI strings or MAC addresses on commodity x86 platforms creates impersonation vulnerabilities because DMI tables often contain generic placeholders ("Default string", "To be filled by O.E.M.") and MAC addresses can be altered. OLG requires cryptographically authenticated factory manifests (`manifest.json` + `manifest.sig` verified against an offline manufacturing root CA), with DMI and MAC serving strictly as secondary correlation checks.
