# Infrastructure: TLS servers, proxies, SSH, cloud, VPN, databases

## Contents
- General TLS rules
- Web servers and proxies
- Kubernetes and service mesh
- Cloud load balancers and CDNs
- Databases, caches, queues
- SSH
- VPN
- Safety when editing infrastructure

Version claims were checked in December 2026. Before you change a config, confirm the **actual** binary and its TLS library in the deployed image (`nginx -V`, `haproxy -vv`, `openssl version`, `envoy --version`), not what the docs say.

## General TLS rules

- Hybrid groups need **TLS 1.3**. Allow TLS 1.2 only as a fallback, disable 1.0/1.1.
- Put `X25519MLKEM768` **first**, keep `X25519` and the NIST curves you already allow as fallbacks. Clients that don't support ML-KEM negotiate classical; clients that do get PQ.
- With OpenSSL 3.5+ (and **OpenSSL 4.0/4.1 GA**, Apr–Dec 2026, which also added `SecP256r1MLKEM768` to `TLS_DEFAULT_GROUP_LIST`), the **default** group list already prefers `X25519MLKEM768`. Often the best change is to *remove* a hard-coded curve list rather than write a new one.
- **FIPS vs. CNSA 2.0 deployments (and BoringSSL limit):**
  - **FIPS (OpenSSL 3.5+/4.x, Go 1.26+, AWS-LC, JDK 25.0.5+/27):** add `SecP256r1MLKEM768` and/or `SecP384r1MLKEM1024`.
  - **CNSA 2.0 / NSA:** use `SecP384r1MLKEM1024` (hybrid) or pure `ML-KEM-1024` where policy requires — **`SecP256r1MLKEM768` is NOT CNSA 2.0 compliant** (P-256 and ML-KEM-768 both violate CNSA 2.0 / PP-26-4956).
  - **BoringSSL / Envoy:** BoringSSL does **not** implement `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`; its only PQ TLS groups are `X25519MLKEM768` (`0x11EC`) and pure `MLKEM1024` (`0x0202`, used by BoringSSL's FIPS/CNSA profiles). Configuring `SecP*MLKEM*` on BoringSSL/Envoy fails TLS init/reload.
- The server only uses what the TLS library supports; a new config line with an old OpenSSL fails to start or is silently ignored. Upgrade the library/base image first.
- Check both sides: the edge (internet → LB/CDN), the hop to origin (CDN/LB → app), and internal hops (app → DB, service → service).

## Web servers and proxies

**nginx** (built against OpenSSL 3.5+, BoringSSL or AWS-LC):
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
# Either remove ssl_ecdh_curve (default "auto" uses the library's defaults), or set:
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
```
Check with `nginx -V 2>&1 | grep -i openssl`. Official nginx packages and distro packages link against the distro OpenSSL; the OS release decides.

**Apache httpd** (mod_ssl, OpenSSL 3.5+):
```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1
```

**HAProxy** (built with OpenSSL 3.5+ or AWS-LC):
```haproxy
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384
    ssl-default-server-curves X25519MLKEM768:X25519:P-256:P-384   # backend connections
```

**Caddy** (Go `crypto/tls`): recent releases use Go's PQ-enabled defaults. If a `tls { curves ... }` block exists, add `x25519mlkem768` first or remove the block.

**Traefik** (Go `crypto/tls`): omitting `curvePreferences` enables `X25519MLKEM768` automatically on Go 1.24+ builds (Traefik `3.4.2+` / `2.11.26+`); explicitly naming `X25519MLKEM768` in `curvePreferences` requires **Traefik `3.5.0+`** (earlier Go 1.24 builds reject the explicit curve name).

**Envoy** (BoringSSL): **Envoy `1.40.0+`** enables `X25519MLKEM768` by default (kill switch `envoy.reloadable_features.pqc_default_ecdh_curves`). On older versions set `ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]`. Do **not** configure `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` on Envoy/BoringSSL (unsupported; use pure `MLKEM1024` for FIPS/CNSA).

**Node/Go/Java/Python/.NET app servers terminating TLS themselves:** see `stacks/<lang>.md`.

## Kubernetes and service mesh

- **Ingress controllers:** configure via the controller's TLS settings (e.g. ingress-nginx ConfigMap `ssl-ecdh-curve`, Traefik TLSOption, Envoy Gateway/Contour/Gateway API TLS policies) and use an image whose TLS library supports ML-KEM. Note: the community ingress-nginx project was retired in 2026; flag migration to a maintained controller in the report.
- **Service meshes (Istio, Linkerd, Cilium, GKE service mesh):** mTLS between services is internal traffic but still recordable on shared networks. Check the mesh's current docs for a PQ/hybrid key exchange setting and the proxy's TLS library (Google Cloud targets GKE service mesh PQ by end-2027). Don't change mesh-wide settings without the user.
- **cert-manager / internal CAs:** see `tokens-certs-signing.md`.

## Cloud load balancers and CDNs

These live outside the code. If the repo has IaC for them, change it only when the user asked for infrastructure changes; otherwise put the exact change in the report.

- **AWS ALB/NLB:** hybrid PQ TLS policies (Nov 2025), e.g. `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (TLS 1.3 + 1.2 fallback), `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` (TLS 1.3 only), and `ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09`. Confirm the current list with `aws elbv2 describe-ssl-policies`. Terraform: `ssl_policy` on `aws_lb_listener`. Connection/access logs show whether a PQ group was negotiated.
- **AWS CloudFront, API Gateway, other managed endpoints:** check current docs for PQ TLS support and policies.
- **Cloudflare:** hybrid PQ is on by default for visitor connections, and Cloudflare enabled origin PQ (`X25519MLKEM768` via Automatic Key Exchange) by default on **September 8, 2026** for Full/Strict TLS 1.3 origins; your origin still needs a PQ-capable TLS library.
- **Google Cloud Load Balancing:** `X25519MLKEM768` is **enabled by default since October 2026** (`post-quantum-key-exchange=DEFERRED` opt-out expires **October 2027**, then always-on). **Frontend TLS only** — LB→backend connections remain classical (plan backend/mesh protections separately). GCP Domain 1 SNDL protections (Cloud VPN, Interconnect, GCE OS Login, `gcloud`, GKE service mesh) target end-2027; full Cloud PQC readiness targets 2029.
- **Azure / other CDNs:** check current docs for hybrid ML-KEM support on Front Door / Application Gateway / CDNs; list the result in the report.
- **Origin hop:** even with a PQ edge, the CDN/LB → origin connection is often classical. Upgrade the origin's TLS library and config.

## Databases, caches, queues

Client drivers and servers both need a PQ-capable TLS library and must not pin a single classical curve:

- **PostgreSQL:** server TLS group settings and libpq both come from OpenSSL. Older servers expose a single-curve setting (`ssl_ecdh_curve`), which prevents hybrid groups; recent releases accept a list (`ssl_groups`). Check the server version and docs. Managed Postgres (RDS, Cloud SQL, Azure) is provider-controlled: document.
- **MySQL/MariaDB, Redis, MongoDB, Kafka, RabbitMQ:** TLS via OpenSSL/JSSE/Go; PQ depends on the library and any explicit curve/cipher settings. Check each and document.
- **Managed services:** provider-controlled; put them in the report's "outside the repo" list with what to ask/watch for.

## SSH

OpenSSH 10.0+ (April 2025) defaults to `mlkem768x25519-sha256`; 9.0–9.8 defaulted to `sntrup761x25519-sha512@openssh.com` (the bare name `sntrup761x25519-sha512` and opt-in `mlkem768x25519-sha256` arrived in 9.9). `10.1+` warns client-side (`ssh_config` `WarnWeakCrypto`), while `10.6+` (Oct 2026) adds server-side `sshd_config` `WarnWeakCrypto` and enables hybrid PQ signature keys `ssh-mldsa44-ed25519` (**`10.6p2+`**, Nov 2026, enables it for SSH CA certificates; see `tokens-certs-signing.md` → SSH keys). **Upgrade 10.4–10.5 to 10.6+ even if PQ keys are disabled** due to pre-auth ML-DSA parsing exposure (Anthropic disclosure, Oct 2026).

`sshd_config` / `ssh_config`: the safest change is to **delete** a pinned `KexAlgorithms` line so defaults apply. If a list is required:
```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
```
Keep a classical fallback unless every client is known to be OpenSSH 9.0+. Also remove `ssh-rsa` (SHA-1) and `ssh-dss` from `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` (critical, broken today — flagged critical by `pqc_scan.py`).

Check: `ssh -Q kex | grep -E 'mlkem|sntrup'`, `sshd -T | grep -i kexalgorithms`, `ssh -v host 2>&1 | grep 'kex: algorithm'`. Validate configs with `sshd -t -f <file>` before anyone deploys them.

Libraries: Go `golang.org/x/crypto/ssh` supports `mlkem768x25519-sha256` in recent versions; for Paramiko, AsyncSSH, JSch, SSH.NET, libssh/libssh2, check the installed version's KEX list and document gaps.

## VPN

- **IPsec/IKEv2:** RFC 9370 (multiple key exchanges) + ML-KEM; strongSwan 6.0+ supports ML-KEM. Check your gateway vendor.
- **WireGuard:** no PQ key exchange in the protocol; the optional pre-shared key can carry a PQ-derived secret (e.g. Rosenpass). Document.
- **OpenVPN / commercial VPNs / cloud VPN gateways:** check vendor PQ support; document.

## Safety when editing infrastructure

- Only edit config **files in the repo**. Never SSH into servers, run `kubectl apply`, `terraform apply`, or change cloud resources unless the user explicitly asked.
- Never edit an `sshd_config` that would be deployed without a classical fallback; a locked-out admin can't fix it.
- Validate syntax where a tool exists (`nginx -t`, `apachectl configtest`, `haproxy -c -f`, `sshd -t`, `terraform validate`), using the right binary version.
- Put rollback steps in the report next to each infra change.
