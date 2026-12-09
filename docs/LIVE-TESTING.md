# Live testing

Unit and integration tests run the cloud connectors against recorded API
responses and the TEE verifiers against generated certificate chains. The
`Live integrations` workflow (`.github/workflows/live.yml`) runs the same code
against real systems. Its checks live in `crates/qw-gateway/tests/live.rs`.
They are `#[ignore]`d and do nothing unless their environment variables are
set, so a plain `cargo test` never touches a network or a device.

| Job | When | What it proves |
|---|---|---|
| Kubernetes (kind) | every push to `main` | the connector lists `kubernetes.io/tls` secrets from a real API server with a scoped service-account token and a cluster CA, and classifies an RSA and an ECDSA certificate |
| Cloud accounts | weekly, and on demand | AWS, Azure and GCP discovery against real accounts with real credentials, for each provider that is configured |
| TEE hardware | on demand | fresh SEV-SNP or TDX evidence from the device, verified against the pinned AMD / Intel roots plus freshly fetched AMD KDS CRLs / Intel PCS collateral |

## Cloud accounts

The project's own accounts have run this since 2026-12-09: AWS (OIDC role,
a KMS key and an imported ACM certificate), Azure (a Key Vault with RSA and
EC keys and a certificate) and GCP (a Cloud KMS key ring with a signing and
an encryption key). The check fails if a provider returns no assets, or
returns assets but classifies none of them.

Load balancers and gateways were run against real resources on 2026-12-09
(the `Live integrations` run of that day, all three providers passing):

* **AWS:** an Application Load Balancer with two HTTPS listeners, one on
  `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (classified `hybrid`) and one
  on `ELBSecurityPolicy-2016-08` (`classical_weak`, TLS 1.0), and a
  CloudFront distribution on the default certificate (`TLSv1`,
  `classical_weak`).
* **GCP:** three SSL policies (MODERN and RESTRICTED, `hybrid` through
  `X25519MLKEM768`; a CUSTOM TLS 1.0 policy, `classical_weak`), two target
  HTTPS proxies and a target SSL proxy, each classified through the policy it
  references.
* **Azure:** a Standard_v2 Application Gateway with a listener on an uploaded
  certificate, a listener on a Key Vault certificate (read through a managed
  identity), an ECDSA P-384 backend trusted root and the
  `AppGwSslPolicy20220101S` policy: both listeners and all three
  certificates were found and classified.

The ALB and the Application Gateway were deleted after the run (they cost
money while idle); the GCP policies and proxies (no forwarding rule) and the
CloudFront distribution stay and are part of the weekly run. Set
`QW_LIVE_<AWS|AZURE|GCP>_EXPECT` (repository variables) to a comma-separated
list of asset kinds, such as `load_balancer_listener,cdn_distribution`, and
the check fails unless each kind is found and classified.

Use a dedicated account or project, and read-only roles. Every provider is
optional: the job runs whichever ones are configured and warns if none are.
If an account is empty, set the repository variable `QW_LIVE_ALLOW_EMPTY` to
`1`; otherwise a provider that returns no assets fails the job.

### AWS (GitHub OIDC, temporary credentials)

1. Add GitHub's OIDC provider to the account
   (`token.actions.githubusercontent.com`, audience `sts.amazonaws.com`).
2. Create a role that trusts it for this repository only:

   ```json
   {
     "Effect": "Allow",
     "Principal": { "Federated": "arn:aws:iam::<ACCOUNT>:oidc-provider/token.actions.githubusercontent.com" },
     "Action": "sts:AssumeRoleWithWebIdentity",
     "Condition": {
       "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
       "StringLike": { "token.actions.githubusercontent.com:sub": "repo:dyber-pqc/QuantaWatch:*" }
     }
   }
   ```

   Attach read-only permissions: `kms:ListKeys`, `kms:DescribeKey`,
   `acm:ListCertificates`, `acm:DescribeCertificate`,
   `acm-pca:ListCertificateAuthorities`,
   `elasticloadbalancing:DescribeLoadBalancers`,
   `elasticloadbalancing:DescribeListeners`, `cloudfront:ListDistributions`.
3. Set the repository variables `QW_LIVE_AWS_ROLE_ARN` and, optionally,
   `QW_LIVE_AWS_REGION` (default `us-east-1`).

The job receives short-lived STS credentials with `AWS_SESSION_TOKEN`, so it
also exercises temporary-credential signing.

### GCP (Workload Identity Federation)

1. Create a workload identity pool and an OIDC provider for GitHub, restricted
   to `repository == "dyber-pqc/QuantaWatch"`.
2. Create a service account with `roles/cloudkms.viewer` and
   `roles/compute.viewer`, and let the pool impersonate it.
3. Set the repository variables `QW_LIVE_GCP_WIF_PROVIDER`
   (`projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`),
   `QW_LIVE_GCP_SERVICE_ACCOUNT`, and `QW_LIVE_GCP_ENDPOINTS` (comma-separated
   key-ring paths, `projects/<p>/locations/<l>/keyRings/<r>`).
   `QW_LIVE_GCP_TAGS` is optional and takes connector tags such as
   `project:<id>`.

### Azure (service principal)

1. Create an app registration and a client secret. Give it the **Reader** role
   on the subscription, plus Key Vault read access (the **Key Vault Reader**
   and **Key Vault Certificate User** roles, or an access policy that allows
   list and get on keys and certificates). Application Gateway certificates
   stored in Key Vault (`keyVaultSecretId`) are read through the vault's
   certificate API, so the Certificate User role is needed on every vault a
   gateway references; without it those certificates report
   `key-algorithm:unavailable` with the reason.
2. Set the repository secrets `QW_LIVE_AZURE_TENANT_ID`,
   `QW_LIVE_AZURE_CLIENT_ID` and `QW_LIVE_AZURE_CLIENT_SECRET`.
3. Set the repository variables `QW_LIVE_AZURE_SUBSCRIPTION_ID` and
   `QW_LIVE_AZURE_ENDPOINTS` (the vault URL, `https://<name>.vault.azure.net`).

Run the job from **Actions → Live integrations → Run workflow**.

## TEE hardware

Register a self-hosted runner inside the confidential guest. Give it the
labels `linux` and `qw-sev-snp` or `qw-tdx`. The runner user needs
passwordless `sudo`, because `/dev/sev-guest` and configfs-tsm need root.
Install `jq`. On TDX, the host must run a quote-generation service (QGS), so
that configfs-tsm can return a quote.

* **AMD SEV-SNP**: an SNP guest on Azure (DCasv5 / ECasv5), GCP
  (`n2d` with `--confidential-compute-type=SEV_SNP`) or AWS (`m6a`, `c6a`,
  `r6a` with AMD SEV-SNP enabled). The check fetches the chip's VCEK from AMD
  KDS (`qw_tee::fetch`, the code behind `--fetch-vcek`), and always fetches
  the product's KDS CRL and requires the ASK not to be revoked. Set
  `QW_LIVE_SEV_VCEK` on the runner if the VCEK cannot be fetched, or if the
  platform uses a VLEK, as AWS does. The runner needs to reach
  `kdsintf.amd.com`.
* **Intel TDX**: a TD on GCP (`c3` with `--confidential-compute-type=TDX`),
  Azure (DCesv5 / ECesv5) or your own host. The check fetches the Intel PCS
  collateral for the quote's FMSPC (the code behind `--fetch-tdx-collateral`)
  and evaluates the TCB status; only `UpToDate` passes unless
  `QW_LIVE_TDX_ACCEPT`, set on the runner, lists more statuses
  (comma-separated, e.g. `UpToDate,SWHardeningNeeded`). The runner needs to reach
  `api.trustedservices.intel.com` and `certificates.trustedservices.intel.com`.

Then run **Live integrations** and choose the TEE platform. The check requests
evidence with fresh `REPORT_DATA`. It verifies the evidence against the pinned
vendor roots and the fetched CRLs / collateral as `qw verify-attestation`
does, and prints the measurement, the revocation or TCB evaluation, any
warnings (debug policy, migratable TD, accepted non-`UpToDate` status) and
what was not evaluated.

Both checks ran on real hardware on 2026-12-09, in short-lived Google Cloud
confidential VMs (Ubuntu 24.04, `us-central1-a`), started without a
self-hosted runner: a startup script built the check at a fixed commit, ran
it as root and printed the result to the serial console, and the VMs were
then deleted.

* **SEV-SNP** (`n2d-standard-8`, AMD Milan): VCEK fetched from AMD KDS, the
  KDS CRL fetched and checked (ARK-Milan, no revoked entries), report
  verified at VMPL 0; the reported TCB (bootloader 4, TEE 0, SNP 31,
  microcode 225) is shown but not judged.
* **TDX** (`c3-standard-8`): quote collected through configfs-tsm, Intel PCS
  collateral for FMSPC `00806F050000` fetched and verified, TCB status
  `UpToDate` (TCB evaluation data number 20).

* **Nitro Enclaves** (`m5.2xlarge`, us-east-1, Amazon Linux 2023): an
  attestation document requested from the NSM inside a production
  (non-debug) enclave verified against the pinned AWS Nitro root with no
  warnings, and its PCR0 (`2b39e017…3d970c63`) equals the PCR0 `nitro-cli
  build-enclave` computed for the image. A debug-mode run also verified, with
  the expected warning that its PCRs are all zeros.

SEV-SNP on Azure or AWS (VLEK) has not been run on real hardware.

### AWS Nitro Enclaves

A GitHub runner cannot run inside an enclave. Instead:

1. Build the check with `cargo test -p qw-gateway --test live --no-run`.
2. Package the test binary into an enclave image (EIF) whose entrypoint is
   `live-<hash> --ignored --nocapture live_tee_evidence`, with
   `QW_LIVE_TEE=nitro`, and pipe its output to the parent over vsock
   (`socat -u STDIN VSOCK-CONNECT:3:<port>`; the parent listens with
   `socat -u VSOCK-LISTEN:<port> STDOUT`).
3. Run it with `nitro-cli run-enclave`, and compare the PCR0 it reports with
   the one `nitro-cli build-enclave` printed.

`--debug-mode` with `nitro-cli console` also works, but debug-mode enclaves
report all-zero PCRs; the check accepts this and prints a warning.

## Running locally

```sh
# Kubernetes (any cluster you can reach)
QW_LIVE_CLOUD=kubernetes QW_LIVE_KUBERNETES_ENDPOINTS=https://<api> \
QW_LIVE_KUBERNETES_TAGS=ca_cert:/path/ca.crt KUBE_TOKEN=<token> \
  cargo test -p qw-gateway --test live -- --ignored --nocapture

# AWS with whatever credentials your shell has (aws sso login / assume-role)
eval "$(aws configure export-credentials --format env)"
QW_LIVE_CLOUD=aws QW_LIVE_AWS_TAGS=region:eu-west-1 \
  cargo test -p qw-gateway --test live -- --ignored --nocapture
```
