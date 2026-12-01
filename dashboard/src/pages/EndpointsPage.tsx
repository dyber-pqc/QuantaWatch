import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Badge, Box, Group, Stack, Text, Button, ActionIcon, Collapse, CopyButton, Code, Divider } from "@mantine/core";
import { fetchEndpoints, fetchEnrollInfo, deleteEndpoint } from "../api/client";
import type { Endpoint, EndpointComponent } from "../api/types";
import { Card, PageHeader, Stat, Spinner, EmptyState } from "../components/ui";
import { OverlayModal } from "../components/OverlayModal";

const PQC_COLOR: Record<string, string> = {
  classical_weak: "red",
  classical_secure: "orange",
  unknown: "gray",
  hybrid: "cyan",
  pqc_ready: "signal",
};
const SEV_COLOR: Record<string, string> = { critical: "red", high: "red", medium: "orange", low: "yellow", info: "gray" };
const CAT_ICON: Record<string, string> = {
  secure_boot: "🛡️",
  tpm: "🔐",
  measured_boot: "📏",
  disk_encryption: "💽",
  ssh_host_key: "🔑",
  certificate: "📜",
  crypto_library: "📦",
  os_crypto: "🧮",
  tls_config: "🔒",
  service: "⚙️",
  adcs: "🏛️",
  dnssec: "🌐",
  virtualization: "🧱",
  listener: "📡",
  container_engine: "🐳",
  container: "📦",
  runtime: "🧰",
  network_peer: "↗️",
};
const OS_ICON = (k: string) =>
  k === "windows" ? "🪟" : k === "windows-server" ? "🗄️" : k === "macos" ? "🍎" : k === "linux" ? "🐧" : "🖥️";

// Components are grouped into sections so a server with dozens of runtimes,
// listeners and certificates stays scannable.
const SECTIONS: { label: string; cats: string[] }[] = [
  { label: "Firmware & boot chain", cats: ["secure_boot", "tpm", "measured_boot", "disk_encryption"] },
  { label: "OS crypto & TLS stack", cats: ["os_crypto", "tls_config"] },
  { label: "Services", cats: ["service", "adcs", "dnssec", "virtualization", "ssh_host_key"] },
  { label: "Network", cats: ["listener", "network_peer"] },
  { label: "Containers", cats: ["container_engine", "container"] },
  { label: "Runtimes & libraries", cats: ["runtime", "crypto_library"] },
  { label: "Certificates", cats: ["certificate"] },
];
const PQC_ORDER: Record<string, number> = { classical_weak: 0, classical_secure: 1, unknown: 2, hybrid: 3, pqc_ready: 4 };
const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// Per-component-type knowledge: what it is, why it's quantum-exposed, and the
// concrete path to post-quantum. `effort` sets expectations honestly — some of
// these are a config toggle, others need new silicon.
type Effort = "config" | "software" | "hardware";
const EFFORT_META: Record<Effort, { label: string; color: string; note: string }> = {
  config: { label: "Config change", color: "teal", note: "A setting or policy change — doable now, no new hardware." },
  software: { label: "Software / re-key", color: "orange", note: "Reissue, re-encrypt or upgrade software — feasible now with planning." },
  hardware: { label: "Hardware / firmware", color: "red", note: "Bound to firmware or silicon — waits on an OEM/standards update." },
};

interface ComponentKb {
  what: string;
  quantumRisk: string;
  steps: string[];
  effort: Effort;
}
const COMPONENT_KB: Record<string, ComponentKb> = {
  secure_boot: {
    what: "UEFI Secure Boot verifies each stage of the boot chain (firmware → bootloader → kernel) against digital signatures held in firmware (PK / KEK / db). It's what stops an attacker booting tampered code.",
    quantumRisk: "Boot images are signed with RSA or ECDSA. Shor's algorithm breaks both, so a quantum-capable attacker could forge a signature and boot malicious code that Secure Boot would accept as genuine.",
    steps: [
      "Confirm signatures are at least RSA-3072 / ECDSA-P384 (CNSA-2.0 classical floor) via a firmware update.",
      "Track your OEM's roadmap for PQC boot signatures (stateful hash-based LMS/XMSS, or ML-DSA) — this ships in firmware, not the OS.",
      "Keep the machine on a supported firmware branch so PQC db updates can be applied when available.",
    ],
    effort: "hardware",
  },
  tpm: {
    what: "The TPM 2.0 is the hardware root of trust: it seals disk-encryption keys, stores boot measurements, and signs attestations proving the machine's state.",
    quantumRisk: "TPM 2.0 implements only RSA-2048, ECC-P256 and SHA-256. RSA/ECC are broken by Shor, and keys sealed to the TPM cannot be re-keyed to a PQC algorithm the chip doesn't have — so migration needs new silicon.",
    steps: [
      "Inventory what depends on TPM keys (BitLocker, attestation, credential guard) so you know the blast radius.",
      "Follow the TCG's PQC work; plan a hardware refresh cycle for TPMs that add PQC once standardized.",
      "In the interim, ensure sealed secrets are also protected by a quantum-safe layer (e.g. AES-256 at rest).",
    ],
    effort: "hardware",
  },
  measured_boot: {
    what: "Measured boot hashes each boot component and extends those hashes into TPM PCR banks, producing a tamper-evident log used for remote attestation.",
    quantumRisk: "If the PCR bank uses SHA-1, it is already collision-broken (classically). Grover's algorithm also halves hash pre-image strength, so SHA-1/224 must move to SHA-256+.",
    steps: [
      "Enable the SHA-256 PCR bank in firmware (BIOS/UEFI setup → TPM/PCR settings) and disable the SHA-1 bank.",
      "Re-seal any PCR-bound secrets (e.g. BitLocker) against the SHA-256 bank after switching.",
      "Re-run the endpoint agent to confirm the measured-boot component now reports SHA-256.",
    ],
    effort: "config",
  },
  disk_encryption: {
    what: "Full-disk encryption (BitLocker / LUKS / FileVault) protects data at rest so a stolen disk is unreadable.",
    quantumRisk: "AES itself is quantum-resistant, but Grover's algorithm halves its effective strength: AES-128 drops to ~64-bit security. AES-256 (which drops to ~128-bit) is the quantum-safe target. CBC mode is also weaker than XTS for disk.",
    steps: [
      "Re-encrypt the volume with AES-256 (BitLocker: 'XtsAes256'; LUKS: aes-xts-plain64 512-bit key).",
      "Rotate the key after upgrading so no data remains under the old 128-bit key.",
      "Re-run the agent to confirm the disk-encryption component reports AES-256.",
    ],
    effort: "software",
  },
  ssh_host_key: {
    what: "The SSH host key is the server's cryptographic identity — clients pin it to detect man-in-the-middle. Separately, the SSH key exchange establishes the session key.",
    quantumRisk: "ssh-rsa (SHA-1 RSA) is deprecated and weak; Ed25519 is strong classically but broken by Shor. No standardized PQC host-key format ships broadly yet, but OpenSSH already offers a hybrid PQC key exchange that protects the session against harvest-now-decrypt-later.",
    steps: [
      "Remove deprecated ssh-rsa / DSA host keys; keep Ed25519 as the classical identity.",
      "Enable the hybrid PQC key exchange in sshd (KexAlgorithms sntrup761x25519-sha512@openssh.com, or mlkem768x25519-sha256 on newer OpenSSH).",
      "Front the service with the QuantaWatch PQC overlay to guarantee an X25519MLKEM768 channel regardless of client.",
    ],
    effort: "software",
  },
  certificate: {
    what: "This is the machine's X.509 identity certificate, used for TLS, device authentication or code signing.",
    quantumRisk: "It's signed with sha256WithRSAEncryption. RSA signatures are forgeable by Shor's algorithm, so the identity can be impersonated by a quantum attacker.",
    steps: [
      "Reissue as a hybrid certificate: a classical leaf plus an ML-DSA-65 binding — the QuantaWatch internal CA (Certificates page) issues these in one click.",
      "Shorten the validity period so the crypto is rotated more often during the transition.",
      "Move to a native ML-DSA certificate once your relying parties support it.",
    ],
    effort: "software",
  },
  crypto_library: {
    what: "A cryptographic library or dependency used by software on this host.",
    quantumRisk: "If it implements RSA/ECC/DH for key exchange or signatures, those primitives are broken by Shor's algorithm and must move to ML-KEM / ML-DSA.",
    steps: [
      "Upgrade to a version that offers PQC (ML-KEM / ML-DSA) or a hybrid mode.",
      "Prefer hybrid key exchange so you keep classical security during migration.",
      "Re-scan to confirm the dependency reports a PQC-capable posture.",
    ],
    effort: "software",
  },
};

Object.assign(COMPONENT_KB, {
  os_crypto: {
    what: "The operating system's crypto provider (Windows CNG, OpenSSL on Linux, Apple CryptoKit) — what every app that uses platform crypto APIs gets.",
    quantumRisk: "If the provider has no ML-KEM / ML-DSA, applications built on it cannot negotiate post-quantum key exchange or produce PQC signatures, no matter how they are configured.",
    steps: [
      "Windows: move to Windows 11 24H2+ / Windows Server 2025 with current cumulative updates (CNG ML-KEM / ML-DSA).",
      "Linux: move to a distro release that ships OpenSSL 3.5 LTS as the system library.",
      "macOS: macOS 26+ adds ML-KEM / ML-DSA to CryptoKit and hybrid TLS to Network.framework.",
    ],
    effort: "software",
  },
  tls_config: {
    what: "The system TLS stack's policy — SChannel on Windows, the OpenSSL / crypto-policies default on Linux: enabled protocol versions, cipher-suite order and key-exchange groups.",
    quantumRisk: "Every service that uses the system stack (IIS, RDP, WinRM, LDAPS, SQL Server, .NET Framework apps) inherits it. Classical-only key-exchange groups mean recorded sessions are harvest-now-decrypt-later exposed; static-RSA suites are exposed even without a quantum computer once the key leaks.",
    steps: [
      "Disable SSL 2/3 and TLS 1.0/1.1; require TLS 1.2+ with TLS 1.3 enabled (Group Policy → SSL Configuration Settings, or IISCrypto).",
      "Remove static-RSA (TLS_RSA_*), 3DES, RC4 and NULL suites from the cipher-suite order.",
      "Enable a hybrid group (X25519MLKEM768) as soon as the OS stack offers it; front legacy services with the QuantaWatch PQC overlay meanwhile.",
    ],
    effort: "config",
  },
  service: {
    what: "A crypto-bearing OS service: RDP, WinRM, SMB, Kerberos, NTLM, LDAP or sshd.",
    quantumRisk: "These protocols authenticate administrators and move sensitive data. Legacy modes (Standard RDP Security, SMBv1, RC4 Kerberos, NTLMv1, unencrypted WinRM) are broken today; the rest use classical key exchange that a quantum adversary can decrypt later.",
    steps: [
      "Apply the specific hardening named in the finding via Group Policy (or sshd_config) and re-run the agent.",
      "Prefer TLS-protected transports (RDP TLS + NLA, WinRM HTTPS, SMB 3 encryption with AES-256-GCM).",
      "For sshd, add mlkem768x25519-sha256 (OpenSSH 9.9+) to KexAlgorithms.",
    ],
    effort: "config",
  },
  adcs: {
    what: "An Active Directory Certificate Services CA — it signs the certificates your domain trusts (smart cards, machines, web servers, code signing).",
    quantumRisk: "A CA key is the highest-value forge-later target: once a quantum computer can derive it, an attacker can mint any certificate the domain will accept. CA keys also live for 10–20 years — longer than any plausible quantum timeline.",
    steps: [
      "Inventory every template and relying party that chains to this CA.",
      "Raise the classical floor now (RSA-3072+ / SHA-256) on the next CA renewal.",
      "Plan a hybrid or ML-DSA CA hierarchy alongside the existing one, and migrate templates as relying parties gain support.",
    ],
    effort: "software",
  },
  dnssec: {
    what: "A DNSSEC zone-signing or key-signing key on this DNS server.",
    quantumRisk: "DNSSEC signatures are RSA/ECDSA. A quantum adversary could forge zone data; SHA-1 based algorithms are already deprecated.",
    steps: [
      "Roll SHA-1 algorithms (RSASHA1, NSEC3RSASHA1) to ECDSAP256SHA256 or RSASHA256.",
      "Track IETF work on PQC DNSSEC algorithms; signature size is the open problem.",
    ],
    effort: "config",
  },
  virtualization: {
    what: "Hyper-V guests hosted on this server and how their state is protected.",
    quantumRisk: "Without a virtual TPM and state / live-migration encryption, a guest's memory and disk keys can be read off the host or the migration network.",
    steps: [
      "Enable a virtual TPM and 'Encrypt state and VM migration traffic' (or shielded VMs with a Host Guardian Service).",
      "Use BitLocker inside guests, sealed to the vTPM.",
    ],
    effort: "config",
  },
  listener: {
    what: "A TCP service listening on this host. In active mode the agent completes a handshake over loopback to see what it actually negotiates — including whether it accepts the X25519MLKEM768 hybrid.",
    quantumRisk: "A service negotiating classical (EC)DHE produces traffic an adversary can record today and decrypt once a quantum computer exists.",
    steps: [
      "Upgrade the service's TLS library (OpenSSL 3.5, Go 1.24+, current SChannel) so it offers X25519MLKEM768.",
      "Or front it with the QuantaWatch PQC overlay to terminate hybrid TLS in front of the unmodified service.",
      "Replace weak certificates (SHA-1, RSA < 2048) and retire TLS < 1.2.",
    ],
    effort: "software",
  },
  network_peer: {
    what: "Established outbound connections from this host to TLS / SSH ports, observed passively from the socket table.",
    quantumRisk: "Each peer is a channel whose key exchange is set by the remote side. Peers you own are worth scanning to find classical-only endpoints.",
    steps: ["Add the peers you own as scan targets (Estate → Targets) to fingerprint their key exchange."],
    effort: "config",
  },
  container_engine: {
    what: "A container runtime on this host — Docker, containerd, Podman or WSL.",
    quantumRisk: "An engine API exposed over TCP without mutual TLS is root-equivalent remote control in plaintext — a present-day weakness, not just a quantum one.",
    steps: [
      "Serve the engine API only on its local socket / named pipe.",
      "If remote access is required, require mutual TLS (tlsverify) and restrict it by firewall.",
    ],
    effort: "config",
  },
  container: {
    what: "A running container and the crypto runtimes inside its image (read from image metadata, or probed inside the container in active mode).",
    quantumRisk: "Base images freeze a TLS library at build time. An image built on OpenSSL 1.1 or 3.0 will never negotiate post-quantum key exchange until it is rebuilt.",
    steps: [
      "Rebuild the image on a base that ships OpenSSL 3.5 (or BoringSSL / Go 1.24+ for static binaries).",
      "Pin base-image digests in CI and fail builds on PQC regressions with the QuantaWatch SLO gate.",
    ],
    effort: "software",
  },
  runtime: {
    what: "A language runtime or crypto library on this host — OpenSSL builds (including copies bundled inside applications), .NET, Java, Node.js, Python, Go.",
    quantumRisk: "Applications inherit their runtime's crypto. Runtimes without ML-KEM / ML-DSA cannot negotiate PQC; end-of-life builds (OpenSSL 1.0/1.1) carry known classical weaknesses as well.",
    steps: [
      "OpenSSL → 3.5 LTS; Go → 1.24+; Java → 24+; .NET → 10 (LTS); Node.js / Python → builds linked against OpenSSL 3.5.",
      "For bundled libcrypto copies, update the owning application (the path shows which one).",
    ],
    effort: "software",
  },
} satisfies Record<string, ComponentKb>);

function kbFor(category: string): ComponentKb {
  return (
    COMPONENT_KB[category] ?? {
      what: "A cryptographic component reported by the host agent.",
      quantumRisk: "Classical public-key cryptography (RSA/ECC/DH) is broken by a large quantum computer; symmetric strength is halved by Grover's algorithm.",
      steps: ["Move to NIST PQC standards (ML-KEM for key exchange, ML-DSA for signatures) or AES-256 for symmetric."],
      effort: "software",
    }
  );
}

function PqcBadge({ status, size = "sm" }: { status: string; size?: string }) {
  return (
    <Badge color={PQC_COLOR[status] ?? "gray"} radius={2} size={size as never} variant={status === "pqc_ready" || status === "hybrid" ? "light" : "filled"}>
      {status.replace(/_/g, " ")}
    </Badge>
  );
}

function CopyLine({ label, value }: { label: string; value: string }) {
  return (
    <Box>
      <Text size="10px" fw={700} tt="uppercase" c="dimmed" mb={3} style={{ letterSpacing: "0.06em" }}>{label}</Text>
      <Group gap={6} wrap="nowrap" align="stretch">
        <Code block style={{ flex: 1, fontSize: 11, overflowX: "auto", whiteSpace: "pre" }}>{value}</Code>
        <CopyButton value={value}>
          {({ copied, copy }) => (
            <Button size="xs" radius={2} variant={copied ? "filled" : "default"} color={copied ? "teal" : "gray"} onClick={copy} style={{ flexShrink: 0 }}>
              {copied ? "Copied" : "Copy"}
            </Button>
          )}
        </CopyButton>
      </Group>
    </Box>
  );
}

function EnrollCard() {
  const [open, setOpen] = useState(false);
  const { data } = useQuery({ queryKey: ["endpoint-enroll"], queryFn: fetchEnrollInfo, enabled: open });
  return (
    <Card className="p-4">
      <Group justify="space-between">
        <Box>
          <Text fw={700} c="gray.1">Enroll an agent</Text>
          <Text size="12px" c="dimmed">Install the read-only agent on Windows, Windows Server (incl. Datacenter / Server Core), Linux or macOS to inventory firmware, OS TLS, services, listeners, containers and runtimes.</Text>
        </Box>
        <Button size="xs" radius={2} color="brand" variant={open ? "light" : "filled"} onClick={() => setOpen((v) => !v)}>
          {open ? "Hide" : "Show install command"}
        </Button>
      </Group>
      <Collapse in={open}>
        <Stack gap="sm" mt="md">
          {!data ? <Spinner className="py-4" /> : (
            <>
              <CopyLine label="Linux / macOS — passive (POSIX sh + curl)" value={data.linux.split("<gateway-url>").join(window.location.origin)} />
              <CopyLine label="Windows / Windows Server — passive (elevated PowerShell)" value={data.windows.split("<gateway-url>").join(window.location.origin)} />
              {data.linuxActive && <CopyLine label="Linux / macOS — active (also handshake-probes local services)" value={data.linuxActive.split("<gateway-url>").join(window.location.origin)} />}
              {data.windowsActive && <CopyLine label="Windows / Windows Server — active" value={data.windowsActive.split("<gateway-url>").join(window.location.origin)} />}
              <Text size="11px" c="dimmed">
                {data.note} Agent scripts live in <Code style={{ fontSize: 11 }}>deploy/agent/</Code>. For server fleets, <Code style={{ fontSize: 11 }}>install-agent-task.ps1</Code> registers a SYSTEM scheduled task (cron on Linux / launchd on macOS) to keep posture current.
              </Text>
            </>
          )}
        </Stack>
      </Collapse>
    </Card>
  );
}

function ComponentRow({ c, onClick }: { c: EndpointComponent; onClick: () => void }) {
  return (
    <Box
      px="sm"
      py="xs"
      onClick={onClick}
      style={{ cursor: "pointer", border: "1px solid var(--mantine-color-dark-4)", borderLeft: `3px solid var(--mantine-color-${PQC_COLOR[c.pqcStatus] ?? "gray"}-6)`, borderRadius: 2, background: "var(--mantine-color-dark-7)" }}
      className="qw-hoverable"
    >
      <Group justify="space-between" gap={8} wrap="nowrap">
        <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
          <Text fz={14} style={{ flexShrink: 0 }}>{CAT_ICON[c.category] ?? "🔒"}</Text>
          <Text size="13px" fw={600} c="gray.2" truncate>{c.name}</Text>
          {c.algorithm && <Text ff="monospace" size="11px" c="gray.5" truncate>{c.algorithm}</Text>}
        </Group>
        <Group gap={6} wrap="nowrap" style={{ flexShrink: 0 }}>
          {c.severity !== "info" && <Badge color={SEV_COLOR[c.severity] ?? "gray"} radius={2} size="xs" variant="light">{c.severity}</Badge>}
          <PqcBadge status={c.pqcStatus} size="xs" />
          <svg width={13} height={13} fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor" style={{ color: "var(--mantine-color-dark-2)", flexShrink: 0 }}><path strokeLinecap="round" strokeLinejoin="round" d="m8.25 4.5 7.5 7.5-7.5 7.5" /></svg>
        </Group>
      </Group>
      <Text size="11px" c="dimmed" mt={4} style={{ lineHeight: 1.5 }}>{c.detail}</Text>
    </Box>
  );
}

function Section({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <Box>
      <Text size="10px" fw={700} tt="uppercase" c="dimmed" mb={4} style={{ letterSpacing: "0.08em" }}>{label}</Text>
      {children}
    </Box>
  );
}

function ComponentDetail({ host, component, onClose }: { host: string; component: EndpointComponent | null; onClose: () => void }) {
  if (!component) return null;
  const kb = kbFor(component.category);
  const effort = EFFORT_META[kb.effort];
  const isSafe = component.pqcStatus === "pqc_ready" || component.pqcStatus === "hybrid";
  return (
    <OverlayModal
      opened={!!component}
      onClose={onClose}
      width={640}
      title={`${CAT_ICON[component.category] ?? "🔒"}  ${component.name}`}
    >
      <Stack gap="md">
        <Group gap={8} wrap="wrap">
          {component.algorithm && <Badge color="gray" radius={2} variant="light" tt="none" style={{ fontFamily: "monospace" }}>{component.algorithm}</Badge>}
          <PqcBadge status={component.pqcStatus} />
          {component.severity !== "info" && <Badge color={SEV_COLOR[component.severity] ?? "gray"} radius={2} variant="light">{component.severity}</Badge>}
          <Text size="11px" c="dimmed">on {host}</Text>
        </Group>

        <Section label="What it is">
          <Text size="13px" c="gray.3" style={{ lineHeight: 1.6 }}>{kb.what}</Text>
        </Section>

        <Section label="Current cryptography">
          <Text size="13px" c="gray.3" style={{ lineHeight: 1.6 }}>{component.detail}</Text>
        </Section>

        <Section label="Why it's quantum-exposed">
          <Text size="13px" c="gray.3" style={{ lineHeight: 1.6 }}>{kb.quantumRisk}</Text>
        </Section>

        <Divider />

        <Section label="Path to post-quantum">
          <Group gap={8} mb={8}>
            <Badge color={effort.color} radius={2} variant="light">{effort.label}</Badge>
            <Text size="11px" c="dimmed">{effort.note}</Text>
          </Group>
          {isSafe ? (
            <Text size="13px" c="signal.4">This component already reports a quantum-safe posture — keep it current.</Text>
          ) : (
            <Stack gap={8}>
              {kb.steps.map((s, i) => (
                <Group key={i} gap={8} wrap="nowrap" align="flex-start">
                  <Box style={{ flexShrink: 0, width: 18, height: 18, borderRadius: 3, background: "var(--mantine-color-dark-5)", display: "grid", placeItems: "center" }}>
                    <Text size="10px" fw={700} c="gray.3">{i + 1}</Text>
                  </Box>
                  <Text size="13px" c="gray.3" style={{ lineHeight: 1.55 }}>{s}</Text>
                </Group>
              ))}
            </Stack>
          )}
        </Section>
      </Stack>
    </OverlayModal>
  );
}

interface InventoryMeta {
  scanMode?: string;
  platform?: { edition?: string; serverCore?: boolean; roles?: string[]; productType?: string };
  warnings?: string[];
}

function groupComponents(components: EndpointComponent[]) {
  const sorted = [...components].sort(
    (a, b) =>
      (PQC_ORDER[a.pqcStatus] ?? 2) - (PQC_ORDER[b.pqcStatus] ?? 2) ||
      (SEV_ORDER[a.severity] ?? 4) - (SEV_ORDER[b.severity] ?? 4),
  );
  const known = new Set(SECTIONS.flatMap((s) => s.cats));
  const groups = SECTIONS.map((s) => ({ label: s.label, items: sorted.filter((c) => s.cats.includes(c.category)) }));
  const other = sorted.filter((c) => !known.has(c.category));
  if (other.length) groups.push({ label: "Other", items: other });
  return groups.filter((g) => g.items.length > 0);
}

function EndpointCard({ e, onDelete }: { e: Endpoint; onDelete: () => void }) {
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState<EndpointComponent | null>(null);
  const inv = (e.inventory ?? {}) as InventoryMeta;
  const roles = inv.platform?.roles ?? [];
  return (
    <Box style={{ border: "1px solid var(--mantine-color-dark-4)", borderLeft: `3px solid var(--mantine-color-${PQC_COLOR[e.pqcStatus] ?? "gray"}-6)`, borderRadius: 2, background: "var(--mantine-color-dark-6)" }}>
      <Group justify="space-between" wrap="nowrap" px="md" py="sm" style={{ cursor: "pointer" }} onClick={() => setOpen((v) => !v)}>
        <Group gap={10} wrap="nowrap" style={{ minWidth: 0 }}>
          <Text fz={20} style={{ flexShrink: 0 }}>{OS_ICON(e.osKind)}</Text>
          <Box style={{ minWidth: 0 }}>
            <Text size="14px" fw={700} c="gray.1" truncate>{e.hostname}</Text>
            <Text size="11px" c="dimmed" truncate>
              {e.os}
              {inv.platform?.serverCore ? " · Server Core" : ""}
              {roles.length > 0 ? ` · ${roles.slice(0, 4).join(", ")}${roles.length > 4 ? ` +${roles.length - 4}` : ""}` : ""}
            </Text>
          </Box>
        </Group>
        <Group gap={8} wrap="nowrap" style={{ flexShrink: 0 }}>
          {inv.scanMode && (
            <Badge color={inv.scanMode === "active" ? "brand" : "gray"} radius={2} size="xs" variant="outline">
              {inv.scanMode}
            </Badge>
          )}
          {e.findingsCount > 0 && <Badge color="rose" radius={2} size="xs" variant="light">{e.findingsCount} findings</Badge>}
          <PqcBadge status={e.pqcStatus} />
          <ActionIcon size="sm" radius={2} variant="subtle" color="gray" onClick={(ev) => { ev.stopPropagation(); onDelete(); }}>
            <svg width={13} height={13} fill="none" viewBox="0 0 24 24" strokeWidth={1.8} stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" d="M6 18 18 6M6 6l12 12" /></svg>
          </ActionIcon>
          <Box style={{ transition: "transform .15s", transform: open ? "rotate(90deg)" : "none" }}>
            <svg width={14} height={14} fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor" style={{ color: "var(--mantine-color-dark-2)" }}><path strokeLinecap="round" strokeLinejoin="round" d="m8.25 4.5 7.5 7.5-7.5 7.5" /></svg>
          </Box>
        </Group>
      </Group>
      <Collapse in={open}>
        <Stack gap={6} px="md" pb="md">
          {e.components.length === 0 ? (
            <Text size="12px" c="dimmed">No crypto components reported.</Text>
          ) : (
            groupComponents(e.components).map((g) => (
              <Stack key={g.label} gap={6}>
                <Text size="10px" fw={700} tt="uppercase" c="dimmed" mt={6} style={{ letterSpacing: "0.08em" }}>
                  {g.label} · {g.items.length}
                </Text>
                {g.items.map((c, i) => (
                  <ComponentRow key={`${c.category}-${c.name}-${i}`} c={c} onClick={() => setSel(c)} />
                ))}
              </Stack>
            ))
          )}
          {(inv.warnings ?? []).map((w, i) => (
            <Text key={i} size="11px" c="yellow.5">
              Agent note: {w}
            </Text>
          ))}
          <Text ff="monospace" size="10px" c="dark.3" mt={2}>
            {e.agentVersion ?? "agent"} · last report {new Date(e.lastReport).toLocaleString()}
          </Text>
        </Stack>
      </Collapse>
      <ComponentDetail host={e.hostname} component={sel} onClose={() => setSel(null)} />
    </Box>
  );
}

export default function EndpointsPage() {
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ["endpoints"], queryFn: fetchEndpoints });
  const endpoints = data?.endpoints ?? [];
  const del = useMutation({ mutationFn: deleteEndpoint, onSuccess: () => qc.invalidateQueries({ queryKey: ["endpoints"] }) });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Endpoints"
        subtitle="Crypto reported from inside each host — firmware & boot chain, OS TLS stack, services, listeners, containers and runtimes that a network scan can't see"
      />

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
        <Stat label="Endpoints" value={data?.total ?? 0} accent="brand" />
        <Stat label="Quantum-vulnerable" value={data?.quantumVulnerable ?? 0} accent={(data?.quantumVulnerable ?? 0) > 0 ? "rose" : "emerald"} />
        <Stat label="Findings" value={endpoints.reduce((n, e) => n + e.findingsCount, 0)} accent="amber" />
      </div>

      <EnrollCard />

      {isLoading ? (
        <Spinner className="py-16" />
      ) : endpoints.length === 0 ? (
        <Card className="p-10">
          <EmptyState title="No endpoints reporting yet">Click “Show install command” above, run the agent on a host, and its firmware crypto posture will appear here.</EmptyState>
        </Card>
      ) : (
        <Stack gap={8}>
          {endpoints.map((e) => (
            <EndpointCard key={e.id} e={e} onDelete={() => del.mutate(e.id)} />
          ))}
        </Stack>
      )}
    </div>
  );
}
