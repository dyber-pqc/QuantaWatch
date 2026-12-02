import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge, Button, Group, Text } from "@mantine/core";
import { fetchAiInventory, downloadAiBom } from "../api/ai";
import type { AiFinding, AiModel, AiProvider, AiService } from "../api/ai";
import { Card, PageHeader, Stat, Spinner, EmptyState } from "../components/ui";

const PQC: Record<string, { label: string; color: string }> = {
  pqc_ready: { label: "PQC", color: "signal" },
  hybrid: { label: "Hybrid PQC", color: "signal" },
  classical_secure: { label: "Quantum-vulnerable", color: "yellow" },
  classical_weak: { label: "Weak / none", color: "red" },
  unknown: { label: "Unknown", color: "gray" },
};
const SEV_COLOR: Record<string, string> = { critical: "red", high: "orange", medium: "yellow", low: "gray", info: "gray" };

function PqcBadge({ s }: { s: string | null | undefined }) {
  const m = PQC[s ?? "unknown"] ?? PQC.unknown;
  return <Badge variant="light" color={m.color} radius="xs" size="sm" tt="none" fw={600}>{m.label}</Badge>;
}

function Th({ children }: { children: React.ReactNode }) {
  return <th className="px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wide text-gray-400">{children}</th>;
}
function Td({ children, mono }: { children: React.ReactNode; mono?: boolean }) {
  return <td className={`px-3 py-2 align-top text-xs text-gray-300 ${mono ? "font-mono" : ""}`}>{children}</td>;
}

function ModelsTable({ models }: { models: AiModel[] }) {
  if (models.length === 0)
    return <Text size="xs" c="dimmed">No model files inventoried. Point the <code>ai_model</code> scanner at model directories (<code>scanner.ai_model.paths</code>) or run <code>qw aibom &lt;path&gt;</code>.</Text>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead><tr><Th>Model</Th><Th>Format</Th><Th>Loads safely</Th><Th>Signature</Th><Th>Signing algorithm</Th><Th>Digest</Th></tr></thead>
        <tbody>
          {models.map((m) => (
            <tr key={m.bomRef} className="border-t border-white/5">
              <Td>
                <Text size="sm" fw={600} c="gray.1">{m.name}</Text>
                <Text size="10px" c="dimmed">{[m.architecture, m.parameters && `${Number(m.parameters).toLocaleString()} params`, m.quantization, m.license].filter(Boolean).join(" · ")}</Text>
                <Text size="10px" c="dimmed" ff="monospace">{m.locations[0]}</Text>
              </Td>
              <Td mono>{m.format ?? "-"}</Td>
              <Td>{m.executesCodeOnLoad
                ? <Badge size="sm" radius="xs" variant="light" color="red" tt="none">Runs code</Badge>
                : <Badge size="sm" radius="xs" variant="light" color="signal" tt="none">Data only</Badge>}</Td>
              <Td>
                {m.signature === "none" ? <Badge size="sm" radius="xs" variant="light" color="yellow" tt="none">Unsigned</Badge>
                  : <Badge size="sm" radius="xs" variant="light" color="brand" tt="none">{m.signature}</Badge>}
                {m.signatureIdentity && <Text size="10px" c="dimmed">{m.signatureIdentity}</Text>}
                {m.signatureDigestMatch && <Text size="10px" c={m.signatureDigestMatch === "true" ? "signal.4" : "dimmed"}>digest listed: {m.signatureDigestMatch}</Text>}
              </Td>
              <Td>{m.signatureAlgorithm ? <Group gap={4}><Text size="xs">{m.signatureAlgorithm}</Text><PqcBadge s={m.signaturePqcStatus} /></Group> : "-"}</Td>
              <Td mono>{m.sha256 ? `${m.sha256.slice(0, 12)}…` : "-"}</Td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ServicesTable({ services }: { services: AiService[] }) {
  if (services.length === 0)
    return <Text size="xs" c="dimmed">No AI endpoints probed. List inference servers, vector databases and MCP servers in <code>scanner.ai_endpoint.targets</code>, or run <code>qw scan ai host:port</code>.</Text>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead><tr><Th>Service</Th><Th>Endpoint</Th><Th>Transport</Th><Th>Authentication</Th><Th>Key exchange</Th></tr></thead>
        <tbody>
          {services.map((s) => (
            <tr key={s.bomRef} className="border-t border-white/5">
              <Td><Text size="sm" fw={600} c="gray.1">{s.name}</Text>
                <Text size="10px" c="dimmed">{[s.kind, s.serverVersion, s.modelsExposed && `${s.modelsExposed} model(s)/collection(s) listed`].filter(Boolean).join(" · ")}</Text></Td>
              <Td mono>{s.endpoint}</Td>
              <Td>{s.transport === "http"
                ? <Badge size="sm" radius="xs" variant="light" color="red" tt="none">Plaintext HTTP</Badge>
                : <Badge size="sm" radius="xs" variant="light" color="signal" tt="none">{(s.tlsVersion ?? "TLS").replace("TLSv1_", "TLS 1.")}</Badge>}</Td>
              <Td>{s.authenticated === "false"
                ? <Badge size="sm" radius="xs" variant="light" color="red" tt="none">None required</Badge>
                : s.authenticated === "true" ? <Badge size="sm" radius="xs" variant="light" color="signal" tt="none">Required</Badge>
                : <Badge size="sm" radius="xs" variant="light" color="gray" tt="none">Unknown</Badge>}</Td>
              <Td>{s.transport === "http" ? "-" : <PqcBadge s={s.pqcStatus} />}</Td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ProvidersTable({ providers, groups }: { providers: AiProvider[]; groups: string[] }) {
  return (
    <>
      <Text size="xs" c="dimmed" mb="xs">
        The gateway's upstream TLS offers <code>{groups.join(", ")}</code> (rustls / aws-lc-rs), so a provider that supports the hybrid group gets a post-quantum key exchange for every forwarded prompt.
      </Text>
      {providers.length === 0 ? <Text size="xs" c="dimmed">No provider handshakes recorded yet; they are measured on the next full scan.</Text> : (
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead><tr><Th>Provider</Th><Th>Endpoint</Th><Th>TLS</Th><Th>Negotiated group</Th><Th>Status</Th></tr></thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.name} className="border-t border-white/5">
                  <Td><Text size="sm" fw={600} c="gray.1">{p.name}</Text></Td>
                  <Td mono>{p.endpoint}</Td>
                  <Td mono>{p.tlsVersion}</Td>
                  <Td mono>{p.keyExchangeGroup ?? "-"}</Td>
                  <Td><PqcBadge s={p.pqcStatus} /></Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function FindingsList({ findings }: { findings: AiFinding[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? findings : findings.slice(0, 12);
  if (findings.length === 0) return <Text size="xs" c="dimmed">No open AI findings.</Text>;
  return (
    <div className="space-y-2">
      {shown.map((f) => (
        <div key={f.id} style={{ borderLeft: "2px solid var(--mantine-color-dark-4)", paddingLeft: 10 }}>
          <Group gap={6}>
            <Badge size="xs" radius="xs" variant="light" color={SEV_COLOR[f.severity] ?? "gray"}>{f.severity}</Badge>
            <Text size="sm" fw={600} c="gray.1">{f.title}</Text>
          </Group>
          <Text size="10px" c="dimmed" ff="monospace">{f.location}</Text>
          {f.remediation && <Text size="xs" c="brand.2">Fix: {f.remediation}</Text>}
        </div>
      ))}
      {findings.length > 12 && <Button size="xs" variant="subtle" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${findings.length}`}</Button>}
    </div>
  );
}

export default function AiInventoryPage() {
  const { data, isLoading, isError, error } = useQuery({ queryKey: ["ai-inventory"], queryFn: fetchAiInventory });
  const [err, setErr] = useState<string | null>(null);
  if (isLoading) return <Spinner className="h-64" />;
  if (isError || !data) return <EmptyState title="AI inventory unavailable">{(error as Error)?.message}</EmptyState>;
  const s = data.summary;
  return (
    <div className="space-y-5">
      <PageHeader
        title="AI inventory"
        subtitle="Model files, AI services and AI providers as an AI-BOM: which models run code when loaded, which are signed and with what, which AI endpoints are exposed, and whether prompts travel over post-quantum TLS."
        actions={<Group gap="xs"><Button size="xs" radius={2} color="brand" onClick={() => downloadAiBom().catch((e: Error) => setErr(e.message))}>Download AI-BOM</Button>{err && <Text size="11px" c="red.4">{err}</Text>}</Group>}
      />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-6">
        <Stat label="Models" value={s.models} accent="brand" />
        <Stat label="Run code on load" value={s.unsafeFormats} accent={s.unsafeFormats > 0 ? "rose" : "emerald"} />
        <Stat label="Unsigned" value={s.unsigned} accent={s.unsigned > 0 ? "amber" : "emerald"} />
        <Stat label="Classical signatures" value={s.classicalSignatures} accent={s.classicalSignatures > 0 ? "amber" : "emerald"} />
        <Stat label="Exposed AI services" value={s.exposedServices} accent={s.exposedServices > 0 ? "rose" : "emerald"} />
        <Stat label="Hybrid-PQC providers" value={`${s.hybridProviders}/${s.providers}`} accent="violet" />
      </div>
      <Card className="p-4"><div className="qw-eyebrow mb-2">Models</div><ModelsTable models={data.models} /></Card>
      <Card className="p-4"><div className="qw-eyebrow mb-2">AI services</div><ServicesTable services={data.services} /></Card>
      <Card className="p-4"><div className="qw-eyebrow mb-2">AI providers (gateway upstream)</div><ProvidersTable providers={data.providers} groups={data.upstreamGroups} /></Card>
      <Card className="p-4"><div className="qw-eyebrow mb-2">Open AI findings</div><FindingsList findings={data.findings} /></Card>
    </div>
  );
}
