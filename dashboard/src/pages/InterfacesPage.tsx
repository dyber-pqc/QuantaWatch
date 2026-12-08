import { Fragment, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge, Box, Button, Collapse, Group, Select, Stack, Text, TextInput } from "@mantine/core";
import { fetchInterfaces, downloadInterfacesCsv, openValidationReport } from "../api/interfaces";
import type { Capability, InterfaceRow, ProfileVerdict } from "../api/interfaces";
import { Card, PageHeader, Stat, Spinner, EmptyState } from "../components/ui";

const CAPABILITY: Record<Capability, { label: string; color: string }> = {
  available: { label: "Available", color: "signal" },
  planned: { label: "Planned", color: "brand" },
  "not-planned": { label: "Not planned", color: "red" },
  unknown: { label: "Unknown", color: "yellow" },
  "not-applicable": { label: "n/a", color: "gray" },
};
const WHO: Record<string, string> = {
  none: "Nobody",
  you: "You",
  "you-then-peers": "You, then peers",
  supplier: "Supplier",
  hardware: "Hardware",
};
const PRIORITY_COLOR: Record<string, string> = { P0: "red", P1: "orange", P2: "yellow" };
const KIND_LABEL: Record<string, string> = {
  tls: "TLS",
  ssh: "SSH",
  ike: "IKE / IPsec",
  pkcs11: "PKCS#11",
  storage: "Keys at rest",
  kms: "KMS",
  keystore: "Keystore",
  "x509-issuance": "X.509 issuance",
  "pki-management": "Key management",
};
const PURPOSE_LABEL: Record<string, string> = {
  "key-establishment": "Key establishment",
  encryption: "Encryption",
  "entity-authentication": "Authentication",
  "data-integrity": "Integrity",
  "non-repudiation": "Non-repudiation",
  "key-protection": "Key protection",
  "key-derivation": "Key derivation",
};

function CapabilityBadge({ c }: { c: Capability }) {
  const m = CAPABILITY[c] ?? CAPABILITY.unknown;
  return <Badge variant="light" color={m.color} radius="xs" size="sm" tt="none" fw={600}>{m.label}</Badge>;
}

function VerdictCard({ v }: { v: ProfileVerdict }) {
  const [err, setErr] = useState<string | null>(null);
  return (
    <Card className="p-4">
      <Group justify="space-between" align="flex-start">
        <div>
          <div className="qw-eyebrow">Profile · {v.profile}</div>
          <Text size="sm" fw={600} c="gray.1" mt={2}>{v.title}</Text>
          <Text size="11px" c="dimmed" ff="monospace">{v.profileId}@{v.version}</Text>
        </div>
        <Badge size="md" radius="xs" variant="light" color={v.conforms ? "signal" : v.verdict === "refused" ? "gray" : "red"}>
          {v.conforms ? "Conforms" : v.verdict === "refused" ? "Refused" : "Does not conform"}
        </Badge>
      </Group>
      {!v.conforms && v.failedMustCount > 0 && (
        <Text size="11px" c="gray.4" mt={6}>
          {v.failedMustCount} MUST rule(s) not met, e.g. <span className="font-mono">{v.failedMust.slice(0, 3).join(", ")}</span>
        </Text>
      )}
      <Group mt={8} gap="xs">
        <Button size="compact-xs" radius={2} variant="default" onClick={() => openValidationReport(v.profile).then(() => setErr(null)).catch((e: Error) => setErr(e.message))}>
          Full report
        </Button>
        {err && <Text size="11px" c="red.4">{err}</Text>}
      </Group>
    </Card>
  );
}

function InterfaceDetail({ r }: { r: InterfaceRow }) {
  return (
    <Stack gap="sm" px="md" py="sm" style={{ background: "var(--mantine-color-dark-7)" }}>
      <Group gap="lg" wrap="wrap">
        <Text size="11px" c="dimmed">Protocol: <b>{[r.protocol, r.protocolVersion].filter(Boolean).join(" ") || "-"}</b></Text>
        <Text size="11px" c="dimmed">Type: <b>{r.interfaceType}</b></Text>
        <Text size="11px" c="dimmed">Enablement: <b>{r.enablement}</b>{r.minimumVersion && <> (minimum {r.minimumVersion})</>}</Text>
        <Text size="11px" c="dimmed">Coexistence: <b>{r.coexistence}</b></Text>
        <Text size="11px" c="dimmed">Module validation: <b>{r.assurance}</b>{r.assuranceRef && <> · {r.assuranceRef}</>}</Text>
        {r.endpoints.length > 0 && <Text size="11px" c="dimmed">Endpoints: <span className="font-mono">{r.endpoints.join(", ")}</span></Text>}
      </Group>

      <div>
        <div className="qw-eyebrow mb-1">Algorithms in use, by purpose</div>
        <Group gap="lg" wrap="wrap">
          {Object.entries(r.algorithms).map(([k, v]) => (
            <Text key={k} size="xs" c="gray.3">{k}: <span className="font-mono">{v.join(", ")}</span></Text>
          ))}
          {Object.keys(r.algorithms).length === 0 && <Text size="xs" c="dimmed">none observed</Text>}
        </Group>
      </div>

      <div>
        <div className="qw-eyebrow mb-1">Capability per purpose (Q1) and how it is known</div>
        <Stack gap={2}>
          {Object.entries(r.capability).map(([p, s]) => (
            <Text key={p} size="xs" c="gray.3">
              <span style={{ display: "inline-block", width: 140 }}>{PURPOSE_LABEL[p] ?? p}</span>
              <b>{s}</b>
              {r.basis[`capabilityByPurpose:${p}`] && <span className="text-gray-500"> — {r.basis[`capabilityByPurpose:${p}`]}</span>}
            </Text>
          ))}
        </Stack>
      </div>

      {r.peerConstraints && <Text size="xs" c="orange.3">Peers (Q4): {r.peerConstraints}</Text>}

      {(r.assuranceCertificates.length > 0 || r.assuranceCandidates.length > 0) && (
        <div>
          <div className="qw-eyebrow mb-1">Assurance (Q5)</div>
          <Stack gap={2}>
            {r.assuranceCertificates.map((c) => <Text key={c} size="xs" c="signal.3">Validated: {c}</Text>)}
            {r.assuranceCandidates.map((c) => <Text key={c} size="xs" c="yellow.3">Candidate, not established: {c}</Text>)}
          </Stack>
        </div>
      )}

      {(r.owner.length > 0 || r.businessService.length > 0) && (
        <Text size="11px" c="dimmed">
          Owner <b>{r.owner.join(", ") || "-"}</b> · application <b>{r.application.join(", ") || "-"}</b>
          {r.businessService.length > 0 && <> · business service <b>{r.businessService.join(", ")}</b></>}
          {r.criticality && <> · criticality <b>{r.criticality}</b></>}
          {r.contextSource.length > 0 && <> · context from <span className="font-mono">{r.contextSource.join(", ")}</span></>}
        </Text>
      )}
      <Text size="xs" c="gray.3">
        Implementation <span className="font-mono">{r.implementation}</span>
        {r.implementationConfidence !== "unknown" && (
          <> · <b>{r.implementationConfidence}</b>
            {r.implementationSource && <> from <span className="font-mono">{r.implementationSource}</span></>}
            {r.implementationConfidence === "inferred" && <> (not stated as implementationPurl)</>}
          </>
        )}
      </Text>
      {(r.keyTypes.length > 0 || r.keyTypesSupported.length > 0 || r.keyWrapping) && (
        <Text size="xs" c="gray.3">
          Keys (Q6): in use <span className="font-mono">{r.keyTypes.join(", ") || "-"}</span>
          {" · "}supported <span className="font-mono">{r.keyTypesSupported.join(", ") || "-"}</span>
          {" · "}wrapping <span className="font-mono">{r.keyWrapping ?? "-"}</span>
        </Text>
      )}

      {r.notStated.length > 0 && (
        <div>
          <div className="qw-eyebrow mb-1">Not stated (declared unknown)</div>
          <Text size="11px" c="yellow.3" ff="monospace">{r.notStated.join(", ")}</Text>
        </div>
      )}

      {r.nextStepText && (
        <Text size="11px" c="dimmed">
          Next step is a judgement by <b>{r.planAnnotator ?? "unknown"}</b>{r.planDate && <> on {r.planDate.slice(0, 10)}</>}, not a fact.
        </Text>
      )}

      <div>
        <div className="qw-eyebrow mb-1">Evidence</div>
        <Stack gap={2}>
          {r.evidence.map((e) => (
            <Text key={e.bomRef} size="xs" c="gray.3">
              <Badge size="xs" radius="xs" variant="outline" color="gray" mr={6}>{e.assetType}</Badge>
              {e.name} <span className="font-mono text-gray-500">{e.bomRef}</span>
              {e.locations.length > 0 && <span className="text-gray-500"> · seen at {e.locations.slice(0, 4).join(", ")}{e.locations.length > 4 ? " …" : ""}</span>}
            </Text>
          ))}
          {r.evidence.length === 0 && <Text size="xs" c="dimmed">No component evidence linked.</Text>}
        </Stack>
        {Object.entries(r.basis).filter(([k]) => !k.startsWith("capabilityByPurpose:")).length > 0 && (
          <Stack gap={0} mt={4}>
            {Object.entries(r.basis).filter(([k]) => !k.startsWith("capabilityByPurpose:")).map(([k, v]) => (
              <Text key={k} size="10px" c="dimmed">{k}: {v}</Text>
            ))}
          </Stack>
        )}
      </div>
    </Stack>
  );
}

export default function InterfacesPage() {
  const { data, isLoading, isError, error } = useQuery({ queryKey: ["interfaces"], queryFn: fetchInterfaces });
  const [open, setOpen] = useState<string | null>(null);
  const [kind, setKind] = useState("all");
  const [kex, setKex] = useState("all");
  const [who, setWho] = useState("all");
  const [q, setQ] = useState("");
  const [csvErr, setCsvErr] = useState<string | null>(null);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.interfaces ?? []).filter((r) =>
      (kind === "all" || r.kind === kind)
      && (kex === "all" || r.keyExchange === kex)
      && (who === "all" || (r.whoActs ?? "none") === who)
      && (!needle || r.name.toLowerCase().includes(needle) || r.owner.join(" ").toLowerCase().includes(needle)));
  }, [data, kind, kex, who, q]);

  if (isLoading) return <Spinner className="h-64" />;
  if (isError || !data) return <EmptyState title="Interfaces unavailable">{(error as Error)?.message}</EmptyState>;

  const all = data.interfaces;
  const count = (f: (r: InterfaceRow) => boolean) => all.filter(f).length;
  const kinds = Array.from(new Set(all.map((r) => r.kind))).sort();

  return (
    <div className="space-y-5">
      <PageHeader
        title="Interfaces"
        subtitle="One row per cryptographic interface: can it use post-quantum crypto, what enabling it takes, what blocks it and who acts. Capability and blockers are facts from the CBOM (unknown where QuantaWatch cannot tell); next step and who acts are dated judgements."
        actions={
          <Group gap="xs">
            <Button size="xs" radius={2} variant="default" onClick={() => downloadInterfacesCsv().then(() => setCsvErr(null)).catch((e: Error) => setCsvErr(e.message))}>Export CSV</Button>
            {csvErr && <Text size="11px" c="red.4">{csvErr}</Text>}
          </Group>
        }
      />

      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <Stat label="Interfaces" value={all.length} accent="brand" />
        <Stat label="PQC key exchange available" value={count((r) => r.keyExchange === "available")} accent="emerald" />
        <Stat label="Unknown" value={count((r) => r.keyExchange === "unknown")} accent="amber" />
        <Stat label="Not planned" value={count((r) => r.keyExchange === "not-planned")} accent={count((r) => r.keyExchange === "not-planned") > 0 ? "rose" : "emerald"} />
        <Stat label="Hardware must change" value={count((r) => r.whoActs === "hardware")} accent="violet" />
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {data.validation.map((v) => <VerdictCard key={v.profile} v={v} />)}
      </div>

      <Card>
        <Group justify="space-between" className="border-b border-white/10 px-4 py-2.5" wrap="wrap" gap="xs">
          <div className="qw-eyebrow">Interfaces</div>
          <Group gap="xs" wrap="wrap">
            <TextInput size="xs" radius={2} w={180} placeholder="Search name or owner" value={q} onChange={(e) => setQ(e.currentTarget.value)} />
            <Select size="xs" radius={2} w={150} value={kind} onChange={(v) => setKind(v ?? "all")} comboboxProps={{ radius: 2 }}
              data={[{ value: "all", label: "All kinds" }, ...kinds.map((k) => ({ value: k, label: KIND_LABEL[k] ?? k }))]} />
            <Select size="xs" radius={2} w={170} value={kex} onChange={(v) => setKex(v ?? "all")} comboboxProps={{ radius: 2 }}
              data={[{ value: "all", label: "Any key exchange" }, ...Object.entries(CAPABILITY).map(([k, m]) => ({ value: k, label: m.label }))]} />
            <Select size="xs" radius={2} w={160} value={who} onChange={(v) => setWho(v ?? "all")} comboboxProps={{ radius: 2 }}
              data={[{ value: "all", label: "Anyone acts" }, ...Object.entries(WHO).map(([k, l]) => ({ value: k, label: l }))]} />
          </Group>
        </Group>
        {all.length === 0 ? (
          <EmptyState title="No interfaces yet">
            Interfaces come from TLS / SSH scans, keystores and data-at-rest findings, KMS connectors, declared HSMs and VPN gateways (Hardware), and Vault PKI.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="qw-eyebrow border-b border-white/10 text-left">
                  <th className="px-4 py-2.5 font-semibold">Interface</th>
                  <th className="px-4 py-2.5 font-semibold">Key exchange</th>
                  <th className="px-4 py-2.5 font-semibold">Authentication</th>
                  <th className="px-4 py-2.5 font-semibold">Next step</th>
                  <th className="px-4 py-2.5 font-semibold">Who acts</th>
                  <th className="px-4 py-2.5 font-semibold">Blocker</th>
                  <th className="px-4 py-2.5 font-semibold">Owner</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {rows.map((r) => (
                  <Fragment key={r.bomRef}>
                    <tr className="cursor-pointer transition-colors hover:bg-white/5" onClick={() => setOpen(open === r.bomRef ? null : r.bomRef)}>
                      <td className="px-4 py-2.5">
                        <div className="text-sm font-medium text-white">{r.name}</div>
                        <div className="text-xs text-gray-500">
                          {KIND_LABEL[r.kind] ?? r.kind} · {r.interfaceType}
                          {r.notStated.length > 0 && <> · {r.notStated.length} not stated</>}
                        </div>
                      </td>
                      <td className="px-4 py-2.5"><CapabilityBadge c={r.keyExchange} /></td>
                      <td className="px-4 py-2.5"><CapabilityBadge c={r.authentication} /></td>
                      <td className="px-4 py-2.5 text-xs text-gray-300">
                        {r.priority && <Badge size="xs" radius="xs" variant="light" color={PRIORITY_COLOR[r.priority] ?? "gray"} mr={6}>{r.priority}</Badge>}
                        {r.nextStepText ?? <span className="text-gray-500">no judgement (facts only)</span>}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-gray-300">{r.whoActs ? WHO[r.whoActs] ?? r.whoActs : "-"}</td>
                      <td className="px-4 py-2.5 text-xs text-gray-300">{r.blocker}</td>
                      <td className="px-4 py-2.5 text-xs text-gray-400">{r.owner.join(", ")}</td>
                    </tr>
                    <tr>
                      <td colSpan={7} className="p-0">
                        <Collapse in={open === r.bomRef}>
                          {open === r.bomRef && <Box><InterfaceDetail r={r} /></Box>}
                        </Collapse>
                      </td>
                    </tr>
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Text size="10px" c="dimmed">{data.profileSource}</Text>
    </div>
  );
}
