import { Fragment, useEffect, useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Anchor, Badge, Box, Button, Collapse, Group, Select, Stack, Text, TextInput } from "@mantine/core";
import {
  fetchHardware, saveOverride, clearOverride, fetchDeviceOverride, declareDevice, deleteDeclaredDevice, downloadRequirements,
} from "../api/hardware";
import type { HwAssessment, HwClass, HwOverride, Verdict } from "../api/hardware";
import { Card, PageHeader, Stat, Spinner, EmptyState } from "../components/ui";

const VERDICT: Record<Verdict, { label: string; color: string }> = {
  replace: { label: "Replace", color: "red" },
  "software-upgradable": { label: "Software fix", color: "brand" },
  unknown: { label: "Unknown", color: "yellow" },
  "no-action": { label: "No action", color: "signal" },
};
const PRIORITY_COLOR: Record<string, string> = { P0: "red", P1: "orange", P2: "yellow", P3: "gray" };
const SOURCE_LABEL: Record<string, string> = { "host-agent": "agent", redfish: "Redfish", manual: "declared" };

function VerdictBadge({ v }: { v: Verdict }) {
  const m = VERDICT[v] ?? VERDICT.unknown;
  return <Badge variant="light" color={m.color} radius="xs" size="sm" tt="none" fw={600}>{m.label}</Badge>;
}

function RequirementsExport({ classes }: { classes: HwClass[] }) {
  const [cls, setCls] = useState("server");
  const [err, setErr] = useState<string | null>(null);
  const run = (fmt: "md" | "json") => downloadRequirements(cls, fmt).then(() => setErr(null)).catch((e: Error) => setErr(e.message));
  return (
    <Group gap="xs" align="flex-end">
      <Select size="xs" radius={2} label="Procurement requirements for" value={cls} onChange={(v) => setCls(v ?? "server")} w={210}
        comboboxProps={{ radius: 2 }} data={classes.map((c) => ({ value: c.id, label: c.label }))} />
      <Button size="xs" radius={2} color="brand" onClick={() => run("md")}>Markdown</Button>
      <Button size="xs" radius={2} variant="default" onClick={() => run("json")}>JSON</Button>
      {err && <Text size="11px" c="red.4">{err}</Text>}
    </Group>
  );
}

function OverrideForm({ device, classes, onSaved }: { device: HwAssessment; classes: HwClass[]; onSaved: () => void }) {
  const [ov, setOv] = useState<HwOverride>({});
  const { data } = useQuery({ queryKey: ["hardware-override", device.id], queryFn: () => fetchDeviceOverride(device.id) });
  useEffect(() => { if (data?.override) setOv(data.override); }, [data]);
  const save = useMutation({ mutationFn: () => saveOverride(device.id, ov), onSuccess: onSaved });
  const reset = useMutation({ mutationFn: () => clearOverride(device.id), onSuccess: () => { setOv({}); onSaved(); } });
  const set = (k: keyof HwOverride, v: unknown) => setOv((o) => ({ ...o, [k]: v === "" ? null : v }));
  return (
    <Box>
      <Text size="11px" c="dimmed" mb={6}>Lifecycle data you know better than the agent. Service life defaults are organizational planning values, not a standard.</Text>
      <Group gap="sm" align="flex-end" wrap="wrap">
        <TextInput size="xs" radius={2} type="date" label="In service since" value={ov.inServiceDate ?? ""} onChange={(e) => set("inServiceDate", e.currentTarget.value)} w={150} />
        <TextInput size="xs" radius={2} type="number" label="Service life (years)" value={ov.serviceLifeYears ?? ""} placeholder={String(device.lifecycle.serviceLifeYears ?? "")}
          onChange={(e) => set("serviceLifeYears", e.currentTarget.value === "" ? null : Number(e.currentTarget.value))} w={130} />
        <TextInput size="xs" radius={2} type="date" label="Planned refresh" value={ov.refreshDate ?? ""} onChange={(e) => set("refreshDate", e.currentTarget.value)} w={150} />
        <TextInput size="xs" radius={2} type="date" label="Vendor support ends" value={ov.vendorSupportEnd ?? ""} onChange={(e) => set("vendorSupportEnd", e.currentTarget.value)} w={150} />
        <Select size="xs" radius={2} label="Firmware updates" w={150} comboboxProps={{ radius: 2 }}
          value={ov.firmwareUpdatesAvailable == null ? "" : String(ov.firmwareUpdatesAvailable)}
          onChange={(v) => set("firmwareUpdatesAvailable", v === "" || v == null ? null : v === "true")}
          data={[{ value: "", label: "Unknown" }, { value: "true", label: "Available" }, { value: "false", label: "Not available" }]} />
        <Select size="xs" radius={2} label="Device class" w={190} comboboxProps={{ radius: 2 }} clearable
          value={ov.deviceClass ?? null} onChange={(v) => set("deviceClass", v)} placeholder={device.classLabel}
          data={classes.map((c) => ({ value: c.id, label: c.label }))} />
        <TextInput size="xs" radius={2} label="Notes" value={ov.notes ?? ""} onChange={(e) => set("notes", e.currentTarget.value)} w={220} />
        <Button size="xs" radius={2} color="brand" loading={save.isPending} onClick={() => save.mutate()}>Save</Button>
        {device.hasOverride && <Button size="xs" radius={2} variant="default" loading={reset.isPending} onClick={() => reset.mutate()}>Clear</Button>}
      </Group>
      {save.isError && <Text size="11px" c="red.4" mt={4}>{(save.error as Error).message}</Text>}
    </Box>
  );
}

function DeviceDetail({ d, classes, onChanged }: { d: HwAssessment; classes: HwClass[]; onChanged: () => void }) {
  const lc = d.lifecycle;
  const del = useMutation({ mutationFn: () => deleteDeclaredDevice(d.id), onSuccess: onChanged });
  return (
    <Stack gap="sm" px="md" py="sm" style={{ background: "var(--mantine-color-dark-7)" }}>
      <Text size="xs" c="gray.3">{lc.rationale}</Text>
      <Group gap="lg">
        <Text size="11px" c="dimmed">Refresh: <b>{lc.refreshDate ?? "unknown"}</b> ({lc.refreshBasis})</Text>
        <Text size="11px" c="dimmed">CNSA 2.0: <b>{lc.cnsaCategoryLabel}</b> - support/prefer {lc.cnsaSupportPreferBy ?? "-"}, exclusive {lc.cnsaExclusiveBy ?? "-"}</Text>
      </Group>

      <div>
        <div className="qw-eyebrow mb-1">Findings</div>
        <Stack gap={8}>
          {d.findings.map((f) => (
            <Box key={f.rule} style={{ borderLeft: "2px solid var(--mantine-color-dark-4)", paddingLeft: 10, opacity: f.advisory ? 0.8 : 1 }}>
              <Group gap={6}>
                <VerdictBadge v={f.verdict} />
                <Text size="sm" fw={600} c="gray.1">{f.title}</Text>
                {f.advisory && <Badge size="xs" variant="outline" color="gray" radius="xs">advisory</Badge>}
                <Text size="10px" c="dimmed" ff="monospace">{f.rule} · {f.confidence} confidence</Text>
              </Group>
              <Text size="xs" c="gray.4" mt={2}>{f.reason}</Text>
              {f.fix && <Text size="xs" c="brand.2" mt={2}>Fix: {f.fix}</Text>}
              <Group gap={8} mt={2}>
                {f.sources.map((s) => <Anchor key={s.id} href={s.url} target="_blank" rel="noreferrer" size="10px">{s.title}</Anchor>)}
              </Group>
            </Box>
          ))}
        </Stack>
      </div>

      {d.recommendations.length > 0 && (
        <div>
          <div className="qw-eyebrow mb-1">Capability requirements (vendor-neutral)</div>
          <Stack gap={6}>
            {d.recommendations.map((r) => (
              <Box key={r.capability}>
                <Group gap={6}>
                  <Badge size="xs" radius="xs" variant="light" color={r.kind === "replace" ? "red" : "yellow"}>{r.kind === "replace" ? "replacement must" : "ask the vendor"}</Badge>
                  <Text size="sm" fw={600} c="gray.1">{r.title}</Text>
                </Group>
                <Text size="xs" c="gray.4">{r.requirement}</Text>
                {r.catalogMatches && r.catalogMatches.length > 0 && (
                  <Text size="11px" c="dimmed">Your catalog: {r.catalogMatches.map((c) => c.name).join(", ")}</Text>
                )}
              </Box>
            ))}
          </Stack>
        </div>
      )}

      <OverrideForm device={d} classes={classes} onSaved={onChanged} />
      {d.source === "manual" && (
        <Group><Button size="xs" radius={2} color="red" variant="subtle" loading={del.isPending} onClick={() => del.mutate()}>Remove declared device</Button></Group>
      )}
    </Stack>
  );
}

function DeclareDevice({ classes, onAdded }: { classes: HwClass[]; onAdded: () => void }) {
  const [name, setName] = useState("");
  const [cls, setCls] = useState("hsm");
  const [algs, setAlgs] = useState("");
  const [updatable, setUpdatable] = useState("");
  const [bootKey, setBootKey] = useState("");
  const [fused, setFused] = useState("");
  // FPGA / custom silicon (shown for those classes).
  const [bitAuth, setBitAuth] = useState("");
  const [bitAuthUpd, setBitAuthUpd] = useState("");
  const [bitEnc, setBitEnc] = useState("");
  const [reconf, setReconf] = useState("");
  const [fabric, setFabric] = useState("");
  const [rom, setRom] = useState("");
  const [revocable, setRevocable] = useState("");
  const [sca, setSca] = useState("");
  const isFpga = cls === "fpga_accelerator";
  const isSoc = cls === "custom_silicon" || cls === "embedded";
  const add = useMutation({
    mutationFn: () => {
      const facts: Record<string, unknown> = {};
      const csv = (v: string) => v.split(",").map((x) => x.trim()).filter(Boolean);
      const yn = (v: string) => (v === "" ? undefined : v === "true");
      if (isFpga) {
        if (bitAuth.trim()) facts["fpga.bitstream_auth"] = bitAuth.trim();
        if (yn(bitAuthUpd) !== undefined) facts["fpga.bitstream_auth_updatable"] = yn(bitAuthUpd);
        if (bitEnc.trim()) facts["fpga.bitstream_encryption"] = bitEnc.trim();
        if (yn(reconf) !== undefined) facts["fpga.reconfigurable"] = yn(reconf);
        if (csv(fabric).length) facts["fpga.fabric_crypto"] = csv(fabric);
        facts["fpga.present"] = true;
      }
      if (isSoc) {
        if (csv(rom).length) facts["crypto.boot_rom_algorithms"] = csv(rom);
        if (yn(revocable) !== undefined) facts["crypto.boot_root_revocable"] = yn(revocable);
        if (yn(sca) !== undefined) facts["silicon.side_channel_tested"] = yn(sca);
      }
      const list = algs.split(",").map((s) => s.trim()).filter(Boolean);
      if (list.length) facts["crypto.hw_algorithms"] = list;
      if (updatable) facts["crypto.firmware_updatable"] = updatable === "true";
      if (bootKey.trim()) facts["crypto.boot_root_key"] = bootKey.trim();
      if (fused) facts["crypto.boot_root_fused"] = fused === "true";
      return declareDevice({ name: name.trim(), class: cls, facts });
    },
    onSuccess: () => { setName(""); setAlgs(""); setBootKey(""); onAdded(); },
  });
  return (
    <Card className="p-4">
      <Text fw={700} c="gray.1" size="sm">Declare an appliance</Text>
      <Text size="12px" c="dimmed" mb="sm">HSMs, VPN gateways, network and embedded devices, FPGA cards and custom SoCs that no agent can fully read. Enter only what the vendor documents; leave unknowns blank.</Text>
      <Group gap="sm" align="flex-end" wrap="wrap">
        <TextInput size="xs" radius={2} label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} w={200} />
        <Select size="xs" radius={2} label="Class" value={cls} onChange={(v) => setCls(v ?? "hsm")} w={190} comboboxProps={{ radius: 2 }}
          data={classes.map((c) => ({ value: c.id, label: c.label }))} />
        <TextInput size="xs" radius={2} label="Hardware algorithms" placeholder="RSA-4096, ECDSA-P384, AES-256" value={algs} onChange={(e) => setAlgs(e.currentTarget.value)} w={240} />
        <Select size="xs" radius={2} label="Firmware updatable" value={updatable} onChange={(v) => setUpdatable(v ?? "")} w={140} comboboxProps={{ radius: 2 }}
          data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
        <TextInput size="xs" radius={2} label="Boot-root key" placeholder="RSA-3072" value={bootKey} onChange={(e) => setBootKey(e.currentTarget.value)} w={120} />
        <Select size="xs" radius={2} label="Root fused" value={fused} onChange={(v) => setFused(v ?? "")} w={110} comboboxProps={{ radius: 2 }}
          data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
        <Button size="xs" radius={2} color="brand" loading={add.isPending} disabled={!name.trim()} onClick={() => add.mutate()}>Add</Button>
      </Group>
      {isFpga && (
        <Group gap="sm" align="flex-end" wrap="wrap" mt="sm">
          <TextInput size="xs" radius={2} label="Bitstream authentication" placeholder="RSA-4096, ECDSA-P384, LMS, none" value={bitAuth} onChange={(e) => setBitAuth(e.currentTarget.value)} w={220} />
          <Select size="xs" radius={2} label="Auth firmware updatable" value={bitAuthUpd} onChange={(v) => setBitAuthUpd(v ?? "")} w={170} comboboxProps={{ radius: 2 }}
            data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
          <TextInput size="xs" radius={2} label="Bitstream encryption" placeholder="AES-GCM-256" value={bitEnc} onChange={(e) => setBitEnc(e.currentTarget.value)} w={150} />
          <Select size="xs" radius={2} label="Reconfigurable" value={reconf} onChange={(v) => setReconf(v ?? "")} w={130} comboboxProps={{ radius: 2 }}
            data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No (OTP / locked)" }]} />
          <TextInput size="xs" radius={2} label="Crypto in the design" placeholder="AES-256-GCM, ECDH-P384" value={fabric} onChange={(e) => setFabric(e.currentTarget.value)} w={220} />
        </Group>
      )}
      {isSoc && (
        <Group gap="sm" align="flex-end" wrap="wrap" mt="sm">
          <TextInput size="xs" radius={2} label="Boot ROM verifies" placeholder="ECDSA-P256, LMS, ML-DSA-87" value={rom} onChange={(e) => setRom(e.currentTarget.value)} w={240} />
          <Select size="xs" radius={2} label="Revocable root keys" value={revocable} onChange={(v) => setRevocable(v ?? "")} w={160} comboboxProps={{ radius: 2 }}
            data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
          <Select size="xs" radius={2} label="Side-channel evaluated" value={sca} onChange={(v) => setSca(v ?? "")} w={170} comboboxProps={{ radius: 2 }}
            data={[{ value: "", label: "Unknown" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
        </Group>
      )}
      {add.isError && <Text size="11px" c="red.4" mt={4}>{(add.error as Error).message}</Text>}
    </Card>
  );
}

export default function HardwarePage() {
  const qc = useQueryClient();
  const { data, isLoading, isError, error } = useQuery({ queryKey: ["hardware"], queryFn: fetchHardware });
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>("all");
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["hardware"] });
    qc.invalidateQueries({ queryKey: ["hardware-override"] });
  };

  if (isLoading) return <Spinner className="h-64" />;
  if (isError || !data) return <EmptyState title="Hardware assessment unavailable">{(error as Error)?.message}</EmptyState>;

  const s = data.summary;
  const devices = data.devices.filter((d) => filter === "all" || d.verdict === filter);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Hardware"
        subtitle="Which devices reach post-quantum crypto with a software or firmware update, and which must be replaced - timed against refresh dates and CNSA 2.0. Every verdict cites its source; requirements never name vendors."
        actions={<RequirementsExport classes={data.classes} />}
      />

      <div className="grid grid-cols-2 gap-4 md:grid-cols-6">
        <Stat label="Devices" value={s.total} accent="brand" />
        <Stat label="Replace" value={s.verdicts.replace} accent={s.verdicts.replace > 0 ? "rose" : "emerald"} />
        <Stat label="Software fix" value={s.verdicts.softwareUpgradable} accent="violet" />
        <Stat label="Unknown" value={s.verdicts.unknown} accent="amber" />
        <Stat label="P0 (12 months)" value={s.p0} accent={s.p0 > 0 ? "rose" : "emerald"} />
        <Stat label="Next replace-before" value={<span style={{ fontSize: "1rem" }}>{s.nextReplaceBefore ?? "-"}</span>} accent="rose" />
      </div>

      <Card>
        <Group justify="space-between" className="border-b border-white/10 px-4 py-2.5">
          <div className="qw-eyebrow">Devices</div>
          <Select size="xs" radius={2} w={180} value={filter} onChange={(v) => setFilter(v ?? "all")} comboboxProps={{ radius: 2 }}
            data={[{ value: "all", label: "All verdicts" }, { value: "replace", label: "Replace" }, { value: "software-upgradable", label: "Software fix" }, { value: "unknown", label: "Unknown" }, { value: "no-action", label: "No action" }]} />
        </Group>
        {data.devices.length === 0 ? (
          <EmptyState title="No hardware facts yet">
            Enroll hosts with the agent (Endpoints), add a <span className="font-mono">redfish</span> connector for BMC inventory, or declare an appliance below.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="qw-eyebrow border-b border-white/10 text-left">
                  <th className="px-4 py-2.5 font-semibold">Device</th>
                  <th className="px-4 py-2.5 font-semibold">Verdict</th>
                  <th className="px-4 py-2.5 font-semibold">Priority</th>
                  <th className="px-4 py-2.5 font-semibold">Replace before</th>
                  <th className="px-4 py-2.5 font-semibold">Act by</th>
                  <th className="px-4 py-2.5 font-semibold">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {devices.map((d) => (
                  <Fragment key={d.id}>
                    <tr className="cursor-pointer transition-colors hover:bg-white/5" onClick={() => setOpen(open === d.id ? null : d.id)}>
                      <td className="px-4 py-2.5">
                        <div className="text-sm font-medium text-white">{d.name}</div>
                        <div className="text-xs text-gray-500">
                          {d.classLabel} · {SOURCE_LABEL[d.source] ?? d.source}
                          {(d.manufacturer || d.model) && <> · {[d.manufacturer, d.model].filter(Boolean).join(" ")}</>}
                          {d.hasOverride && <> · edited</>}
                        </div>
                      </td>
                      <td className="px-4 py-2.5"><VerdictBadge v={d.verdict} /></td>
                      <td className="px-4 py-2.5"><Badge size="sm" radius="xs" variant="light" color={PRIORITY_COLOR[d.lifecycle.priority] ?? "gray"}>{d.lifecycle.priority}</Badge></td>
                      <td className="px-4 py-2.5 font-mono text-xs text-gray-300">{d.verdict === "no-action" ? "-" : d.lifecycle.replaceBefore ?? "-"}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-gray-300">{d.lifecycle.actionBy ?? "-"}</td>
                      <td className="px-4 py-2.5 text-xs text-gray-400">{d.summary}</td>
                    </tr>
                    <tr>
                      <td colSpan={6} className="p-0">
                        <Collapse in={open === d.id}>
                          {open === d.id && <DeviceDetail d={d} classes={data.classes} onChanged={refresh} />}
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

      <DeclareDevice classes={data.classes} onAdded={refresh} />

      <Card className="p-4">
        <div className="qw-eyebrow mb-2">CNSA 2.0 transition dates</div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead><tr className="text-left text-gray-500"><th className="py-1 pr-4">Category</th><th className="py-1 pr-4">Support and prefer by</th><th className="py-1">Exclusively use by</th></tr></thead>
            <tbody>
              {data.cnsa2.categories.map((c) => (
                <tr key={c.id} className="text-gray-300"><td className="py-1 pr-4">{c.label}</td><td className="py-1 pr-4 font-mono">{c.supportPreferBy ?? "-"}</td><td className="py-1 font-mono">{c.exclusiveBy}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <Stack gap={2} mt="xs">
          {data.cnsa2.milestones.map((m) => <Text key={m.id} size="11px" c="dimmed"><b>{m.date}</b> - {m.text}</Text>)}
        </Stack>
        <Text size="10px" c="dimmed" mt="xs">Rules {data.rulesVersion}{data.catalogLoaded ? " · operator catalog loaded" : " · no product catalog (vendor-neutral)"} · as of {data.asOf}</Text>
      </Card>
    </div>
  );
}
