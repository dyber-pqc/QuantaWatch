import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Anchor, Badge, Box, Button, Collapse, Group, NumberInput, SegmentedControl, Select, SimpleGrid,
  Stack, Table, Text, TextInput, Tooltip as MTooltip,
} from "@mantine/core";
import {
  CartesianGrid, ComposedChart, Line, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { openAuthed } from "../api/client";
import {
  fetchMigrationBurndown, fetchMigrationProgram, fetchMigrationTimelines, m2302ExportUrl,
  runInteropCanary, saveMigrationSettings,
} from "../api/migration";
import type { CanaryReport, MigrationProgram, ProgramSettings, Wave, WaveStatus } from "../api/migration";
import { Card, EmptyState, PageHeader, Spinner, Stat } from "../components/ui";

const DAY = 86_400_000;
const ts = (d: string) => new Date(d.length === 10 ? `${d}T00:00:00Z` : d).getTime();
const fmtDate = (d?: string | number | null) =>
  d == null ? "—" : new Date(typeof d === "number" ? d : ts(d)).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
const fmtMonth = (d?: string | null) =>
  d == null ? "—" : new Date(ts(d)).toLocaleDateString(undefined, { year: "numeric", month: "short", timeZone: "UTC" });

const STATUS: Record<WaveStatus, { label: string; color: string }> = {
  planned: { label: "Planned", color: "gray" },
  in_progress: { label: "In progress", color: "brand" },
  done: { label: "Done", color: "signal" },
};

const VERDICT: Record<string, { label: string; color: string }> = {
  ready_for_hybrid_required: { label: "Ready to require hybrid", color: "signal" },
  already_hybrid_required: { label: "Already hybrid-required", color: "signal" },
  server_not_hybrid: { label: "Server not hybrid", color: "yellow" },
  path_intolerant: { label: "Path intolerant", color: "red" },
  unreachable: { label: "Unreachable", color: "gray" },
  inconclusive: { label: "Inconclusive", color: "orange" },
};

/** Gantt-style schedule: one bar per wave, with its binding deadline marked. */
function Schedule({ program }: { program: MigrationProgram }) {
  const start = ts(program.programStart);
  const lastDeadline = Math.max(...program.timeline.categories.map((c) => ts(c.completeBy)));
  const end = Math.max(ts(program.projectedCompletion), lastDeadline) + 60 * DAY;
  const pos = (t: number) => `${Math.min(100, Math.max(0, ((t - start) / (end - start)) * 100))}%`;
  const years: number[] = [];
  for (let y = new Date(start).getUTCFullYear() + 1; y <= new Date(end).getUTCFullYear(); y++) years.push(y);
  const today = Date.now();

  return (
    <Box>
      <Box pos="relative" h={18} mb={4} style={{ marginLeft: 220 }}>
        {years.map((y) => (
          <Text key={y} ff="monospace" size="10px" c="dimmed" pos="absolute" style={{ left: pos(Date.UTC(y, 0, 1)), transform: "translateX(-50%)" }}>{y}</Text>
        ))}
      </Box>
      <Stack gap={6}>
        {program.waves.map((w) => (
          <Group key={w.id} gap={0} wrap="nowrap" align="center">
            <Text size="12px" c="gray.3" w={220} pr={8} truncate="end" title={w.name}>{w.name}</Text>
            <Box pos="relative" h={20} style={{ flex: 1, background: "var(--mantine-color-dark-7)", borderRadius: 2 }}>
              {years.map((y) => (
                <Box key={y} pos="absolute" top={0} bottom={0} style={{ left: pos(Date.UTC(y, 0, 1)), borderLeft: "1px dashed var(--mantine-color-dark-4)" }} />
              ))}
              <MTooltip label={`${fmtDate(w.scheduledStart)} → ${fmtDate(w.scheduledEnd)} · ${w.effortDays} person-days`}>
                <Box pos="absolute" top={3} bottom={3}
                  style={{
                    left: pos(ts(w.scheduledStart)),
                    width: `max(3px, calc(${pos(ts(w.scheduledEnd))} - ${pos(ts(w.scheduledStart))}))`,
                    background: w.status === "done" ? "var(--mantine-color-signal-6)" : w.atRisk ? "var(--mantine-color-red-6)" : "var(--mantine-color-brand-5)",
                    borderRadius: 2,
                  }} />
              </MTooltip>
              <MTooltip label={`Deadline ${fmtDate(w.deadline)} — ${w.deadlineCategory}`}>
                <Box pos="absolute" top={-2} bottom={-2} w={3} style={{ left: pos(ts(w.deadline)), background: "var(--mantine-color-yellow-5)" }} />
              </MTooltip>
            </Box>
          </Group>
        ))}
        <Group gap={0} wrap="nowrap">
          <Box w={220} />
          <Box pos="relative" h={14} style={{ flex: 1 }}>
            <Box pos="absolute" top={0} bottom={0} w={1} style={{ left: pos(today), background: "var(--mantine-color-gray-5)" }} />
            <Text pos="absolute" size="10px" c="dimmed" style={{ left: pos(today), transform: "translateX(4px)" }}>today</Text>
          </Box>
        </Group>
      </Stack>
      <Group gap="md" mt="xs">
        <Group gap={6}><Box w={14} h={8} bg="brand.5" /><Text size="11px" c="dimmed">scheduled</Text></Group>
        <Group gap={6}><Box w={14} h={8} bg="red.6" /><Text size="11px" c="dimmed">cannot finish by deadline</Text></Group>
        <Group gap={6}><Box w={3} h={12} bg="yellow.5" /><Text size="11px" c="dimmed">binding deadline</Text></Group>
      </Group>
    </Box>
  );
}

function BurndownChart() {
  const { data: b, isLoading } = useQuery({ queryKey: ["migration-burndown"], queryFn: fetchMigrationBurndown });
  if (isLoading) return <Spinner className="py-10" />;
  if (!b) return <EmptyState title="No burn-down yet">A snapshot is recorded after each scan.</EmptyState>;

  type Row = { t: number; remaining?: number; derived?: number; projected?: number; ideal?: number };
  // Backfilled points (rebuilt from older scans) get their own, lighter series;
  // the first recorded point repeats on it so the two lines join.
  const data: Row[] = b.points.map((p) =>
    p.derived ? { t: ts(p.timestamp), derived: p.remainingAssets } : { t: ts(p.timestamp), remaining: p.remainingAssets });
  const hasDerived = data.some((r) => r.derived != null);
  const firstRecorded = data.find((r) => r.remaining != null);
  if (hasDerived && firstRecorded) firstRecorded.derived = firstRecorded.remaining;
  const deadline = ts(b.finalDeadline);
  // Projection from now to the trend's completion (or the schedule's when
  // there is no downward trend yet), and the straight line to the deadline.
  const projEnd = b.projectedCompletion ? ts(b.projectedCompletion) : ts(b.scheduledCompletion);
  const last = data[data.length - 1];
  if (last && last.remaining != null) {
    last.projected = last.remaining;
    last.ideal = last.remaining;
    data.push({ t: projEnd, projected: 0 });
    data.push({ t: deadline, ideal: 0 });
    data.sort((x, y) => x.t - y.t);
  }

  return (
    <Box>
      <Group gap="lg" mb="xs">
        <Text size="12px" c="dimmed">Velocity: <Text span c="gray.2" fw={600}>{b.velocityPerWeek != null ? `${b.velocityPerWeek} assets/wk` : "not enough history"}</Text></Text>
        <Text size="12px" c="dimmed">Trend completion: <Text span c="gray.2" fw={600}>{b.projectedCompletion ? fmtDate(b.projectedCompletion) : "not burning down yet"}</Text></Text>
        <Text size="12px" c="dimmed">Schedule completion: <Text span c="gray.2" fw={600}>{fmtDate(b.scheduledCompletion)}</Text></Text>
      </Group>
      <Box h={240}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 8, right: 16, left: -16, bottom: 0 }}>
            <CartesianGrid stroke="#3b3a39" strokeDasharray="3 3" vertical={false} />
            <XAxis dataKey="t" type="number" scale="time" domain={["dataMin", "dataMax"]}
              tick={{ fill: "#64748b", fontSize: 11 }} tickLine={false} axisLine={{ stroke: "#3b3a39" }}
              tickFormatter={(v) => new Date(v).toLocaleDateString(undefined, { year: "2-digit", month: "short", timeZone: "UTC" })} minTickGap={40} />
            <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 11 }} tickLine={false} axisLine={{ stroke: "#3b3a39" }} width={40} />
            <Tooltip labelFormatter={(v) => fmtDate(Number(v))}
              contentStyle={{ background: "#1f1f1f", border: "1px solid #3b3a39", fontSize: 12 }} />
            <ReferenceLine x={deadline} stroke="#f2c94c" strokeDasharray="4 4" label={{ value: "final deadline", fill: "#f2c94c", fontSize: 10, position: "insideTopRight" }} />
            {hasDerived && (
              <Line type="stepAfter" dataKey="derived" name="Remaining assets (backfilled, derived)" stroke="#7f85f5" strokeOpacity={0.45} strokeWidth={2} strokeDasharray="2 3" dot={{ r: 2, fillOpacity: 0.45, strokeOpacity: 0.45 }} connectNulls isAnimationActive={false} />
            )}
            <Line type="stepAfter" dataKey="remaining" name="Remaining assets" stroke="#7f85f5" strokeWidth={2.5} dot={{ r: 2 }} connectNulls={false} isAnimationActive={false} />
            <Line type="linear" dataKey="projected" name="Projected" stroke="#7f85f5" strokeDasharray="6 4" dot={false} connectNulls isAnimationActive={false} />
            <Line type="linear" dataKey="ideal" name="Needed to hit deadline" stroke="#f2c94c" strokeOpacity={0.6} dot={false} connectNulls isAnimationActive={false} />
          </ComposedChart>
        </ResponsiveContainer>
      </Box>
      {hasDerived && (
        <Group gap="md" mt={6}>
          <Group gap={6}><Box w={14} h={3} bg="#7f85f5" /><Text size="11px" c="dimmed">recorded after each scan</Text></Group>
          <Group gap={6}><Box w={14} h={3} bg="#7f85f5" style={{ opacity: 0.45 }} /><Text size="11px" c="dimmed">backfilled from older scans (derived)</Text></Group>
        </Group>
      )}
      <Text size="11px" c="dimmed" mt={6}>{b.method}</Text>
      <Table mt="sm" fz="12px" verticalSpacing={4} withRowBorders={false}>
        <Table.Thead>
          <Table.Tr><Table.Th>Category</Table.Th><Table.Th ta="right">Remaining</Table.Th><Table.Th>Deadline</Table.Th><Table.Th ta="right">Needed /wk</Table.Th><Table.Th ta="right">Observed /wk</Table.Th><Table.Th>On track</Table.Th></Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {b.categories.filter((c) => c.remaining > 0).map((c) => (
            <Table.Tr key={c.id}>
              <Table.Td>{c.name}</Table.Td>
              <Table.Td ta="right" ff="monospace">{c.remaining}</Table.Td>
              <Table.Td>{fmtDate(c.deadline)}</Table.Td>
              <Table.Td ta="right" ff="monospace">{c.requiredPerWeek ?? "—"}</Table.Td>
              <Table.Td ta="right" ff="monospace">{c.velocityPerWeek ?? "—"}</Table.Td>
              <Table.Td>
                {c.onTrack == null ? <Text size="11px" c="dimmed">no history</Text>
                  : <Badge size="xs" radius={2} variant="light" color={c.onTrack ? "signal" : "red"}>{c.onTrack ? "yes" : "no"}</Badge>}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Box>
  );
}

function WaveCard({ wave, onStatus, saving }: { wave: Wave; onStatus: (s: WaveStatus) => void; saving: boolean }) {
  const [open, setOpen] = useState(false);
  const st = STATUS[wave.status];
  return (
    <Card className="p-4">
      <Group justify="space-between" align="flex-start" wrap="nowrap">
        <div style={{ minWidth: 0 }}>
          <Group gap={8} mb={4}>
            <Text ff="monospace" size="11px" c="dimmed">{wave.id}</Text>
            <Badge size="sm" radius={2} variant="light" color={st.color} tt="none">{st.label}</Badge>
            {wave.atRisk && <Badge size="sm" radius={2} variant="filled" color="red" tt="none">At risk</Badge>}
            {wave.milestoneOverdue && <Badge size="sm" radius={2} variant="light" color="yellow" tt="none">Interim milestone passed</Badge>}
            {wave.entryGate?.blocking && (
              <MTooltip label={wave.entryGate.reasons.join("; ")} multiline w={360}>
                <Badge size="sm" radius={2} variant="light" color="red" tt="none">Entry gated: canary {wave.entryGate.requireCanary}</Badge>
              </MTooltip>
            )}
            {wave.entryGate?.override && (
              <MTooltip label={`${wave.entryGate.override.by}: ${wave.entryGate.override.reason}`} multiline w={360}>
                <Badge size="sm" radius={2} variant="light" color="yellow" tt="none">Gate overridden until {fmtDate(wave.entryGate.override.expiresAt)}</Badge>
              </MTooltip>
            )}
          </Group>
          <Text fw={600} c="white">{wave.name}</Text>
          <Text size="12px" c="dimmed" mt={4} maw="90ch">{wave.rationale}</Text>
        </div>
        <Select size="xs" w={140} value={wave.status} disabled={saving} allowDeselect={false}
          data={[{ value: "planned", label: "Planned" }, { value: "in_progress", label: "In progress" }, { value: "done", label: "Done" }]}
          onChange={(v) => v && onStatus(v as WaveStatus)} />
      </Group>
      <SimpleGrid cols={{ base: 2, md: 5 }} mt="sm" spacing="xs">
        <Text size="12px" c="dimmed">Scope <Text span c="gray.2" fw={600}>{wave.assetCount} assets · {wave.itemCount} items</Text></Text>
        <Text size="12px" c="dimmed">Effort <Text span c="gray.2" fw={600}>{wave.effortDays} d ({wave.durationWeeks} wk)</Text></Text>
        <Text size="12px" c="dimmed">Schedule <Text span c="gray.2" fw={600}>{fmtDate(wave.scheduledStart)} → {fmtDate(wave.scheduledEnd)}</Text></Text>
        <Text size="12px" c="dimmed">Deadline <Text span c={wave.atRisk ? "red.4" : "gray.2"} fw={600}>{fmtDate(wave.deadline)}</Text></Text>
        <Text size="12px" c="dimmed">After <Text span c="gray.2" fw={600}>{wave.dependsOn.length ? wave.dependsOn.join(", ") : "—"}</Text></Text>
      </SimpleGrid>
      <Group gap={6} mt="xs">
        {wave.owners.map((o) => (
          <Badge key={o.owner} size="sm" radius={2} variant="light" color={o.owner === "unassigned" ? "orange" : "gray"} tt="none">
            {o.owner} · {o.assets} assets · {o.effortDays} d
          </Badge>
        ))}
      </Group>
      {wave.riskReasons.map((r) => (
        <Text key={r} size="12px" c={r.includes("milestone") ? "yellow.4" : "red.4"} mt={4}>⚠ {r}</Text>
      ))}
      <Button size="compact-xs" variant="subtle" mt="xs" onClick={() => setOpen((o) => !o)}>
        {open ? "Hide" : "Show"} criteria & items
      </Button>
      <Collapse in={open}>
        <SimpleGrid cols={{ base: 1, md: 2 }} mt="xs">
          <div>
            <Text size="11px" ff="monospace" c="dimmed" tt="uppercase">Entry criteria</Text>
            {wave.entryCriteria.map((c) => <Text key={c} size="12px" c="gray.3">• {c}</Text>)}
          </div>
          <div>
            <Text size="11px" ff="monospace" c="dimmed" tt="uppercase">Exit criteria</Text>
            {wave.exitCriteria.map((c) => <Text key={c} size="12px" c="gray.3">• {c}</Text>)}
          </div>
        </SimpleGrid>
        <Table mt="sm" fz="12px" verticalSpacing={3}>
          <Table.Thead>
            <Table.Tr><Table.Th ta="right">Score</Table.Th><Table.Th>Asset</Table.Th><Table.Th>Change</Table.Th><Table.Th>Owner</Table.Th><Table.Th>Category</Table.Th><Table.Th ta="right">Days</Table.Th></Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {wave.items.slice(0, 50).map((i) => (
              <Table.Tr key={i.findingId}>
                <Table.Td ta="right" ff="monospace">{i.priorityScore}</Table.Td>
                <Table.Td ff="monospace" style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={i.asset}>{i.asset}</Table.Td>
                <Table.Td>{i.currentAlgorithm} → {i.targetAlgorithm}</Table.Td>
                <Table.Td>{i.owner}</Table.Td>
                <Table.Td>{i.categoryName}</Table.Td>
                <Table.Td ta="right" ff="monospace">{i.effortDays}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {wave.items.length > 50 && <Text size="11px" c="dimmed">… {wave.items.length - 50} more</Text>}
      </Collapse>
    </Card>
  );
}

function CanaryResult({ r }: { r: CanaryReport }) {
  const v = VERDICT[r.verdict] ?? VERDICT.inconclusive;
  return (
    <Box mt="sm">
      <Group gap={8}>
        <Text ff="monospace" size="12px" c="gray.2">{r.host}:{r.port}</Text>
        <Badge size="sm" radius={2} variant="light" color={v.color} tt="none">{v.label}</Badge>
        <Text size="11px" c="dimmed">{fmtDate(r.testedAt)}</Text>
      </Group>
      <Text size="12px" c="gray.3" mt={4}>{r.summary}</Text>
      <Table mt={6} fz="12px" verticalSpacing={2}>
        <Table.Thead>
          <Table.Tr><Table.Th>Probe</Table.Th><Table.Th>Outcome</Table.Th><Table.Th ta="right">ClientHello</Table.Th><Table.Th>Group</Table.Th><Table.Th>HRR</Table.Th><Table.Th ta="right">ms</Table.Th></Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {r.probes.map((p) => (
            <Table.Tr key={p.name}>
              <Table.Td ff="monospace">{p.name}</Table.Td>
              <Table.Td><Text size="12px" c={p.outcome === "ok" ? "signal.4" : "red.4"} title={p.error}>{p.outcome}{p.attempts > 1 ? " (retried)" : ""}</Text></Table.Td>
              <Table.Td ta="right" ff="monospace">{p.clientHelloBytes} B / {p.clientHelloSegments} seg</Table.Td>
              <Table.Td ff="monospace">{p.negotiatedGroup ?? "—"}</Table.Td>
              <Table.Td>{p.helloRetryRequest ? `yes${p.hrrSelectedGroup ? ` → ${p.hrrSelectedGroup}` : ""}` : "no"}</Table.Td>
              <Table.Td ta="right" ff="monospace">{p.elapsedMs}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      {r.observations.map((o) => <Text key={o} size="11px" c="dimmed">• {o}</Text>)}
    </Box>
  );
}

function CanaryPanel({ stored }: { stored: CanaryReport[] }) {
  const qc = useQueryClient();
  const [target, setTarget] = useState("");
  const [last, setLast] = useState<CanaryReport | null>(null);
  const mut = useMutation({
    mutationFn: () => runInteropCanary(target.trim()),
    onSuccess: (r) => {
      setLast(r);
      qc.invalidateQueries({ queryKey: ["migration-program"] });
    },
  });
  return (
    <Card className="p-4">
      <Text fw={600} c="white">Interop canary</Text>
      <Text size="12px" c="dimmed" mb="xs" maw="90ch">
        Before switching a server to hybrid-required, test the path: classical-only, hybrid-preferred (X25519MLKEM768, ClientHello split over two TCP segments),
        hybrid-only, and an unsplit diagnostic handshake — detecting resets, timeouts, alerts and HelloRetryRequests.
      </Text>
      <Group gap="xs">
        <TextInput size="xs" placeholder="host[:port]" value={target} onChange={(e) => setTarget(e.currentTarget.value)} w={280}
          onKeyDown={(e) => { if (e.key === "Enter" && target.trim()) mut.mutate(); }} />
        <Button size="xs" loading={mut.isPending} disabled={!target.trim()} onClick={() => mut.mutate()}>Run canary</Button>
      </Group>
      {mut.isError && <Text size="12px" c="red.4" mt={6}>{(mut.error as Error).message}</Text>}
      {last && <CanaryResult r={last} />}
      {stored.length > 0 && (
        <Table mt="md" fz="12px" verticalSpacing={2}>
          <Table.Thead><Table.Tr><Table.Th>Target</Table.Th><Table.Th>Verdict</Table.Th><Table.Th>Tested</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {stored.map((r) => {
              const v = VERDICT[r.verdict] ?? VERDICT.inconclusive;
              return (
                <Table.Tr key={`${r.host}:${r.port}`} style={{ cursor: "pointer" }} onClick={() => setLast(r)}>
                  <Table.Td ff="monospace">{r.host}:{r.port}</Table.Td>
                  <Table.Td><Badge size="xs" radius={2} variant="light" color={v.color} tt="none">{v.label}</Badge></Table.Td>
                  <Table.Td>{fmtDate(r.testedAt)}</Table.Td>
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  );
}

function SettingsPanel({ settings, onSave, saving }: { settings: ProgramSettings; onSave: (s: ProgramSettings) => void; saving: boolean }) {
  const [cap, setCap] = useState<number>(settings.teamCapacityDaysPerWeek);
  const [teams, setTeams] = useState<number>(settings.parallelTeams);
  const [start, setStart] = useState<string>(settings.startDate ?? "");
  const validStart = start === "" || /^\d{4}-\d{2}-\d{2}$/.test(start);
  return (
    <Group gap="xs" align="flex-end">
      <NumberInput size="xs" label="Team capacity (person-days/wk)" min={0.5} step={1} value={cap} onChange={(v) => setCap(Number(v) || 0)} w={200} />
      <NumberInput size="xs" label="Parallel teams" min={1} max={50} value={teams} onChange={(v) => setTeams(Number(v) || 1)} w={120} />
      <TextInput size="xs" label="Program start (YYYY-MM-DD)" placeholder="today" value={start} error={!validStart} onChange={(e) => setStart(e.currentTarget.value)} w={180} />
      <Button size="xs" variant="light" loading={saving} disabled={!validStart}
        onClick={() => onSave({ ...settings, teamCapacityDaysPerWeek: cap, parallelTeams: teams, startDate: start || null })}>
        Re-plan
      </Button>
    </Group>
  );
}

export default function MigrationPage() {
  const qc = useQueryClient();
  const { data: program, isLoading, isError, error } = useQuery({ queryKey: ["migration-program"], queryFn: fetchMigrationProgram });
  const { data: timelines = [] } = useQuery({ queryKey: ["migration-timelines"], queryFn: fetchMigrationTimelines });
  const save = useMutation({
    mutationFn: saveMigrationSettings,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["migration-program"] });
      qc.invalidateQueries({ queryKey: ["migration-burndown"] });
    },
  });
  const [exporting, setExporting] = useState(false);
  const exportM2302 = async (format: "csv" | "json", internal = false) => {
    setExporting(true);
    try {
      const date = new Date().toISOString().slice(0, 10);
      await openAuthed(m2302ExportUrl(format, internal), `m-23-02-inventory${internal ? "-internal" : ""}-${date}.${format}`);
    } finally {
      setExporting(false);
    }
  };

  const remainingDeadline = useMemo(() => {
    if (!program) return null;
    return program.timeline.categories.reduce((m, c) => (c.completeBy > m ? c.completeBy : m), "");
  }, [program]);

  if (isLoading) return <Spinner className="py-20" />;
  if (isError || !program) {
    return <EmptyState title="Migration program unavailable">{(error as Error)?.message ?? "The API did not respond."}</EmptyState>;
  }

  const setStatus = (waveId: string, s: WaveStatus) =>
    save.mutate({ ...program.settings, waveStatus: { ...program.settings.waveStatus, [waveId]: s } });

  return (
    <Stack gap="md">
      <PageHeader
        title="Migration program"
        subtitle="Findings grouped into dependency-ordered waves — PKI and KMS before what they sign or wrap, clients before servers, shared platforms before applications — scheduled against the selected regulatory timeline."
        actions={
          <>
            <Button size="xs" variant="light" loading={exporting} onClick={() => exportM2302("csv")}>M-23-02 CSV</Button>
            <Button size="xs" variant="subtle" loading={exporting} onClick={() => exportM2302("json")}>JSON</Button>
            <Button size="xs" variant="subtle" loading={exporting} onClick={() => exportM2302("csv", true)}>Internal CSV</Button>
          </>
        }
      />

      <Group justify="space-between" wrap="wrap" gap="sm">
        <SegmentedControl size="xs" value={program.timeline.id} disabled={save.isPending}
          data={(timelines.length ? timelines : [program.timeline]).map((t) => ({ value: t.id, label: t.name }))}
          onChange={(v) => save.mutate({ ...program.settings, timeline: v })} />
        <SettingsPanel key={program.settings.updatedAt ?? "s"} settings={program.settings} saving={save.isPending} onSave={(s) => save.mutate(s)} />
      </Group>
      {save.isError && <Text size="12px" c="red.4">{(save.error as Error).message}</Text>}

      <SimpleGrid cols={{ base: 2, md: 5 }} spacing="sm">
        <Stat label="Remaining assets" value={program.totalAssets} sub={`${program.totalItems} work items`} />
        <Stat label="Effort" value={`${Math.round(program.totalEffortDays)} d`} accent="violet" sub={`${program.settings.parallelTeams} team(s) × ${program.settings.teamCapacityDaysPerWeek} d/wk`} />
        <Stat label="Scheduled completion" value={fmtMonth(program.projectedCompletion)} accent={program.atRiskWaves ? "rose" : "emerald"} sub={`final deadline ${fmtDate(remainingDeadline)}`} />
        <Stat label="Waves at risk" value={program.atRiskWaves} accent={program.atRiskWaves ? "rose" : "emerald"} sub={`of ${program.waves.length} waves`} />
        <Stat label="Unowned items" value={program.unownedItems} accent={program.unownedItems ? "amber" : "emerald"} sub="set owner in assets: config" />
      </SimpleGrid>

      {program.waves.length === 0 ? (
        <Card className="p-6"><EmptyState title="Nothing to migrate">No quantum-vulnerable findings in the latest scans. Run a scan to build the program.</EmptyState></Card>
      ) : (
        <>
          <Card className="p-4">
            <Text fw={600} c="white" mb="sm">Timeline vs deadlines — {program.timeline.name}</Text>
            <Schedule program={program} />
          </Card>

          <Card className="p-4">
            <Text fw={600} c="white" mb="sm">Burn-down</Text>
            <BurndownChart />
          </Card>

          <Stack gap="sm">
            {program.waves.map((w) => (
              <WaveCard key={w.id} wave={w} saving={save.isPending} onStatus={(s) => setStatus(w.id, s)} />
            ))}
          </Stack>
        </>
      )}

      <CanaryPanel stored={program.canaries ?? []} />

      <Card className="p-4">
        <Text fw={600} c="white">Deadlines by category</Text>
        <Table mt="xs" fz="12px" verticalSpacing={3}>
          <Table.Thead>
            <Table.Tr><Table.Th>Category</Table.Th><Table.Th>Support/prefer (or deprecate) by</Table.Th><Table.Th>Complete by</Table.Th><Table.Th ta="right">Assets</Table.Th><Table.Th>Projected end</Table.Th><Table.Th /></Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {program.categories.map((c) => (
              <Table.Tr key={c.id}>
                <Table.Td>{c.name}</Table.Td>
                <Table.Td>{fmtDate(c.startBy)}</Table.Td>
                <Table.Td>{fmtDate(c.completeBy)}</Table.Td>
                <Table.Td ta="right" ff="monospace">{c.assets}</Table.Td>
                <Table.Td>{fmtDate(c.projectedEnd)}</Table.Td>
                <Table.Td>{c.atRisk && <Badge size="xs" radius={2} color="red" variant="light">late</Badge>}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        {program.timeline.milestones.length > 0 && (
          <Box mt="sm">
            <Text size="11px" ff="monospace" c="dimmed" tt="uppercase">Milestones</Text>
            {program.timeline.milestones.map((m) => (
              <Text key={m.date + m.label} size="12px" c="gray.3">{fmtDate(m.date)} — {m.label} <Text span c="dimmed">({m.source})</Text></Text>
            ))}
          </Box>
        )}
        <Text size="11px" c="dimmed" mt="sm">
          Sources:{" "}
          {program.timeline.sources.map((s, i) => (
            <span key={s.url}>{i > 0 && " · "}<Anchor href={s.url} target="_blank" rel="noreferrer" size="11px">{s.title}</Anchor> ({s.date})</span>
          ))}
        </Text>
      </Card>

      <Card className="p-4">
        <Text fw={600} c="white">How the plan is built</Text>
        {program.orderingRules.map((r) => <Text key={r} size="12px" c="gray.3">• {r}</Text>)}
        <Text size="12px" c="dimmed" mt="xs">{program.effortModel}</Text>
      </Card>
    </Stack>
  );
}
