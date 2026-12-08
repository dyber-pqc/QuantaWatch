// Migration-program API: waves, timelines, burn-down, interop canary and the
// OMB M-23-02 export. Kept in its own module so it doesn't churn client.ts.
import { getTenant, getToken, clearToken } from "./client";

export type WaveStatus = "planned" | "in_progress" | "done";

export interface TimelineSource {
  title: string;
  publisher: string;
  date: string;
  url: string;
}
export interface TimelineCategory {
  id: string;
  name: string;
  startBy: string | null;
  completeBy: string;
  note: string;
}
export interface Timeline {
  id: string;
  name: string;
  description: string;
  sources: TimelineSource[];
  categories: TimelineCategory[];
  milestones: { date: string; label: string; source: string }[];
}

export type CanaryRequirement = "advisory" | "path_tolerant" | "pass";

export interface WaveEntryRule {
  requireCanary: CanaryRequirement;
  maxCanaryAgeDays?: number;
  canaryTargets?: string[];
}

export interface GateOverride {
  by: string;
  reason: string;
  grantedAt: string;
  expiresAt: string;
  blockedReasons: string[];
}

export interface EntryGate {
  waveId: string;
  requireCanary: CanaryRequirement;
  maxCanaryAgeDays: number;
  satisfied: boolean;
  blocking: boolean;
  targets: { target: string; state: "pass" | "failing" | "stale" | "never_run"; verdict?: string; testedAt?: string; ageDays?: number }[];
  reasons: string[];
  override?: GateOverride;
}

export interface ProgramSettings {
  timeline: string;
  startDate?: string | null;
  teamCapacityDaysPerWeek: number;
  parallelTeams: number;
  waveStatus: Record<string, WaveStatus>;
  notes?: string | null;
  updatedAt?: string | null;
  waveEntry?: Record<string, WaveEntryRule>;
  gateOverrides?: Record<string, GateOverride>;
}

export interface ProgramItem {
  findingId: string;
  title: string;
  asset: string;
  role: string;
  waveId: string;
  category: string;
  categoryName: string;
  currentAlgorithm: string;
  targetAlgorithm: string;
  strategy: string;
  priority: string;
  criticality: string;
  application?: string;
  owner: string;
  hndlExposure: number;
  priorityScore: number;
  effortDays: number;
  completeBy: string;
  startBy?: string;
}

export interface OwnerLoad {
  owner: string;
  items: number;
  assets: number;
  effortDays: number;
}

export interface Wave {
  id: string;
  order: number;
  name: string;
  rationale: string;
  dependsOn: string[];
  roles: string[];
  status: WaveStatus;
  itemCount: number;
  assetCount: number;
  owners: OwnerLoad[];
  applications: string[];
  categories: string[];
  effortDays: number;
  durationWeeks: number;
  scheduledStart: string;
  scheduledEnd: string;
  deadline: string;
  deadlineCategory: string;
  startBy?: string;
  atRisk: boolean;
  milestoneOverdue: boolean;
  riskReasons: string[];
  entryCriteria: string[];
  exitCriteria: string[];
  entryGate?: EntryGate;
  items: ProgramItem[];
}

export interface CategorySummary {
  id: string;
  name: string;
  startBy?: string;
  completeBy: string;
  items: number;
  assets: number;
  projectedEnd?: string;
  atRisk: boolean;
}

export interface HandshakeProbe {
  name: string;
  offeredGroups: string[];
  clientHelloBytes: number;
  clientHelloSegments: number;
  outcome: "ok" | "connect_failed" | "reset" | "timeout" | "closed" | "alert" | "tls_error";
  negotiatedGroup?: string;
  helloRetryRequest: boolean;
  hrrSelectedGroup?: string;
  tlsVersion?: string;
  cipherSuite?: string;
  elapsedMs: number;
  attempts: number;
  error?: string;
}

export type CanaryVerdict =
  | "ready_for_hybrid_required"
  | "already_hybrid_required"
  | "server_not_hybrid"
  | "path_intolerant"
  | "unreachable"
  | "inconclusive";

export interface CanaryReport {
  target: string;
  host: string;
  port: number;
  testedAt: string;
  verdict: CanaryVerdict;
  safeToRequireHybrid: boolean;
  summary: string;
  observations: string[];
  probes: HandshakeProbe[];
}

export interface MigrationProgram {
  generatedAt: string;
  timeline: Timeline;
  settings: ProgramSettings;
  orderingRules: string[];
  effortModel: string;
  waves: Wave[];
  categories: CategorySummary[];
  totalItems: number;
  totalAssets: number;
  totalEffortDays: number;
  unownedItems: number;
  atRiskWaves: number;
  programStart: string;
  projectedCompletion: string;
  canaries: CanaryReport[];
}

export interface ProgramSnapshot {
  timestamp: string;
  timeline: string;
  remainingItems: number;
  remainingAssets: number;
  effortRemainingDays: number;
  byWave: Record<string, number>;
  byCategory: Record<string, number>;
  /** Rebuilt from older scans by the backfill, not recorded after a scan. */
  derived?: boolean;
  source?: string;
}

export interface SeriesBurndown {
  id: string;
  name: string;
  remaining: number;
  deadline?: string;
  velocityPerWeek?: number;
  requiredPerWeek?: number;
  projectedCompletion?: string;
  onTrack?: boolean;
}

export interface Burndown {
  points: ProgramSnapshot[];
  derivedPoints?: number;
  remainingAssets: number;
  velocityPerWeek?: number;
  projectedCompletion?: string;
  scheduledCompletion: string;
  finalDeadline: string;
  method: string;
  waves: SeriesBurndown[];
  categories: SeriesBurndown[];
}

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const tenant = getTenant();
  if (tenant) headers.set("X-Tenant", tenant);
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event("qw-unauthorized"));
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.error) detail = body.error;
    } catch {
      /* not JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const fetchMigrationProgram = () => call<MigrationProgram>("/api/migration/program");
export const fetchMigrationBurndown = () => call<Burndown>("/api/migration/burndown");
export const fetchMigrationTimelines = () =>
  call<{ timelines: Timeline[] }>("/api/migration/timelines").then((r) => r.timelines ?? []);

export function saveMigrationSettings(s: ProgramSettings): Promise<ProgramSettings> {
  return call<ProgramSettings>("/api/migration/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(s),
  });
}

export function runInteropCanary(target: string, timeoutSecs = 10): Promise<CanaryReport> {
  return call<CanaryReport>("/api/migration/canary", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, timeoutSecs }),
  });
}

/** M-23-02 export URL (use with openAuthed so the bearer token is sent). */
export function m2302ExportUrl(format: "csv" | "json", internal = false): string {
  const q = new URLSearchParams({ format });
  if (internal) q.set("internal", "1");
  return `/api/migration/export/m-23-02?${q.toString()}`;
}
