// Hardware upgrade engine API (GET /api/hardware ...). Kept in its own module
// so it does not churn the shared client/types files.
import { getToken, getTenant, clearToken, openAuthed } from "./client";

export type Verdict = "replace" | "software-upgradable" | "unknown" | "no-action";

export interface SourceRef { id: string; title: string; url: string }

export interface HwFinding {
  rule: string;
  component: string;
  title: string;
  verdict: Verdict;
  confidence: string;
  advisory: boolean;
  reason: string;
  fix?: string;
  capability?: string;
  cnsaCategory?: string;
  sources: SourceRef[];
}

export interface HwRecommendation {
  capability: string;
  title: string;
  requirement: string;
  standards: string[];
  sources: SourceRef[];
  because: string[];
  kind: "replace" | "evaluate";
  catalogMatches?: { capability: string; name: string; notes?: string; url?: string }[];
}

export interface HwLifecycle {
  inServiceDate: string | null;
  serviceLifeYears: number | null;
  refreshDate: string | null;
  refreshBasis: string;
  cnsaCategory: string;
  cnsaCategoryLabel: string;
  cnsaSupportPreferBy: string | null;
  cnsaExclusiveBy: string | null;
  replaceBefore: string | null;
  actionBy: string | null;
  monthsRemaining: number | null;
  priority: "P0" | "P1" | "P2" | "P3";
  rationale: string;
}

export interface HwAssessment {
  id: string;
  name: string;
  class: string;
  classLabel: string;
  source: string;
  address: string | null;
  manufacturer: string | null;
  model: string | null;
  verdict: Verdict;
  summary: string;
  counts: { replace: number; softwareUpgradable: number; unknown: number; noAction: number };
  findings: HwFinding[];
  lifecycle: HwLifecycle;
  recommendations: HwRecommendation[];
  hasOverride: boolean;
  facts: Record<string, unknown>;
}

export interface HwClass { id: string; label: string; cnsaCategory: string }
export interface HwCategory { id: string; label: string; supportPreferBy: string | null; exclusiveBy: string }

export interface HardwareBoard {
  devices: HwAssessment[];
  summary: {
    total: number;
    verdicts: { replace: number; softwareUpgradable: number; unknown: number; noAction: number };
    p0: number;
    p1: number;
    p2: number;
    nextReplaceBefore: string | null;
  };
  rulesVersion: string;
  catalogLoaded: boolean;
  classes: HwClass[];
  cnsa2: { categories: HwCategory[]; milestones: { id: string; date: string; text: string }[] };
  serviceLifeYears: Record<string, number>;
  asOf: string;
}

export interface HwOverride {
  deviceClass?: string | null;
  inServiceDate?: string | null;
  serviceLifeYears?: number | null;
  refreshDate?: string | null;
  vendorSupportEnd?: string | null;
  firmwareUpdatesAvailable?: boolean | null;
  facts?: Record<string, unknown>;
  notes?: string | null;
}

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const tenant = getTenant();
  if (tenant) headers.set("X-Tenant", tenant);
  if (init?.body) headers.set("Content-Type", "application/json");
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event("qw-unauthorized"));
    throw new Error("unauthorized");
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: string }).error ?? `API error: ${res.status}`);
  return body as T;
}

export function fetchHardware(): Promise<HardwareBoard> {
  return call<HardwareBoard>("/api/hardware");
}

export function saveOverride(id: string, ov: HwOverride): Promise<{ assessment: HwAssessment }> {
  return call(`/api/hardware/devices/${encodeURIComponent(id)}/override`, { method: "PUT", body: JSON.stringify(ov) });
}

export function clearOverride(id: string): Promise<unknown> {
  return call(`/api/hardware/devices/${encodeURIComponent(id)}/override`, { method: "DELETE" });
}

export function fetchDeviceOverride(id: string): Promise<{ assessment: HwAssessment; override: HwOverride | null }> {
  return call(`/api/hardware/devices/${encodeURIComponent(id)}`);
}

export function declareDevice(d: { name: string; class: string; address?: string; facts: Record<string, unknown> }): Promise<{ assessment: HwAssessment }> {
  return call("/api/hardware/devices", { method: "POST", body: JSON.stringify(d) });
}

export function deleteDeclaredDevice(id: string): Promise<unknown> {
  return call(`/api/hardware/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
}

/** Download vendor-neutral procurement requirements for a device class. */
export function downloadRequirements(cls: string, format: "md" | "json"): Promise<void> {
  return openAuthed(
    `/api/hardware/requirements?class=${encodeURIComponent(cls)}&format=${format}`,
    `pqc-requirements-${cls}.${format}`,
  );
}
