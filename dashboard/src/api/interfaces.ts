// Interfaces view API (GET /api/interfaces, POST /api/cbom/validate). Kept in
// its own module so it does not churn the shared client/types files.
import { getToken, getTenant, clearToken, openAuthed } from "./client";

/** Key-exchange / authentication capability, from the WG capabilityStatus. */
export type Capability = "available" | "planned" | "not-planned" | "unknown" | "not-applicable";

export interface EvidenceRef {
  bomRef: string;
  name: string;
  assetType: string;
  locations: string[];
}

export interface InterfaceRow {
  bomRef: string;
  name: string;
  kind: string;
  interfaceType: string;
  protocol: string | null;
  protocolVersion: string | null;
  endpoints: string[];
  algorithms: Record<string, string[]>;
  keyExchange: Capability;
  authentication: Capability;
  capability: Record<string, string>;
  blocker: string;
  enablement: string;
  minimumVersion: string | null;
  coexistence: string;
  peerConstraints: string | null;
  assurance: string;
  assuranceRef: string | null;
  /** Established certificates: number, standard, status, source, retrieval date. */
  assuranceCertificates: string[];
  /** Candidate certificates, explicitly not established. */
  assuranceCandidates: string[];
  keyTypes: string[];
  keyTypesSupported: string[];
  keyWrapping: string | null;
  /** Implementing library or software; "unknown" when nothing states or evidences one. */
  implementation: string;
  /** declared | measured | inferred | stated | unknown. Only declared, measured and
   *  stated values are the CBOM's implementationPurl; inferred ones are not. */
  implementationConfidence: string;
  implementationSource: string | null;
  nextStep: string | null;
  nextStepText: string | null;
  whoActs: string | null;
  priority: string | null;
  planAnnotator: string | null;
  planDate: string | null;
  owner: string[];
  application: string[];
  businessService: string[];
  environment: string[];
  criticality: string | null;
  /** Provenance of the owner context: config, cmdb:<name>, config+cmdb:<name>. */
  contextSource: string[];
  notStated: string[];
  basis: Record<string, string>;
  evidence: EvidenceRef[];
}

export interface ProfileVerdict {
  profile: string;
  profileId: string;
  version: string;
  title: string;
  verdict: "conforms" | "does-not-conform" | "refused";
  conforms: boolean;
  failedMustCount: number;
  failedMust: string[];
}

export interface InterfacesResponse {
  total: number;
  interfaces: InterfaceRow[];
  validation: ProfileVerdict[];
  profileSource: string;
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

export function fetchInterfaces(): Promise<InterfacesResponse> {
  return call<InterfacesResponse>("/api/interfaces");
}

export function downloadInterfacesCsv(): Promise<void> {
  return openAuthed("/api/interfaces?format=csv", "quantawatch-interfaces.csv");
}

/** The full `qw cbom validate` report for the tenant's CBOM, opened in a tab. */
export async function openValidationReport(profile: string): Promise<void> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const tenant = getTenant();
  if (tenant) headers["X-Tenant"] = tenant;
  const res = await fetch(`/api/cbom/validate?profile=${encodeURIComponent(profile)}&format=text`, {
    method: "POST",
    headers,
  });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event("qw-unauthorized"));
    return;
  }
  const blob = new Blob([await res.text()], { type: "text/plain; charset=utf-8" });
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank");
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
