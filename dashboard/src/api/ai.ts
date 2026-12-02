// AI inventory API (GET /api/ai/inventory). Kept in its own module so it does
// not churn the shared client/types files.
import { getToken, getTenant, clearToken, openAuthed } from "./client";

export interface AiModel {
  bomRef: string;
  name: string;
  format: string | null;
  sha256: string | null;
  architecture: string | null;
  parameters: string | null;
  quantization: string | null;
  license: string | null;
  executesCodeOnLoad: boolean;
  signature: string;
  signatureIdentity: string | null;
  signatureDigestMatch: string | null;
  signatureAlgorithm: string | null;
  signaturePqcStatus: string | null;
  locations: string[];
}

export interface AiService {
  bomRef: string;
  name: string;
  endpoint: string | null;
  kind: string | null;
  transport: string | null;
  authenticated: string | null;
  modelsExposed: string | null;
  serverVersion: string | null;
  tlsVersion: string | null;
  pqcStatus: string;
}

export interface AiProvider {
  name: string;
  endpoint: string;
  tlsVersion: string;
  cipherSuite: string;
  keyExchangeGroup: string | null;
  pqcStatus: string;
  lastSeen: string;
}

export interface AiFinding {
  id: string;
  title: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  category: string;
  location: string;
  remediation: string | null;
  pqcStatus: string;
}

export interface AiInventory {
  summary: {
    models: number;
    unsafeFormats: number;
    unsigned: number;
    classicalSignatures: number;
    services: number;
    exposedServices: number;
    providers: number;
    hybridProviders: number;
  };
  models: AiModel[];
  services: AiService[];
  providers: AiProvider[];
  findings: AiFinding[];
  upstreamGroups: string[];
}

export async function fetchAiInventory(): Promise<AiInventory> {
  const headers = new Headers();
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const tenant = getTenant();
  if (tenant) headers.set("X-Tenant", tenant);
  const res = await fetch("/api/ai/inventory", { headers });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event("qw-unauthorized"));
    throw new Error("unauthorized");
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: string }).error ?? `API error: ${res.status}`);
  return body as AiInventory;
}

export function downloadAiBom(): Promise<void> {
  return openAuthed("/api/ai/inventory?format=aibom", "quantawatch-aibom.cdx.json");
}
