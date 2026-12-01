// ---- API response types ----

export interface Session {
  session_id: string;
  agent_name: string;
  created_at: string;
  request_count: number;
  status: "active" | "completed" | "terminated";
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  event_type: string;
  session_id: string;
  details: string;
  hash: string;
  prev_hash: string;
}

export interface Threat {
  id: number;
  timestamp: string;
  session_id: string;
  threat_type: string;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  blocked: boolean;
}

export interface Stats {
  total_sessions: number;
  total_requests: number;
  active_threats: number;
  audit_entries: number;
  requests_per_minute: number[];
  threat_counts: {
    low: number;
    medium: number;
    high: number;
    critical: number;
  };
  recent_threats: Threat[];
}

export interface AuditVerifyResult {
  valid: boolean;
  /** Total audit entries re-verified (content hash + chain linkage + signature). */
  entries_checked: number;
  /** How many entries carried a valid ML-DSA-65 signature. */
  signatures_valid: number;
  /** True if every entry links to its predecessor via SHA3-256 (no gaps/reorders). */
  chain_intact: boolean;
  /** Number of Merkle batch roots verified. */
  merkle_roots_valid: number;
  /** Distinct per-writer chains checked (active/active sharded model). */
  writers_checked: number;
  /** Signed global checkpoints anchoring all writer chains. */
  checkpoints_checked: number;
  errors: string[];
}

// ---- Posture & CBOM types ----

export type PqcStatus = "pqc_ready" | "hybrid" | "classical_secure" | "classical_weak" | "unknown";

export interface CategoryScore {
  category: string;
  score: number;
  assetCount: number;
}

export interface ProviderScore {
  provider: string;
  score: number;
  tlsVersion: string | null;
  pqcStatus: PqcStatus;
}

export interface PostureSummary {
  overallScore: number;
  totalAssets: number;
  byStatus: Record<string, number>;
  byCategory: CategoryScore[];
  byProvider: ProviderScore[];
  calculatedAt: string;
}

export interface PostureSnapshot {
  timestamp: string;
  overallScore: number;
  totalAssets: number;
  byStatus: Record<string, number>;
  trigger: string;
}

export interface AgentProviderPosture {
  provider: string;
  pqcStatus: PqcStatus;
  tlsVersion: string | null;
  cipherSuite: string | null;
  score: number;
  observed: boolean;
}

export interface AgentPosture {
  name: string;
  description: string;
  offline: boolean;
  overallScore: number;
  pqcStatus: PqcStatus;
  sessionCount: number;
  requestCount: number;
  modelCount: number;
  lastActive: string | null;
  providers: AgentProviderPosture[];
}

export interface AgentPostureResponse {
  agents: AgentPosture[];
  total: number;
  atRisk: number;
  avgScore: number;
}

export interface FrameworkSummary {
  id: string;
  name: string;
  authority: string;
  description: string;
  compliant: number;
  atRisk: number;
  nonCompliant: number;
  compliancePct: number;
  nearestDeadline: number | null;
}

export interface MigrationItem {
  id: string;
  title: string;
  priority: string;
  currentState: string;
  targetState: string;
  deadlineYear: number;
  affectedCount: number;
  severity: string;
  frameworks: string[];
  recommendation: string;
  findingRefs: string[];
}

export interface ComplianceReport {
  overallCompliancePct: number;
  totalFindings: number;
  compliant: number;
  atRisk: number;
  nonCompliant: number;
  frameworks: FrameworkSummary[];
  migrationItems: MigrationItem[];
  generatedAt: string;
}

export type AlertSeverity = "info" | "warning" | "critical";

export interface AlertEvent {
  id: string;
  timestamp: string;
  kind: string;
  severity: AlertSeverity;
  title: string;
  message: string;
  metadata: Record<string, string>;
  delivered: number;
}

export interface AlertsResponse {
  alerts: AlertEvent[];
  total: number;
  enabled: boolean;
  channels: { id: string; type: string }[];
  rules: { postureDropThreshold: number; alertOnCritical: boolean; certExpiryDays: number };
}

export interface Measurement {
  name: string;
  value: string;
}

export type GraphNodeType = "identity" | "data" | "agent" | "provider" | "certificate" | "dependency" | "asset" | "host" | "service" | "container";

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  label: string;
  sublabel: string;
  pqcStatus: string;
  risk: number;
  blastRadius: number;
  observed: boolean;
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string;
  observed: boolean;
}

export interface AttackPath {
  id: string;
  title: string;
  severity: FindingSeverity;
  score: number;
  hndl: boolean;
  observed: boolean;
  requestCount: number;
  kind: "data-exposure" | "access-risk" | "external-asset";
  dataClass: string;
  agent: string;
  provider: string;
  tlsVersion: string | null;
  channelPqc: PqcStatus;
  nodeIds: string[];
  recommendation: string;
  exploitability?: number;
  reachability?: number;
  killChain?: KillChainStage[];
}

export interface KillChainStage {
  stage: number;
  key: string;
  label: string;
  detail: string;
  status: "active" | "feasible" | "pending" | "blocked" | "na";
}

export interface GraphSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  hndl: number;
  observed: number;
}

export interface AttackPathsResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPath[];
  summary: GraphSummary;
}

export interface SimulateResponse extends AttackPathsResponse {
  before: GraphSummary;
  after: GraphSummary;
  baseRisk: number;
  simRisk: number;
  riskReduction: number;
  mitigatedPaths: AttackPath[];
}

export interface GraphSnapshotPoint {
  timestamp: string;
  total: number;
  critical: number;
  high: number;
  hndl: number;
  pathIds: string[];
}

export interface AttackPathTimeline {
  timeline: GraphSnapshotPoint[];
  total: number;
}

export interface AssetRow {
  id: string;
  kind: string;
  address: string;
  environment: string;
  tags: string[];
  pqcStatus: PqcStatus;
  tlsVersion: string | null;
  lastScanned: string | null;
  source: string;
}

export interface AssetsResponse {
  assets: AssetRow[];
  total: number;
  vulnerable: number;
  environments: Record<string, number>;
  connectors: { name: string; type: string; environment: string; endpoints: number }[];
}

export interface SloResult {
  name: string;
  metric: string;
  operator: string;
  threshold: number;
  actual: number;
  pass: boolean;
  action: string;
}

export interface SlosResponse {
  slos: SloResult[];
  allPass: boolean;
  gateBreach: boolean;
}

export interface SloSnapshot {
  timestamp: string;
  total: number;
  passing: number;
  failing: number;
  gateBreach: boolean;
}

export interface SloHistoryResponse {
  history: SloSnapshot[];
  total: number;
}

export interface Attestation {
  attestationType: string;
  algorithm: string;
  signerFingerprint: string;
  bomDigest: string;
  nonce: string;
  measurements: Measurement[];
  signature: string;
  publicKey: string;
  signedAt: string;
  note: string;
}

export interface CryptoComponent {
  bomRef: string;
  type: string;
  name: string;
  version?: string;
  cryptoProperties?: Record<string, unknown>;
  evidence: {
    scannerId: string;
    scanTimestamp: string;
    source: string;
    confidence: number;
  };
  "x-quantawatch-posture-score": number;
  "x-quantawatch-pqc-status": PqcStatus;
}

export interface CryptoService {
  bomRef: string;
  name: string;
  endpoints: string[];
  authenticated: boolean;
  tlsVersion?: string;
  cipherSuite?: string;
  pqcStatus: PqcStatus;
  postureScore: number;
}

export interface CryptoBom {
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { vendor: string; name: string; version: string }[];
  };
  components: CryptoComponent[];
  services: CryptoService[];
  "x-quantawatch-posture": PostureSummary;
}

// ---- Scanner types ----

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface ScanRecord {
  id: string;
  scannerId: string;
  targetId: string;
  targetAddress: string;
  status: "completed" | "partial_failure" | "failed";
  findingCount: number;
  startedAt: string;
  completedAt: string;
  contentHash: string;
}

export interface FindingRecord {
  id: string;
  scanId: string;
  category: string;
  severity: FindingSeverity;
  title: string;
  description: string;
  assetType: string;
  algorithm?: string;
  pqcStatus: PqcStatus;
  location: string;
  remediation?: string;
  createdAt: string;
}

export interface ScanResult {
  scannerId: string;
  targetId: string;
  startedAt: string;
  completedAt: string;
  findings: FindingRecord[];
  status: string;
  error?: string;
}

// ---- Integration types ----

export interface IntegrationInfo {
  id: string;
  integrationType: string;
  displayName: string;
  capabilities: string[];
  status: {
    connected: boolean;
    user?: string;
    scopes: string[];
    error?: string;
  };
}

export interface ConnectionStatus {
  connected: boolean;
  user?: string;
  scopes: string[];
  error?: string;
}

export interface DiscoveredTarget {
  id: string;
  targetType: string;
  address: string;
  metadata?: Record<string, string>;
}

export interface IntegrationScanResult {
  reposScanned: number;
  filesScanned: number;
  findings: number;
  results: ScanResult[];
}

export type TicketStatus = "open" | "in_progress" | "resolved" | "closed" | "unknown";

export interface RemediationTicket {
  id: string;
  integrationId: string;
  externalId: string;
  externalUrl: string;
  status: TicketStatus;
  findingId: string;
  createdAt: string;
  updatedAt: string;
}

// ---- Governance: SOC2 controls report ----

export type Soc2Status = "enforced" | "partial" | "configurable" | "manual";

export interface Soc2Control {
  criteria: string;
  title: string;
  status: Soc2Status;
  evidence: string;
  verify_at: string;
}

export interface Soc2Report {
  framework: string;
  note: string;
  summary: {
    total: number;
    enforced: number;
    partial: number;
    configurable: number;
    manual: number;
  };
  controls: Soc2Control[];
}

// ---- Governance: RBAC role -> permission matrix ----

export interface RbacRole {
  name: string;
  builtin: boolean;
  permissions: string[];
}

export interface RbacReport {
  resources: string[];
  actions: string[];
  roles: RbacRole[];
}

// ---- Multi-framework compliance ----

export type FrameworkStatus = "enforced" | "partial" | "configurable" | "manual";

export interface FrameworkControl {
  id: string;
  title: string;
  required: boolean;
  status: FrameworkStatus;
  evidence: string;
  verify_at: string;
}

export interface FrameworkSummary {
  id: string;
  name: string;
  description: string;
  verdict: "PASS" | "GAPS";
  summary: { total: number; enforced: number; partial: number; configurable: number; manual: number; gaps: number };
  gapControls: string[];
}

export interface FrameworkDetail {
  id: string;
  name: string;
  description: string;
  verdict: "PASS" | "GAPS";
  summary: { total: number; enforced: number; partial: number; configurable: number; manual: number; gaps: number };
  controls: FrameworkControl[];
}

// ---- Remediation runbooks (migration plans) ----

export type MigrationPriority = "p0" | "p1" | "p2" | "p3";

export interface MigrationPatch {
  path: string;
  kind: string;
  before: string;
  after: string;
  note: string;
}

export interface MigrationPlan {
  findingId: string;
  title: string;
  currentAlgorithm: string;
  targetAlgorithm: string;
  strategy: string;
  priority: MigrationPriority;
  rationale: string;
  steps: string[];
  effort: string;
  patch?: MigrationPatch;
  confidence: "high" | "medium" | "low";
  evidence: string[];
  status: "open" | "acknowledged" | "suppressed";
}

// ---- Crypto-agility policies ----
export interface PolicyDrift {
  new: string[];
  resolved: string[];
  regressed: boolean;
  baselineExists: boolean;
}
export interface PolicyViolation {
  findingId: string;
  location: string;
  category: string;
  pqcStatus: string;
  severity: string;
  algorithm?: string;
  fingerprint: string;
  plan?: MigrationPlan;
}
export interface CryptoPolicyResult {
  id: string;
  name: string;
  description: string;
  severity: string;
  action: string;
  enforcement: string;
  status: "compliant" | "violated";
  violationCount: number;
  violations: PolicyViolation[];
  deadline?: string;
  daysToDeadline?: number;
  deadlinePassed: boolean;
  drift: PolicyDrift;
}
export interface CryptoPolicyBoard {
  policies: CryptoPolicyResult[];
  total: number;
  violated: number;
  compliant: number;
  criticalViolations: number;
}
export interface EnforceResult {
  policyId: string;
  action: string;
  enforced: number;
  message?: string;
  tickets?: unknown[];
  errors?: { resource: string; error: string }[];
  dryRun?: boolean;
}

// ---- PQC-terminating overlay ----
export interface OverlayRouteStatus {
  id: string;
  listen: string;
  upstream: string;
  upstreamTls: boolean;
  mode: string;
  active: number;
  total: number;
  pqcConnections: number;
  rejectedClassical: number;
  bytes: number;
  errors: number;
  lastGroup: string | null;
  pqcProtected: boolean;
}
export interface OverlayStatus {
  enabled: boolean;
  certSource: string;
  hybridGroup: string;
  routes: OverlayRouteStatus[];
  total: number;
  pqcProtectedRoutes: number;
}

// ---- Estate targets ----
export interface ExposedService {
  port: number;
  service: string;
  pqcStatus: string;
  detail: string;
  source?: "network" | "host";
  exposed?: boolean;
  protectedListen?: string | null;
  certId?: string | null;
}
export interface HostContainer {
  name: string;
  image: string;
  ports: string;
}
export interface Target {
  id: string;
  name: string;
  host: string;
  kind: string;
  reachability: string[];
  environment: string;
  tags: string[];
  exposedServices: ExposedService[];
  containers?: HostContainer[];
  hostInfo?: string | null;
  deepScanned?: boolean;
  pqcStatus: string;
  lastScanned?: string;
  createdAt: string;
}
export interface TargetBoard {
  targets: Target[];
  total: number;
  exposedServices: number;
  quantumVulnerable: number;
}

// ---- UI-managed connections (external sources with stored secrets) ----
export interface Connection {
  id: string;
  integrationType: string;
  displayName: string;
  baseUrl?: string | null;
  org?: string | null;
  project?: string | null;
  repo?: string | null;
  hasToken: boolean;
  createdAt: string;
  lastTested?: string | null;
  lastStatus?: string | null;
  lastUser?: string | null;
  lastScanned?: string | null;
  findingsCount?: number | null;
}
export interface ConnectionBoard {
  connections: Connection[];
  total: number;
  supportedTypes: string[];
}
export interface MigrationStep {
  algorithm: string;
  occurrences: number;
  severity: string;
  migrateTo: string;
  action: string;
  locations: string[];
}
export interface ConnectionScanResult {
  reposScanned: number;
  filesScanned: number;
  findings: number;
  migrationPlan: MigrationStep[];
  connection: Connection;
}

// ---- Host-agent endpoints (firmware / boot-chain crypto) ----
export interface EndpointComponent {
  category: string;
  name: string;
  detail: string;
  algorithm?: string | null;
  pqcStatus: string;
  severity: string;
}
export interface Endpoint {
  id: string;
  hostname: string;
  os: string;
  osKind: string;
  agentVersion?: string | null;
  enrolledAt: string;
  lastReport: string;
  pqcStatus: string;
  findingsCount: number;
  components: EndpointComponent[];
  inventory?: unknown;
}
export interface EndpointBoard {
  endpoints: Endpoint[];
  total: number;
  quantumVulnerable: number;
}
export interface EnrollInfo {
  token: string;
  reportPath: string;
  linux: string;
  windows: string;
  linuxActive?: string;
  windowsActive?: string;
  note: string;
}

// ---- Internal PQC certificate authority (PKI) ----
export interface Certificate {
  id: string;
  subject: string;
  sans: string[];
  serial: string;
  keyType: string; // "hybrid" | "classical"
  notBefore: string;
  notAfter: string;
  certPem: string;
  mldsaPublicKey?: string | null;
  mldsaSignature?: string | null;
  caFingerprint: string;
  pqcStatus: string;
  status: string; // "active" | "revoked"
  createdAt: string;
  revokedAt?: string | null;
}
export interface CertBoard {
  certificates: Certificate[];
  total: number;
  active: number;
  hybrid: number;
  revoked: number;
}
export interface CaInfo {
  caCertPem: string;
  commonName: string;
  hybrid: boolean;
  mldsaFingerprint: string;
  mldsaPublicKey: string;
}
export interface IssueResult extends Certificate {
  keyPem: string;
  renewedFrom?: string;
}
