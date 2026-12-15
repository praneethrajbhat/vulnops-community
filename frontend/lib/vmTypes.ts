// Response types for the Vulnerability Manager API (/api/vm).
export type HostType = "S" | "D" | "O";
export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type ClassCounts = Record<Severity, number>;

export interface Finding {
  id: string; estate_id: string; estate_code: string | null; asset_id: string; short_key?: string; host: string; ipv4: string | null;
  fqdn: string | null; os: string | null; host_type: HostType; plugin_id: string; plugin_name: string; family: string | null;
  severity: Severity; cvss: number | null; vpr: number | null; epss: number | null; kev: boolean; exploit: boolean;
  cves: string | null; port: string | null; state: string; status: string; reason: string | null; first_seen: string | null;
  last_seen: string | null; last_fixed: string | null; age_started_on: string | null; age: number | null;
  high_priority: boolean; priority: string; bucket: string | null; fixer: string; chip: string;
}

export interface FindingDetail {
  plugin_id: string; name: string | null; description: string | null; solution: string | null;
  output: string | null; kev: boolean; exploitable: boolean;
}

export interface GroupRow {
  key: string; estate_id: string; estate_code: string | null; label: string; findings: number; asset_count: number;
  plugin_count: number; high_priority: number; worst_severity: Severity; host_type: HostType; plugin_id?: string;
  asset_id?: string; chip?: string; versions?: [string, string | null][];
}

export interface SearchResponse {
  total: number; page: number; page_size: number; group_by: string; items: (Finding | GroupRow)[]; notice?: string; cve_data?: boolean;
}

export interface SummaryBlock {
  open: number; high_priority: number; accepted: number; scheduled: number; fixed_rows: number;
  kev_open: number; exploitable?: number | null; by_class: ClassCounts;
}
export interface EstateSummary extends SummaryBlock {
  estate_id: string; code: string; name: string; color: string; as_at: string | null; upload_id: string | null;
  fixed_in_period: number | null;
}
export interface HomeResponse { as_at: string | null; overall: SummaryBlock; estates: EstateSummary[]; updating?: boolean }

export interface MatrixCell { severity: Severity; bucket: string; value: number; colour: "red" | "amber" | null }
export interface MatrixResponse {
  buckets: string[]; classes: Severity[]; count: string; cells: MatrixCell[]; totals: ClassCounts;
  as_at: string | null; tenable_buckets: string[];
  tenable_cells: { severity: Severity; bucket: string; value: number }[];
}

export interface AssetResponse {
  asset: { id: string; estate_code: string; name: string; aliases: string | null; host_type: HostType; os: string | null;
    ipv4: string | null; fqdn: string | null; last_auth_scan: string | null };
  summary: SummaryBlock; findings: Finding[];
}

export interface BatchItem {
  index: number; kind?: string; file_name: string; status: string; error?: string; skip?: boolean;
  chosen_estate_id?: string | null; chosen_estate_code?: string | null; confirm_override?: boolean; confirm_no_open?: boolean;
  detection?: { method: string; overlap: number; content_estate_code: string | null; how?: string };
  by_tag?: boolean; message?: string; parent?: string; paired_with?: string; paired_into?: string;
  counts?: { open?: number; new?: number; fixed_kept?: number; assets?: number };
  warnings?: string[]; blockers?: string[]; rows?: number; devices?: number;
  estates?: { estate_id: string; estate_code: string; devices: number; statuses: Record<string, number> }[];
  unmatched?: number; unmatched_sample?: string[];
}
export interface Batch { id: string; kind: string; week_ending: string; status: string; items: BatchItem[]; result?: { saved?: SavedUpload[]; error?: string } }
export interface SavedUpload { upload_id?: string; estate_code?: string; file_name?: string; replaced?: boolean; message?: string }

export interface UploadMetrics {
  open: number | null; high_priority: number | null; fixed: number | null;
  new: number | null; accepted: number | null;
}
export interface Upload {
  id: string; estate_code: string; kind: string; week_ending: string; file_name: string; uploaded_at: string;
  replaces_upload_id: string | null; counts: { open?: number }; metrics?: UploadMetrics;
}

export interface TrackerItem {
  id: string; estate_id: string; estate_code: string; host_type: HostType; plugin_id: string; plugin_name: string; severity: Severity | null;
  status: string; assigned_to: string | null; ticket_ref: string | null; change_ref: string | null; patching: string | null;
  alternative_control: string | null; it_team: { at: string; note: string | null } | null; mostly_fixed: boolean;
  updated_at: string; tab: string; devices?: { text: string; open_now?: number; pending?: number; open_devices?: string[] }; mark_untrack?: boolean; assigned_user_id?: string | null;
  [field: string]: unknown;
}
export interface TrackerHistory {
  comments: { by: string; at: string; text: string }[]; log: { by: string; at: string; what: string }[];
}

export interface RiskLinkRow { id: string; estate_code: string; host_type: HostType; plugin_id: string; hosts: string[]; reason?: string | null; approved_by?: string | null; review_by?: string | null; ref?: string | null }
export interface Risk {
  id: string; risk_code: string; fields: Record<string, string>; is_acceptance: boolean;
  calculated: { days_since_review: number | null; needs_review: boolean | null }; links: RiskLinkRow[];
}
export interface RisksResponse { columns: [string, string][]; risks: Risk[]; unlinked: RiskLinkRow[] }

export interface WeekPoint { week: string; fixed?: number; new?: number; open?: number; [k: string]: unknown }
export interface TrendResponse { weeks: WeekPoint[]; updating?: boolean }
export interface WeekDetail { week: string; fixes: number; per_estate: Record<string, number>; top: { plugin_id: string; plugin_name: string; devices: number }[];
  findings?: { estate_code: string; plugin_id: string; plugin_name: string; host: string; severity: string; fixed_on: string; kind: string }[]; }
export interface FixedBucket { start: string; total: number; [k: string]: unknown }
export interface FixedResponse { period?: { start: string; end: string }; total: number; buckets: FixedBucket[]; updating?: boolean }
export interface CompareRow {
  code: string; name: string; as_at: string | null; open: number; high_priority: number; high_priority_pct: number;
  critical: number; fixed_in_period: number; avg_days_to_fix: number | null; accepted: number;
}
export interface TopFixes { estates: { code: string; patches: GroupRow[] }[] }

export interface ScanCard {
  code: string; name: string; as_at: string | null; devices: number; counts: Record<string, number>;
  pct_healthy: number | null; not_properly: number; newly_failing?: number; recovered?: number; first_week?: boolean;
}
export interface ScanHealthResponse {
  not_properly_scanned: number; cards: ScanCard[];
  trend: { week: string; devices: number; healthy: number; not_properly: number; pct_healthy: number | null }[];
}
export interface ScanDevice {
  host: string; ipv4: string | null; fqdn: string | null; estate_code: string; host_type: string; status: string; why: string;
  last_auth: string | null; last_cred_seen: string | null; os: string | null; msl_role?: string; msl_service?: string;
  msl_owner?: string; source: string;
}

export interface InventorySourceRow { id: string; kind: string; label: string; file_name: string; imported_at: string; counts: Record<string, number | string[]> }
export interface ExclusionRow {
  id: string; estate_code: string; kind: string; device_key: string; match_text: string | null; plugin_ids: string[];
  effective_on: string; until_week: string | null; reason: string | null; findings_cleared: number;
}
export interface RuleRow { id: string; estate_code: string; rule_type: string; plugin_pattern: string | null; host_pattern: string | null; note: string | null }

export interface Sighting {
  estate_code: string; asset_id: string; name: string; ipv4: string | null; host_type: string; last_upload: string | null;
  open: number; high_priority: number; open_by_class: ClassCounts; who_fixes: Record<string, number>;
  exclusion: { kind: string; on: string; reason: string | null } | null;
}
export interface LookupResult {
  term: string; match: string; servers: Record<string, string>[]; aws: Record<string, string>[];
  client_decommissioned: Record<string, string>[]; tenable: Sighting[]; notes: Record<string, Record<string, string>>;
}
export interface AppUser { id: string; email: string; full_name: string | null; role: string }

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
