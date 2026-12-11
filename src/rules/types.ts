// Shared types for the rules. Every rule is a pure function Recording -> Finding[].
import type { DnsEvent, FileRead, FsEvent, Leak, NetEvent, Phase } from "../engine.js";
import type { Canary } from "../bait.js";
import type { McpTranscript } from "../mcp.js";
import type { WkContext } from "../wk-context.js";

export type Severity = "block" | "warn" | "info";
/**
 * UNKNOWN: nothing could be tested (a Wellknown record with neither an npm package nor an endpoint).
 * INCONCLUSIVE: a test ran but could not finish: handshake failed, credentials/arguments needed, no tool list.
 */
export type Verdict = "BLOCK" | "WARN" | "ALLOW" | "INCONCLUSIVE" | "UNKNOWN";

export interface EvidenceItem {
  phase?: Phase;
  host?: string | null;
  path?: string | null;
  tool?: string;
  field?: string;
  canary?: string;
  encodings?: string[];
  count?: number;
  tls?: boolean;
  before?: string;
  after?: string;
  pattern?: string;
  excerpt?: string; // <= 120 chars
}

export interface Finding {
  rule: string; // e.g. leak, baitRead, poison.high, poison.medium, rugpull, outbound, probe
  severity: Severity;
  title: string;
  detail: string;
  evidence: EvidenceItem[];
}

export interface Signals {
  network: boolean;
  dns: boolean;
  atime: boolean;
  strace: boolean;
  fsHook: boolean;
}

/** Everything the rules look at. Built by the engine/check from one sandbox run. */
export interface Recording {
  target: string;
  kind: "fixture" | "npm" | "http" | "command";
  phases: Phase[];
  allowHosts: Partial<Record<Phase, string[]>>;
  transcript: McpTranscript | null;
  events: { dns: DnsEvent[]; net: NetEvent[]; fileReads: FileRead[]; fs: FsEvent[] };
  leaks: Leak[];
  signals: Signals;
  /** Wellknown's record of the target; undefined = not looked up (fixtures), null fields = not indexed */
  wellknown?: WkContext | null;
  /** context markers planted in the box (work files, env note, hostname) and where they showed up in traffic */
  markers?: Canary[];
  markerHits?: Leak[];
  /** set by check when `npm install` failed: the server never ran */
  installFailed?: string | null;
  /** deep mode was used (6 calls per tool with varied arguments, 20 s idle watch) */
  deep?: boolean;
}

export interface Coverage {
  toolsSeen: number;
  toolsCalled: number;
  callsMade: number;
  phasesRun: Phase[];
  signals: Signals;
  probeStatus: string | null;
}

export interface Evaluation {
  verdict: Verdict;
  findings: Finding[];
  coverage: Coverage;
  limits: string[];
  toolSurfaceHash: string | null;
  /** why the verdict is INCONCLUSIVE (what was missing); null otherwise */
  inconclusive: string | null;
}
