// Shared types for the rules. Every rule is a pure function Recording -> Finding[].
import type { DnsEvent, FileRead, FsEvent, Leak, NetEvent, Phase } from "../engine.js";
import type { McpTranscript } from "../mcp.js";

export type Severity = "block" | "warn" | "info";
export type Verdict = "BLOCK" | "WARN" | "ALLOW";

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
}
