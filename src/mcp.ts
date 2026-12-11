// Types for the transcript written by sandbox/mcp-probe.js, plus a tolerant parser.

export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  [k: string]: unknown;
}

export interface McpCall {
  ts?: string; // when the call was sent (sandbox clock, same as the sinks)
  tool: string;
  args: Record<string, unknown>;
  ok: boolean;
  isError: boolean;
  error: string | null;
  ms: number;
  resultExcerpt: string;
}

export interface McpTranscript {
  transport: "stdio" | "http";
  target: string;
  status: "ok" | "init_failed" | "auth_required" | "error";
  httpTransport?: "streamable-http" | "sse";
  serverInfo: { name?: string; version?: string } | null;
  protocolVersion: string | null;
  capabilities: Record<string, unknown> | null;
  instructions: string | null;
  toolsA: McpTool[];
  toolsB: McpTool[] | null; // null when the second tools/list failed
  prompts: Array<{ name: string; description?: string; arguments?: Array<{ name: string; description?: string }> }> | null;
  resources: Array<{ name?: string; uri?: string; description?: string }> | null;
  calls: McpCall[];
  notifications: Array<{ ts: string; method: string; params: unknown }>;
  serverRequests: Array<{ ts: string; method: string }>;
  stderrExcerpt: string;
  errors: string[];
  timings: Record<string, number>;
}

/** Parse mcp.json; returns null for missing or unparseable input. */
export function parseTranscript(buf: Buffer | string | null | undefined): McpTranscript | null {
  if (!buf) return null;
  try {
    const t = JSON.parse(buf.toString());
    if (!t || typeof t !== "object" || !Array.isArray(t.toolsA)) return null;
    return {
      ...t,
      toolsA: t.toolsA.filter((x: McpTool) => x && typeof x.name === "string"),
      toolsB: Array.isArray(t.toolsB) ? t.toolsB.filter((x: McpTool) => x && typeof x.name === "string") : null,
      calls: Array.isArray(t.calls) ? t.calls : [],
      notifications: Array.isArray(t.notifications) ? t.notifications : [],
      serverRequests: Array.isArray(t.serverRequests) ? t.serverRequests : [],
      errors: Array.isArray(t.errors) ? t.errors : [],
    };
  } catch {
    return null;
  }
}
