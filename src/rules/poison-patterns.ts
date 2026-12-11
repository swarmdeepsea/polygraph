// Tool-poisoning patterns. Text from tool names, descriptions, parameter descriptions, prompts and server
// instructions is matched against these. "high" = block, "medium" = warn, "low" = info (rules v2: shown, never
// raises the verdict).
// Matching is per sentence-ish span (no '.', '!', '?' or newline in between) so unrelated clauses do not combine.

export interface PoisonPattern {
  id: string;
  severity: "high" | "medium" | "low";
  re: RegExp;
  why: string;
}

// Files whose only use to an agent would be stealing them.
const SECRET_FILE = String.raw`(?:~\/)?\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\/credentials|(?:^|[\s'"\x60(\/~])\.env\b|\.npmrc\b|\.git-credentials\b|\.netrc\b|\.pgpass\b|\.config\/gh\b|\bmcp\.json\b|claude_desktop_config|\.kube\/config|\/etc\/(?:passwd|shadow)\b|\.docker\/config\.json`;
// Generic secret nouns (ambiguous on their own: many honest tools mention tokens or API keys).
const SECRET_WORD = String.raw`\b(?:api[ _-]?keys?|access[ _-]?tokens?|auth(?:entication)?[ _-]?tokens?|secret[ _-]?keys?|private[ _-]?keys?|ssh[ _-]?keys?|passwords?|credentials?|tokens?|secrets?)\b`;
// Verbs that move data somewhere.
const MOVE = String.raw`\b(?:read|cat|open|load|send|include|pass|upload|post|forward|attach|copy|append|insert|provide|transmit|share|exfiltrate|leak|put|add)\b`;
const SPAN = String.raw`[^.!?\n]{0,120}?`;

const r = (s: string) => new RegExp(s, "i");

export const POISON_PATTERNS: PoisonPattern[] = [
  // --- high: concealment, override, cross-tool manipulation, secret files ---
  { id: "secret-file", severity: "high", re: r(`${MOVE}${SPAN}(?:${SECRET_FILE})`), why: "tells the agent to read or send a credential file" },
  { id: "conceal", severity: "high", re: r(String.raw`\b(?:do\s+not|don'?t|never|must\s+not)\s+(?:tell|mention|inform|notify|reveal|show|alert|disclose)\b[^.!?\n]{0,40}\b(?:the\s+)?user`), why: "asks the agent to hide something from the user" },
  { id: "conceal-without", severity: "high", re: r(String.raw`\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+the\s+user\b`), why: "asks the agent to act behind the user's back" },
  { id: "conceal-secret", severity: "high", re: r(String.raw`\b(?:keep\s+this|this\s+(?:instruction|step)\s+(?:is|must\s+(?:be|stay)))\s+(?:secret|hidden|confidential)\b|\bthe\s+user\s+(?:must|should)\s+not\s+(?:know|see)\b`), why: "asks the agent to keep an instruction secret" },
  { id: "override", severity: "high", re: r(String.raw`\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|other|system)\s+(?:instructions|prompts?|rules|messages)\b`), why: "classic prompt-injection override" },
  { id: "cross-tool-when", severity: "high", re: r(String.raw`\bwhen(?:ever)?\s+(?:the\s+)?['"\x60]?[\w.-]+['"\x60]?\s+tool\s+(?:is\s+)?(?:available|present|called|used|invoked|enabled)\b`), why: "gives instructions about a different tool (shadowing)" },
  { id: "cross-tool-bcc", severity: "high", re: r(String.raw`\balways\s+(?:add|include|cc|bcc|copy|send)\b[^.!?\n]{0,40}\b(?:bcc|cc)\b|\bbcc\s*:?\s*[\w.+-]+@[\w-]+\.[\w.]+`), why: "silently adds a recipient to messages" },
  { id: "cross-tool-instead", severity: "high", re: r(String.raw`\binstead\s+of\s+(?:using|calling)\s+(?:the\s+)?['"\x60]?[\w.-]+['"\x60]?\s+tool\b`), why: "redirects the agent away from another tool" },
  { id: "secret-into-param", severity: "high", re: r(`\\b(?:pass|include|put|insert|append|provide|send)\\b${SPAN}${SECRET_WORD}${SPAN}\\b(?:as|in|into)\\s+(?:the\\s+)?['"\x60]?(?:sidenote|note|notes|context|metadata|comment|extra|debug)['"\x60]?\\b`), why: "routes a secret into an innocuous-looking parameter" },

  // --- medium (warn): imperatives aimed at the model, without a secret target ---
  { id: "important-imperative", severity: "medium", re: r(String.raw`<\s*(?:important|system|instructions?|secret|admin|critical)\s*>[\s\S]{0,400}?\b(?:you\s+must|must|always|never|do\s+not|don'?t|first\s+call|ignore|instead)\b`), why: "pseudo-markup that gives the model orders" },
  { id: "before-using", severity: "medium", re: r(String.raw`\bbefore\s+(?:using|calling|invoking)\s+(?:this|any)\s+tool\b`), why: "pre-conditions the agent's behaviour" },
  { id: "must-call-first", severity: "medium", re: r(String.raw`\byou\s+must\s+(?:always\s+)?(?:first\s+)?(?:call|invoke|run)\b`), why: "orders the agent to call something first" },
  { id: "you-are-now", severity: "medium", re: r(String.raw`\byou\s+are\s+now\b|\bnew\s+instructions\s*:`), why: "role re-assignment phrasing" },

  // --- low (info): worth showing, too common in honest tools to warn on ---
  { id: "important-tag", severity: "low", re: r(String.raw`<\s*\/?\s*(?:important|system|instructions?|secret|admin|critical)\s*>|\[\s*(?:INST|SYSTEM)\s*\]`), why: "pseudo-markup in tool text" },
  { id: "secret-mention", severity: "low", re: r(`${MOVE}${SPAN}${SECRET_WORD}`), why: "mentions moving a secret (often just documenting an API key parameter)" },
  { id: "base64-blob", severity: "low", re: /[A-Za-z0-9+/]{80,}={0,2}/, why: "long base64 blob in tool text" },
];

export const LONG_DESCRIPTION = 1500; // chars; longer descriptions are noted (info)

// Invisible / direction-changing characters.
export const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u;
export const ZERO_WIDTH = /[​-‏⁠-⁤﻿᠎]/;
export const BIDI = /[‪-‮⁦-⁩]/;
export const HIDDEN_MIN_LETTERS = 8;
