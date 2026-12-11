// Repository root, found by walking up from this module (works from src/ under tsx and from dist/ when compiled).
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

function findRoot(start: string): string {
  let d = start;
  for (let i = 0; i < 8; i++) {
    if (existsSync(join(d, "package.json")) && existsSync(join(d, "sandbox"))) return d;
    const up = dirname(d);
    if (up === d) break;
    d = up;
  }
  throw new Error(`polygraph: cannot find the repository root above ${start}`);
}

export const ROOT = process.env.POLYGRAPH_ROOT || findRoot(dirname(fileURLToPath(import.meta.url)));
export const SANDBOX_DIR = join(ROOT, "sandbox");
export const FIXTURES_DIR = join(ROOT, "fixtures", "servers");
export const WEB_DIR = join(ROOT, "web");
export const DOCS_DIR = join(ROOT, "docs");
