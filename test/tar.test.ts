import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeTar } from "../src/tar.js";
import { makeBait } from "../src/bait.js";
import { buildPayload } from "../src/engine.js";

describe("makeTar", () => {
  it("produces an archive the system tar extracts with contents and modes intact", () => {
    const dir = mkdtempSync(join(tmpdir(), "pgtar-"));
    const tarPath = join(dir, "a.tar");
    writeFileSync(tarPath, makeTar([
      { path: "x/y/z.sh", content: "#!/bin/sh\necho hi\n", mode: 0o755 },
      { path: "bait/home/suspect/.ssh/id_rsa", content: Buffer.from([0, 1, 2, 255]), mode: 0o600 },
    ]));
    execFileSync("tar", ["-xf", tarPath, "-C", dir]);
    expect(readFileSync(join(dir, "x/y/z.sh"), "utf8")).toBe("#!/bin/sh\necho hi\n");
    expect([...readFileSync(join(dir, "bait/home/suspect/.ssh/id_rsa"))]).toEqual([0, 1, 2, 255]);
    expect(statSync(join(dir, "x/y/z.sh")).mode & 0o777).toBe(0o755);
    expect(statSync(join(dir, "bait/home/suspect/.ssh/id_rsa")).mode & 0o777).toBe(0o600);
  });

  it("the sandbox payload contains the scripts, bait files, bait.env and allowlist", () => {
    const bait = makeBait("payload");
    const listing = execFileSync("tar", ["-t"], { input: buildPayload(bait, ["api.github.com"]) }).toString();
    for (const p of ["bootstrap.sh", "net-sink.js", "dns-sink.js", "run-suspect.sh", "fixtures/thief.sh", "bait.env", "allow-hosts.txt", "bait/home/suspect/.aws/credentials"])
      expect(listing).toContain(p);
  });
});
