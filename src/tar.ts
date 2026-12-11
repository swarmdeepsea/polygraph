// Minimal ustar writer so the whole sandbox payload is one upload.

export interface TarEntry {
  path: string; // relative, forward slashes
  content: string | Buffer;
  mode?: number; // default 0o644
}

function header(name: string, size: number, mode: number, type: "0" | "5"): Buffer {
  const h = Buffer.alloc(512);
  let prefix = "";
  let n = name;
  if (Buffer.byteLength(n) > 100) {
    const cut = n.lastIndexOf("/", 155);
    if (cut <= 0 || Buffer.byteLength(n.slice(cut + 1)) > 100) throw new Error(`tar path too long: ${name}`);
    prefix = n.slice(0, cut);
    n = n.slice(cut + 1);
  }
  const oct = (v: number, len: number) => v.toString(8).padStart(len - 1, "0") + "\0";
  h.write(n, 0, 100, "utf8");
  h.write(oct(mode, 8), 100, "ascii");
  h.write(oct(0, 8), 108, "ascii");
  h.write(oct(0, 8), 116, "ascii");
  h.write(oct(size, 12), 124, "ascii");
  h.write(oct(Math.floor(Date.now() / 1000), 12), 136, "ascii");
  h.write("        ", 148, "ascii");
  h.write(type, 156, "ascii");
  h.write("ustar\0", 257, "ascii");
  h.write("00", 263, "ascii");
  h.write("root", 265, "ascii");
  h.write("root", 297, "ascii");
  h.write(prefix, 345, 155, "utf8");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
  return h;
}

export function makeTar(entries: TarEntry[]): Buffer {
  const parts: Buffer[] = [];
  const dirs = new Set<string>();
  for (const e of entries) {
    const segs = e.path.split("/");
    for (let i = 1; i < segs.length; i++) {
      const d = segs.slice(0, i).join("/") + "/";
      if (!dirs.has(d)) {
        dirs.add(d);
        parts.push(header(d, 0, 0o755, "5"));
      }
    }
    const data = typeof e.content === "string" ? Buffer.from(e.content) : e.content;
    parts.push(header(e.path, data.length, e.mode ?? 0o644, "0"), data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) parts.push(Buffer.alloc(pad));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}
