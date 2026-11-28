/**
 * Node-backed DataAdapter for tests: a plain directory stands in for an
 * Obsidian vault. Implements exactly the methods src/sync/fs-adapter.ts and
 * GitSync's mirrorFs use (readBinary, write, writeBinary, remove, list,
 * mkdir, stat).
 */
import * as fsp from "node:fs/promises";
import * as path from "node:path";

export class NodeDataAdapter {
  constructor(private root: string) {}

  private abs(rel: string): string {
    return rel ? path.join(this.root, rel) : this.root;
  }

  async readBinary(rel: string): Promise<ArrayBuffer> {
    const buf = await fsp.readFile(this.abs(rel));
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }

  async read(rel: string): Promise<string> {
    return fsp.readFile(this.abs(rel), "utf8");
  }

  async write(rel: string, data: string): Promise<void> {
    await fsp.mkdir(path.dirname(this.abs(rel)), { recursive: true });
    await fsp.writeFile(this.abs(rel), data, "utf8");
  }

  async writeBinary(rel: string, data: ArrayBuffer): Promise<void> {
    await fsp.mkdir(path.dirname(this.abs(rel)), { recursive: true });
    await fsp.writeFile(this.abs(rel), Buffer.from(data));
  }

  async append(rel: string, data: string): Promise<void> {
    await fsp.mkdir(path.dirname(this.abs(rel)), { recursive: true });
    await fsp.appendFile(this.abs(rel), data, "utf8");
  }

  async remove(rel: string): Promise<void> {
    await fsp.rm(this.abs(rel), { recursive: true, force: true });
  }

  async mkdir(rel: string): Promise<void> {
    await fsp.mkdir(this.abs(rel), { recursive: true });
  }

  async list(rel: string): Promise<{ files: string[]; folders: string[] }> {
    const dir = this.abs(rel);
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    const files: string[] = [];
    const folders: string[] = [];
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) folders.push(p);
      else if (e.isFile()) files.push(p);
    }
    return { files, folders };
  }

  async stat(
    rel: string
  ): Promise<{ type: string; size: number; mtime: number; ctime: number } | null> {
    try {
      const s = await fsp.stat(this.abs(rel));
      return {
        type: s.isDirectory() ? "folder" : "file",
        size: s.size,
        mtime: s.mtimeMs,
        ctime: s.ctimeMs,
      };
    } catch {
      return null;
    }
  }

  async exists(rel: string): Promise<boolean> {
    try {
      await fsp.access(this.abs(rel));
      return true;
    } catch {
      return false;
    }
  }
}
