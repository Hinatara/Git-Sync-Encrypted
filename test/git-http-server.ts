/**
 * Tiny local git smart-HTTP server for tests: spawns the real `git
 * http-backend` CGI per request. Lets isomorphic-git push/fetch/clone over
 * http://127.0.0.1:<port>/remote.git against a local bare repo — no GitHub,
 * no tokens, no network.
 *
 * Every request is logged (method + path) so tests can prove a sync made
 * NO fetch (git-upload-pack) request, i.e. the HEAD check skipped it.
 */
import http from "node:http";
import { spawn } from "node:child_process";

export interface LoggedRequest {
  method: string;
  path: string;
}

export interface GitServerHandle {
  url: string;
  requests: LoggedRequest[];
  close(): Promise<void>;
}

function splitCgiHead(buf: Buffer): { head: string; rest: Buffer } | null {
  let idx = buf.indexOf("\r\n\r\n");
  let sep = 4;
  if (idx === -1) {
    idx = buf.indexOf("\n\n");
    sep = 2;
  }
  if (idx === -1) return null;
  return { head: buf.slice(0, idx).toString("utf8"), rest: buf.slice(idx + sep) };
}

export async function startGitServer(repoRoot: string): Promise<GitServerHandle> {
  const requests: LoggedRequest[] = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    requests.push({ method: req.method ?? "", path: u.pathname });
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const env = {
        ...process.env,
        GIT_PROJECT_ROOT: repoRoot,
        GIT_HTTP_EXPORT_ALL: "1",
        // http.receivepack must come from the environment: this sandbox's
        // git wrapper strips non-standard keys from repo config files.
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.receivepack",
        GIT_CONFIG_VALUE_0: "true",
        PATH_INFO: u.pathname,
        QUERY_STRING: u.search.slice(1),
        REQUEST_METHOD: req.method ?? "GET",
        CONTENT_TYPE: (req.headers["content-type"] as string) ?? "",
        CONTENT_LENGTH: String(body.length),
        REMOTE_ADDR: "127.0.0.1",
      };
      const child = spawn("git", ["http-backend"], { env });
      let headerBuf = Buffer.alloc(0);
      let headersSent = false;
      child.stdout.on("data", (chunk: Buffer) => {
        if (headersSent) {
          res.write(chunk);
          return;
        }
        headerBuf = Buffer.concat([headerBuf, chunk]);
        const split = splitCgiHead(headerBuf);
        if (!split) return;
        let status = 200;
        const headers: Record<string, string> = {};
        for (const line of split.head.split(/\r?\n/)) {
          const m = line.match(/^([^:]+):\s*(.*)$/);
          if (!m) continue;
          if (m[1].toLowerCase() === "status") status = parseInt(m[2], 10) || 200;
          else headers[m[1]] = m[2];
        }
        res.writeHead(status, headers);
        headersSent = true;
        if (split.rest.length) res.write(split.rest);
      });
      child.stdout.on("end", () => {
        if (!headersSent) res.writeHead(500);
        res.end();
      });
      child.on("error", (e) => {
        if (!headersSent) res.writeHead(500);
        res.end(String(e));
      });
      child.stdin.end(body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
