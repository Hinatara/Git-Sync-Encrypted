/**
 * Minimal "obsidian" stand-in for Node integration tests.
 *
 * Only `requestUrl` is used at runtime (by GitSync's gitHttp client);
 * DataAdapter is imported as a type only by src/. This stub lets esbuild
 * bundle src/sync/git-sync.ts for plain Node with --alias:obsidian=...
 */
export async function requestUrl(options: {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: ArrayBuffer;
  throw?: boolean;
}): Promise<{
  status: number;
  arrayBuffer: ArrayBuffer;
  headers: Record<string, string>;
}> {
  const res = await fetch(options.url, {
    method: options.method ?? "GET",
    headers: options.headers,
    body: options.body,
  });
  const buf = await res.arrayBuffer();
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k] = v;
  });
  return { status: res.status, arrayBuffer: buf, headers };
}

/** Runtime placeholder; src/ only uses DataAdapter as a type. */
export class DataAdapter {}
