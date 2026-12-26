/**
 * Pure Node.js client for official public npm & PyPI metadata JSON APIs.
 * Hardcoded host allowlist prevents arbitrary URL fetching (zero SSRF surface).
 */

import { isValidPackageName } from "./parsers.mjs";

const ALLOWED_ORIGINS = new Set(["https://registry.npmjs.org", "https://pypi.org"]);
const DEFAULT_MAX_BYTES = 12 * 1024 * 1024; // 12 MB ceiling handles large npm docs safely.
const DEFAULT_TIMEOUT_MS = 8000;

export function buildRegistryUrl(ecosystem, name) {
  if (ecosystem !== "npm" && ecosystem !== "pypi") {
    throw Object.assign(new Error(`Unsupported ecosystem: ${ecosystem}`), {
      code: "UNSUPPORTED_ECOSYSTEM",
    });
  }
  if (!isValidPackageName(ecosystem, name)) {
    throw Object.assign(new Error(`Invalid ${ecosystem} package name: ${name}`), {
      code: "INVALID_PACKAGE_NAME",
    });
  }
  if (ecosystem === "npm") {
    // Scoped npm packages must encode `/` as `%2F` for registry.npmjs.org.
    const urlStr = name.startsWith("@")
      ? `https://registry.npmjs.org/@${encodeURIComponent(name.slice(1))}`
      : `https://registry.npmjs.org/${encodeURIComponent(name)}`;
    assertAllowedOrigin(urlStr);
    return urlStr;
  }
  const urlStr = `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  assertAllowedOrigin(urlStr);
  return urlStr;
}

function assertAllowedOrigin(urlStr) {
  const parsed = new URL(urlStr);
  if (!ALLOWED_ORIGINS.has(parsed.origin)) {
    throw Object.assign(new Error(`Blocked non-registry origin: ${parsed.origin}`), {
      code: "DISALLOWED_ORIGIN",
    });
  }
}

async function readJsonWithCap(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw Object.assign(new Error(`Registry response exceeded ${maxBytes} bytes`), {
        code: "RESPONSE_TOO_LARGE",
      });
    }
    return JSON.parse(text);
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw Object.assign(new Error(`Registry response exceeded ${maxBytes} bytes`), {
        code: "RESPONSE_TOO_LARGE",
      });
    }
    chunks.push(value);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

/**
 * Fetch package metadata from registry.npmjs.org or pypi.org.
 * Returns { status: 'ok', data } | { status: 'not_found' }.
 * Throws on timeout, network failure, HTTP 5xx, or oversized response.
 */
export async function fetchPackageMetadata(
  ecosystem,
  name,
  { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, maxResponseBytes = DEFAULT_MAX_BYTES } = {},
) {
  const url = buildRegistryUrl(ecosystem, name);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchImpl(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": "apify-mcp-npm-pypi-supplychain-radar/1.0 (+https://apify.com)",
      },
      signal: controller.signal,
    });

    if (res.status === 404) {
      return { status: "not_found", url, statusCode: 404 };
    }
    if (!res.ok) {
      throw Object.assign(new Error(`Registry HTTP ${res.status} for ${ecosystem}:${name}`), {
        code: `HTTP_${res.status}`,
        statusCode: res.status,
      });
    }

    const data = await readJsonWithCap(res, maxResponseBytes);
    return { status: "ok", url, statusCode: res.status, data };
  } catch (err) {
    if (err?.name === "AbortError") {
      throw Object.assign(new Error(`Registry timeout after ${timeoutMs}ms for ${ecosystem}:${name}`), {
        code: "TIMEOUT",
      });
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Run async worker over items with bounded concurrency while preserving output order.
 */
export async function mapWithConcurrency(items, limit, worker) {
  const concurrency = Math.max(1, Math.min(20, Number(limit) || 6));
  const results = new Array(items.length);
  let nextIdx = 0;

  async function runWorker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) break;
      results[idx] = await worker(items[idx], idx);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}
