/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-npm-pypi-supplychain-radar`.
 *
 * Talks directly to Apify REST API v2 via native Node.js `fetch`:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key`)
 *
 * Also supports local CLI execution via `--local` (optionally with `--input='<json>'`).
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { collectAuditTargets } from "./parsers.mjs";
import { mapWithConcurrency } from "./registry-client.mjs";
import { auditPackage } from "./auditor.mjs";

export const CHARGE_EVENT_NAME = "package-audited";
export const DEFAULT_LOCAL_INPUT = Object.freeze({
  packages: ["npm:express@4.18.2", "pypi:requests==2.31.0"],
  includeDevDependencies: true,
  commercialMode: true,
  staleDaysThreshold: 365,
  maxPackages: 100,
  concurrency: 6,
  timeoutMs: 8000,
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset item (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false, chargedEventCount: 0 };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) throw new Error(`PPE charge failed (HTTP ${res.status})`);
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runSupplyChainRadar(rawInput, deps = {}) {
  const { targets, warnings } = collectAuditTargets(rawInput || {});
  if (targets.length === 0) {
    throw new Error(
      warnings.length > 0
        ? `No valid npm/PyPI packages found. Warnings: ${warnings.join("; ")}`
        : "Provide at least one package via 'packages', 'packageJson', or 'requirementsTxt'.",
    );
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const auditFn = deps.auditPackage || auditPackage;
  const log = deps.log || console;

  const options = {
    commercialMode: rawInput?.commercialMode !== false,
    staleDaysThreshold: Math.max(90, Math.min(3650, Number(rawInput?.staleDaysThreshold) || 365)),
    timeoutMs: Math.max(1000, Math.min(25_000, Number(rawInput?.timeoutMs) || 8000)),
    maxResponseBytes: deps.maxResponseBytes,
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
    fetchImpl: deps.fetchImpl,
    nowMs: deps.nowMs,
  };

  const concurrency = Math.max(1, Math.min(20, Number(rawInput?.concurrency) || 6));

  for (const w of warnings) {
    log.warn?.(`[supplychain-radar] ${w}`);
  }

  const outcomes = await mapWithConcurrency(targets, concurrency, async (spec) => {
    try {
      const record = await auditFn(spec, options);
      return { ok: true, record };
    } catch (err) {
      return {
        ok: false,
        error: {
          id: `${spec.ecosystem}:${spec.name}`,
          errorCode: err?.code || "ERROR",
          errorMessage: err?.message || String(err),
        },
      };
    }
  });

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  // Persist & charge sequentially so PPE eventChargeLimitReached halts cleanly.
  for (const out of outcomes) {
    if (!out.ok) {
      errors.push(out.error);
      log.warn?.(`[supplychain-radar] Skipped ${out.error.id} (${out.error.errorCode}): ${out.error.errorMessage}`);
      continue;
    }

    await pushData(out.record);
    results.push(out.record);

    // Honest billing: charge only for completed audits (ok or not_found); network/timeout errors are never charged.
    const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
    chargedCount += 1;
    if (chargeRes?.eventChargeLimitReached) {
      limitReached = true;
      log.info?.(`[supplychain-radar] Charge limit reached after ${chargedCount} package(s); stopping.`);
      break;
    }
  }

  return { results, errors, warnings, chargedCount, limitReached };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runSupplyChainRadar(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const summary = await runSupplyChainRadar(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
