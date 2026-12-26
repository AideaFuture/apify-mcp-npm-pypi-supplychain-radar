import test from "node:test";
import assert from "node:assert/strict";
import {
  collectAuditTargets,
  deduplicatePackages,
  isValidPackageName,
  normalizePypiName,
  parsePackageJson,
  parsePackageSpec,
  parsePep508Requirement,
  parseRequirementsTxt,
} from "../src/parsers.mjs";
import { classifyLicense, extractLicenseFromClassifiers, extractNpmLicense } from "../src/license-classifier.mjs";
import {
  TOP_NPM_PACKAGES,
  TOP_PYPI_PACKAGES,
  damerauLevenshtein,
  detectTyposquat,
} from "../src/typosquat-detector.mjs";
import {
  analyzeUpgradeLag,
  compareParsedVersions,
  parseVersion,
  selectLatestStable,
} from "../src/version-analyzer.mjs";
import { buildRegistryUrl, fetchPackageMetadata, mapWithConcurrency } from "../src/registry-client.mjs";
import { auditPackage, evaluatePackageMetadata } from "../src/auditor.mjs";
import { CHARGE_EVENT_NAME, createApifyRestClient, runSupplyChainRadar } from "../src/main.mjs";

const FIXED_NOW_MS = Date.parse("2026-12-26T00:00:00.000Z");

function makeJsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// 1. Package spec & name validation
test("parsePackageSpec parses npm, scoped npm, and pypi specs cleanly", () => {
  const npmSpec = parsePackageSpec("npm:express@4.18.2");
  assert.equal(npmSpec.ecosystem, "npm");
  assert.equal(npmSpec.name, "express");
  assert.equal(npmSpec.constraint, "4.18.2");

  const scoped = parsePackageSpec("npm:@babel/core@^7.24.0");
  assert.equal(scoped.ecosystem, "npm");
  assert.equal(scoped.name, "@babel/core");
  assert.equal(scoped.constraint, "^7.24.0");

  const py = parsePackageSpec("pypi:Requests_Toolbelt[socks]>=1.0.0,<2.0");
  assert.equal(py.ecosystem, "pypi");
  assert.equal(py.name, "requests-toolbelt");
  assert.deepEqual(py.extras, ["socks"]);
  assert.equal(py.constraint, ">=1.0.0,<2.0");
});

test("isValidPackageName blocks path traversal, query injection, and whitespace", () => {
  assert.equal(isValidPackageName("npm", "../etc/passwd"), false);
  assert.equal(isValidPackageName("npm", "express?foo=bar"), false);
  assert.equal(isValidPackageName("pypi", "requests/../../evil"), false);
  assert.equal(isValidPackageName("npm", "@scope/valid-pkg"), true);
  assert.equal(isValidPackageName("pypi", "scikit-learn"), true);
  assert.equal(normalizePypiName("Python_DateUtil.Extra"), "python-dateutil-extra");
});

// 2. package.json parsing
test("parsePackageJson extracts deps, devDeps, npm aliases, and skips local/git refs", () => {
  const pkgJson = JSON.stringify({
    dependencies: {
      express: "^4.18.2",
      "my-local": "file:../local-pkg",
      "ws-pkg": "workspace:*",
      "aliased-lodash": "npm:lodash@^4.17.20",
    },
    devDependencies: {
      vitest: "~2.0.1",
      "git-lib": "git+https://github.com/org/repo.git",
    },
  });
  const { specs, warnings } = parsePackageJson(pkgJson, { includeDevDependencies: true });
  assert.equal(specs.length, 3);
  assert.deepEqual(
    specs.map((s) => `${s.name}@${s.constraint}`),
    ["express@^4.18.2", "lodash@^4.17.20", "vitest@~2.0.1"],
  );
  assert.equal(warnings.length, 3);

  const prodOnly = parsePackageJson(pkgJson, { includeDevDependencies: false });
  assert.equal(prodOnly.specs.length, 2);
});

// 3. PEP-508 requirements.txt parsing
test("parseRequirementsTxt handles comments, continuations, extras, markers, hashes, and options", () => {
  const reqTxt = [
    "# core deps",
    "--index-url https://pypi.org/simple",
    "-r base.txt",
    "Flask[async,dotenv]>=2.0,<3.0; python_version >= \"3.8\" # web",
    "requests==2.31.0 \\",
    "  --hash=sha256:abc123",
    "pkg-url @ https://example.com/pkg.whl",
    "git+https://github.com/psf/requests.git",
    "Django==4.2.10",
  ].join("\n");

  const { specs, warnings } = parseRequirementsTxt(reqTxt);
  assert.equal(specs.length, 3);
  assert.equal(specs[0].name, "flask");
  assert.deepEqual(specs[0].extras, ["async", "dotenv"]);
  assert.equal(specs[0].constraint, ">=2.0,<3.0");
  assert.equal(specs[0].marker, 'python_version >= "3.8"');
  assert.equal(specs[1].name, "requests");
  assert.equal(specs[1].constraint, "==2.31.0");
  assert.equal(specs[2].name, "django");
  assert.equal(warnings.length, 2);
});

test("parsePep508Requirement skips inline comment safely without breaking markers", () => {
  const r = parsePep508Requirement("uvicorn[standard]>=0.29; sys_platform != 'win32' # server");
  assert.equal(r.skip, false);
  assert.equal(r.name, "uvicorn");
  assert.equal(r.marker, "sys_platform != 'win32'");
});

test("deduplicatePackages and collectAuditTargets keep constrained spec and enforce cap", () => {
  const deduped = deduplicatePackages([
    parsePackageSpec("npm:lodash"),
    parsePackageSpec("npm:lodash@4.17.20"),
    parsePackageSpec("pypi:Requests"),
    parsePackageSpec("pypi:requests==2.31.0"),
  ]);
  assert.equal(deduped.length, 2);
  assert.equal(deduped[0].constraint, "4.17.20");
  assert.equal(deduped[1].constraint, "==2.31.0");

  const collected = collectAuditTargets({
    packages: ["npm:express", "npm:axios", "npm:chalk"],
    maxPackages: 2,
  });
  assert.equal(collected.targets.length, 2);
  assert.equal(collected.totalDiscovered, 3);
  assert.match(collected.warnings[0], /Truncated/);
});

// 4. License classifier
test("classifyLicense categorizes SPDX single and compound expressions accurately", () => {
  assert.equal(classifyLicense("MIT").category, "permissive");
  assert.equal(classifyLicense("Apache-2.0").commercialConflict, false);
  assert.equal(classifyLicense("Unlicense").category, "public-domain");
  assert.equal(classifyLicense("LGPL-2.1-or-later").category, "weak-copyleft");
  assert.equal(classifyLicense("LGPL-2.1-or-later").commercialConflict, false);

  const gpl = classifyLicense("GPL-3.0-only", { commercialMode: true });
  assert.equal(gpl.category, "strong-copyleft");
  assert.equal(gpl.commercialConflict, true);

  const gplNonComm = classifyLicense("GPL-3.0-only", { commercialMode: false });
  assert.equal(gplNonComm.commercialConflict, false);

  const dualOr = classifyLicense("(MIT OR GPL-3.0-only)", { commercialMode: true });
  assert.equal(dualOr.category, "dual-permissive-copyleft");
  assert.equal(dualOr.commercialConflict, false);

  const dualAnd = classifyLicense("MIT AND AGPL-3.0-only", { commercialMode: true });
  assert.equal(dualAnd.category, "strong-copyleft");
  assert.equal(dualAnd.commercialConflict, true);

  assert.equal(classifyLicense("SSPL-1.0", { commercialMode: true }).commercialConflict, true);
  assert.equal(classifyLicense("SEE LICENSE IN LICENSE.md").category, "proprietary");
  assert.equal(classifyLicense("").category, "unknown");
});

test("extractLicenseFromClassifiers & extractNpmLicense handle verbose PyPI and legacy npm formats", () => {
  const classifiers = [
    "Development Status :: 5 - Production/Stable",
    "License :: OSI Approved :: BSD License",
  ];
  assert.equal(extractLicenseFromClassifiers(classifiers), "BSD License");
  const classified = classifyLicense("Very long raw license text\n".repeat(10), { classifiers });
  assert.equal(classified.category, "permissive");
  assert.equal(extractNpmLicense({ license: { type: "ISC" } }, {}), "ISC");
  assert.equal(extractNpmLicense({}, { licenses: [{ type: "MIT" }, { type: "Apache-2.0" }] }), "MIT OR Apache-2.0");
});

// 5. Typosquatting detector
test("TOP_NPM_PACKAGES and TOP_PYPI_PACKAGES each contain >= 100 distinct popular packages", () => {
  assert.ok(new Set(TOP_NPM_PACKAGES).size >= 100);
  assert.ok(new Set(TOP_PYPI_PACKAGES).size >= 100);
});

test("damerauLevenshtein treats adjacent transposition as distance 1", () => {
  assert.equal(damerauLevenshtein("requests", "reqeusts"), 1);
  assert.equal(damerauLevenshtein("lodash", "lo-dash"), 1);
  assert.equal(damerauLevenshtein("express", "express"), 0);
});

test("detectTyposquat flags transpositions, delimiter confusion, homoglyphs, affixes, and skips canonicals", () => {
  assert.equal(detectTyposquat("npm", "express").suspicious, false);
  assert.equal(detectTyposquat("pypi", "requests").suspicious, false);
  // PEP-503 equivalent underscore should NOT false-positive on PyPI.
  assert.equal(detectTyposquat("pypi", "python_dateutil").suspicious, false);

  const trans = detectTyposquat("pypi", "reqeusts");
  assert.equal(trans.suspicious, true);
  assert.equal(trans.riskLevel, "high");
  assert.equal(trans.closestTarget, "requests");

  const delim = detectTyposquat("npm", "lo-dash");
  assert.equal(delim.suspicious, true);
  assert.equal(delim.riskLevel, "high");
  assert.equal(delim.closestTarget, "lodash");

  const homo = detectTyposquat("npm", "l0dash");
  assert.equal(homo.suspicious, true);
  assert.equal(homo.riskLevel, "high");

  const affix = detectTyposquat("npm", "express-official");
  assert.equal(affix.suspicious, true);
  assert.equal(affix.riskLevel, "medium");

  const scopedSpoof = detectTyposquat("npm", "@express/express");
  assert.equal(scopedSpoof.suspicious, true);
  assert.equal(scopedSpoof.riskLevel, "medium");
});

// 6. Version analyzer (Semver & PEP-440)
test("parseVersion, compareParsedVersions, and selectLatestStable filter prereleases and yanked", () => {
  assert.ok(compareParsedVersions(parseVersion("npm", "4.18.2"), parseVersion("npm", "4.21.0")) < 0);
  assert.ok(compareParsedVersions(parseVersion("npm", "5.0.0-beta.1"), parseVersion("npm", "4.99.0")) > 0);
  assert.equal(
    selectLatestStable("npm", ["4.18.2", "4.21.2", "5.0.0-alpha.1"]),
    "4.21.2",
  );
  assert.equal(
    selectLatestStable("pypi", ["2.31.0", "2.32.0", "2.32.3", "3.0.0rc1"], (v) => v === "2.32.3"),
    "2.32.0",
  );
});

test("analyzeUpgradeLag classifies major, minor, patch, up-to-date, and unpinned lags", () => {
  assert.equal(analyzeUpgradeLag("npm", "express", "^4.18.2", "4.18.2").lag, "up-to-date");
  assert.equal(analyzeUpgradeLag("npm", "express", "4.18.2", "4.18.3").lag, "patch");
  assert.equal(analyzeUpgradeLag("npm", "express", "4.18.2", "4.21.2").lag, "minor");
  const major = analyzeUpgradeLag("npm", "express", "4.18.2", "5.0.1");
  assert.equal(major.lag, "major");
  assert.equal(major.command, "npm install express@5.0.1");

  const pyUnpinned = analyzeUpgradeLag("pypi", "requests", null, "2.32.3");
  assert.equal(pyUnpinned.lag, "unpinned");
  assert.equal(pyUnpinned.command, 'pip install "requests==2.32.3"');
});

// 7. Registry client & concurrency
test("buildRegistryUrl encodes scoped npm packages and blocks invalid specs", () => {
  assert.equal(buildRegistryUrl("npm", "express"), "https://registry.npmjs.org/express");
  assert.equal(buildRegistryUrl("npm", "@babel/core"), "https://registry.npmjs.org/@babel%2Fcore");
  assert.equal(buildRegistryUrl("pypi", "requests"), "https://pypi.org/pypi/requests/json");
  assert.throws(() => buildRegistryUrl("npm", "../evil"), /Invalid npm package name/);
  assert.throws(() => buildRegistryUrl("cargo", "serde"), /Unsupported ecosystem/);
});

test("fetchPackageMetadata handles 200, 404, 500, and oversized responses", async () => {
  const ok = await fetchPackageMetadata("npm", "express", {
    fetchImpl: async () => makeJsonResponse(200, { name: "express" }),
  });
  assert.equal(ok.status, "ok");

  const nf = await fetchPackageMetadata("pypi", "ghost-pkg-xyz", {
    fetchImpl: async () => makeJsonResponse(404, {}),
  });
  assert.equal(nf.status, "not_found");

  await assert.rejects(
    () => fetchPackageMetadata("npm", "boom", { fetchImpl: async () => makeJsonResponse(503, {}) }),
    /HTTP 503/,
  );

  await assert.rejects(
    () =>
      fetchPackageMetadata("npm", "huge", {
        fetchImpl: async () => makeJsonResponse(200, { data: "x".repeat(2000) }),
        maxResponseBytes: 128,
      }),
    /exceeded 128 bytes/,
  );
});

test("mapWithConcurrency caps active workers and preserves order", async () => {
  let active = 0;
  let maxSeen = 0;
  const out = await mapWithConcurrency([1, 2, 3, 4, 5, 6], 2, async (n) => {
    active += 1;
    maxSeen = Math.max(maxSeen, active);
    await new Promise((r) => setTimeout(r, 10));
    active -= 1;
    return n * 10;
  });
  assert.deepEqual(out, [10, 20, 30, 40, 50, 60]);
  assert.ok(maxSeen <= 2);
});

// 8. End-to-end auditor scoring (npm, PyPI, deprecated, yanked, 404, license conflict)
test("evaluatePackageMetadata scores healthy npm package as Grade A / low risk", () => {
  const spec = parsePackageSpec("npm:express@4.21.2");
  const digest = evaluatePackageMetadata(
    spec,
    {
      status: "ok",
      data: {
        "dist-tags": { latest: "4.21.2" },
        maintainers: [{ name: "a" }, { name: "b" }, { name: "c" }],
        time: { "4.21.2": "2026-12-01T00:00:00.000Z" },
        versions: {
          "4.21.2": { license: "MIT" },
        },
      },
    },
    { nowMs: FIXED_NOW_MS, commercialMode: true, staleDaysThreshold: 365 },
  );
  assert.equal(digest.status, "ok");
  assert.equal(digest.healthScore, 100);
  assert.equal(digest.grade, "A");
  assert.equal(digest.riskLevel, "low");
  assert.match(digest.tokenOptimizedMarkdown, /npm:express/);
});

test("evaluatePackageMetadata penalizes deprecated, stale, single-maintainer, GPL npm package", () => {
  const spec = parsePackageSpec("npm:old-gpl-lib@1.0.0");
  const digest = evaluatePackageMetadata(
    spec,
    {
      status: "ok",
      data: {
        "dist-tags": { latest: "2.0.0" },
        maintainers: [{ name: "solo" }],
        time: { "2.0.0": "2023-01-01T00:00:00.000Z" },
        versions: {
          "1.0.0": { license: "GPL-3.0-only" },
          "2.0.0": { license: "GPL-3.0-only", deprecated: "Use modern-lib instead" },
        },
      },
    },
    { nowMs: FIXED_NOW_MS, commercialMode: true, staleDaysThreshold: 365 },
  );
  assert.equal(digest.deprecated, true);
  assert.equal(digest.license.commercialConflict, true);
  assert.equal(digest.upgrade.lag, "major");
  assert.equal(digest.grade, "F");
  assert.equal(digest.riskLevel, "critical");
  assert.ok(digest.issues.some((i) => i.code === "DEPRECATED"));
  assert.ok(digest.issues.some((i) => i.code === "LICENSE_COMMERCIAL_CONFLICT"));
  assert.ok(digest.issues.some((i) => i.code === "STALE_CRITICAL"));
  assert.ok(digest.issues.some((i) => i.code === "SINGLE_MAINTAINER"));
});

test("evaluatePackageMetadata flags PyPI yanked version and inactive classifier", () => {
  const spec = parsePackageSpec("pypi:reqeusts==1.0.0");
  const digest = evaluatePackageMetadata(
    spec,
    {
      status: "ok",
      data: {
        info: {
          version: "1.1.0",
          license: "",
          maintainer: "dev1, dev2",
          classifiers: [
            "Development Status :: 7 - Inactive",
            "License :: OSI Approved :: MIT License",
          ],
        },
        releases: {
          "1.0.0": [{ upload_time_iso_8601: "2026-06-01T00:00:00Z", yanked: true }],
          "1.1.0": [{ upload_time_iso_8601: "2026-11-01T00:00:00Z", yanked: false }],
        },
      },
    },
    { nowMs: FIXED_NOW_MS },
  );
  assert.equal(digest.yankedVersionRequested, true);
  assert.equal(digest.deprecated, true);
  assert.equal(digest.typosquat.suspicious, true);
  assert.equal(digest.maintainerCount, 2);
  assert.equal(digest.license.category, "permissive");
  assert.equal(digest.riskLevel, "critical");
});

test("auditPackage reports 404 package as PACKAGE_NOT_FOUND with critical risk and score 0", async () => {
  const digest = await auditPackage(parsePackageSpec("pypi:reqeusts==2.31.0"), {
    fetchImpl: async () => makeJsonResponse(404, {}),
    nowMs: FIXED_NOW_MS,
  });
  assert.equal(digest.status, "not_found");
  assert.equal(digest.healthScore, 0);
  assert.equal(digest.grade, "F");
  assert.equal(digest.riskLevel, "critical");
  assert.ok(digest.issues.some((i) => i.code === "PACKAGE_NOT_FOUND"));
  assert.ok(digest.issues.some((i) => i.code === "TYPOSQUAT_SUSPECT"));
});

// 9. Runner & Apify REST client PPE billing
test("runSupplyChainRadar charges only completed audits and halts cleanly on charge limit", async () => {
  const pushed = [];
  const charges = [];
  const mockFetch = async (url) => {
    if (url.endsWith("/express")) {
      return makeJsonResponse(200, {
        "dist-tags": { latest: "4.21.2" },
        maintainers: [{ name: "m1" }, { name: "m2" }],
        time: { "4.21.2": "2026-12-01T00:00:00.000Z" },
        versions: { "4.21.2": { license: "MIT" } },
      });
    }
    if (url.includes("flaky-pkg")) {
      return makeJsonResponse(500, {});
    }
    return makeJsonResponse(404, {});
  };

  const summary = await runSupplyChainRadar(
    {
      packages: ["npm:express@4.21.2", "npm:flaky-pkg@1.0.0", "pypi:ghost-lib==1.0.0"],
      concurrency: 2,
    },
    {
      fetchImpl: mockFetch,
      nowMs: FIXED_NOW_MS,
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev);
        return { eventChargeLimitReached: false };
      },
      log: { info() {}, warn() {} },
    },
  );

  assert.equal(summary.results.length, 2); // express (ok) + ghost-lib (not_found)
  assert.equal(summary.errors.length, 1); // flaky-pkg (HTTP 500) skipped & uncharged!
  assert.equal(summary.chargedCount, 2);
  assert.equal(charges.every((c) => c.eventName === CHARGE_EVENT_NAME && c.count === 1), true);
  assert.equal(pushed.length, 2);

  // Also verify eventChargeLimitReached stops further charges cleanly.
  const limited = await runSupplyChainRadar(
    { packages: ["npm:express@4.21.2", "pypi:ghost-lib==1.0.0"] },
    {
      fetchImpl: mockFetch,
      nowMs: FIXED_NOW_MS,
      charge: async () => ({ eventChargeLimitReached: true }),
      log: { info() {}, warn() {} },
    },
  );
  assert.equal(limited.limitReached, true);
  assert.equal(limited.chargedCount, 1);
});

test("createApifyRestClient sends Authorization header and idempotency-key on charge", async () => {
  const seen = [];
  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.com",
      APIFY_TOKEN: "tok_test_123",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_1",
      APIFY_DEFAULT_DATASET_ID: "ds_1",
      APIFY_ACTOR_RUN_ID: "run_1",
    },
    async (url, init) => {
      seen.push({ url, init });
      if (url.endsWith("/INPUT")) return makeJsonResponse(200, { packages: ["npm:express"] });
      if (url.endsWith("/charge")) return makeJsonResponse(200, { data: { chargedCount: 1, eventChargeLimitReached: false } });
      return makeJsonResponse(201, {});
    },
  );

  assert.equal(client.isCloud, true);
  const input = await client.getInput();
  assert.deepEqual(input, { packages: ["npm:express"] });
  await client.pushData({ id: "npm:express" });
  const chargeRes = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(chargeRes.chargedEventCount, 1);
  assert.equal(seen[2].init.headers.Authorization, "Bearer tok_test_123");
  assert.ok(typeof seen[2].init.headers["idempotency-key"] === "string" && seen[2].init.headers["idempotency-key"].length > 10);
});
