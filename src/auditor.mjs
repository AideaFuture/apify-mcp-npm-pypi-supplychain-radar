/**
 * Core supply-chain auditor combining registry metadata, maintenance/staleness signals,
 * typosquatting similarity, SPDX license compliance, and Semver/PEP-440 upgrade lag.
 */

import { classifyLicense, extractNpmLicense } from "./license-classifier.mjs";
import { detectTyposquat } from "./typosquat-detector.mjs";
import { analyzeUpgradeLag, extractAnchorVersion, parseVersion, selectLatestStable } from "./version-analyzer.mjs";
import { fetchPackageMetadata } from "./registry-client.mjs";

const MS_PER_DAY = 86_400_000;

function daysBetween(isoDate, nowMs) {
  if (!isoDate) return null;
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return null;
  return Math.max(0, Math.floor((nowMs - ts) / MS_PER_DAY));
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function extractNpmMaintainerCount(rootMeta, versionMeta) {
  const seen = new Set();
  const sources = [rootMeta?.maintainers, versionMeta?.maintainers];
  for (const list of sources) {
    if (!Array.isArray(list)) continue;
    for (const m of list) {
      const key = (m?.email || m?.name || "").trim().toLowerCase();
      if (key) seen.add(key);
    }
    if (seen.size > 0) break;
  }
  return seen.size;
}

function extractPypiMaintainerCount(info) {
  const seen = new Set();
  const fields = [info?.maintainer_email, info?.author_email, info?.maintainer, info?.author];
  for (const f of fields) {
    if (typeof f !== "string" || !f.trim()) continue;
    for (const part of f.split(/[,;]/)) {
      const cleaned = part.trim().toLowerCase();
      if (cleaned) seen.add(cleaned);
    }
    if (seen.size > 0) break;
  }
  return seen.size;
}

function buildMarkdownSummary(record) {
  const issueTags = record.issues.length > 0 ? record.issues.map((i) => i.code).join(", ") : "none";
  const lic = record.license?.raw || record.license?.category || "unknown";
  return (
    `**${record.id}** (${record.requestedConstraint || "unpinned"} → ${record.latestStable || "N/A"}) | ` +
    `Score: **${record.healthScore}/100 (${record.grade})** | Risk: **${record.riskLevel}** | ` +
    `License: \`${lic}\` | Maintainers: ${record.maintainerCount ?? "?"} | ` +
    `Stale: ${record.daysSinceLastRelease ?? "?"}d | Issues: ${issueTags}`
  );
}

/**
 * Evaluate normalized npm/PyPI registry metadata into a compact supply-chain audit digest.
 */
export function evaluatePackageMetadata(spec, fetchResult, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const staleDaysThreshold = Math.max(90, Math.min(3650, Number(options.staleDaysThreshold) || 365));
  const commercialMode = options.commercialMode !== false;
  const includeMarkdownSummary = options.includeMarkdownSummary !== false;

  const id = `${spec.ecosystem}:${spec.name}`;
  const typosquat = detectTyposquat(spec.ecosystem, spec.name);
  const issues = [];
  const recommendations = [];

  if (fetchResult.status === "not_found") {
    issues.push({
      code: "PACKAGE_NOT_FOUND",
      severity: "critical",
      message: `Package '${id}' was not found on the official ${spec.ecosystem} registry (possible removal, typo, or LLM-hallucinated/slopsquatted package).`,
    });
    if (typosquat.suspicious) {
      issues.push({
        code: "TYPOSQUAT_SUSPECT",
        severity: "high",
        message: typosquat.reasons[0],
      });
      recommendations.push(`Verify whether you intended '${spec.ecosystem}:${typosquat.closestTarget}' instead of '${id}'.`);
    } else {
      recommendations.push(`Do NOT install '${id}' blindly; verify exact package name and source repository.`);
    }

    const record = {
      id,
      ecosystem: spec.ecosystem,
      name: spec.name,
      status: "not_found",
      source: spec.source || "packages",
      requestedConstraint: spec.constraint || null,
      latestStable: null,
      healthScore: 0,
      grade: "F",
      riskLevel: "critical",
      deprecated: false,
      deprecationMessage: null,
      yankedVersionRequested: false,
      maintainerCount: 0,
      daysSinceLastRelease: null,
      lastReleaseAt: null,
      typosquat,
      license: { raw: null, category: "unknown", commercialConflict: false, reviewRequired: true },
      upgrade: { lag: "unknown", current: extractAnchorVersion(spec.constraint).version, exact: false, latest: null, command: null },
      issues,
      recommendations,
    };
    if (includeMarkdownSummary) record.tokenOptimizedMarkdown = buildMarkdownSummary(record);
    return record;
  }

  const data = fetchResult.data || {};
  let latestStable = null;
  let lastReleaseAt = null;
  let deprecated = false;
  let deprecationMessage = null;
  let yankedVersionRequested = false;
  let maintainerCount = 0;
  let license;

  const { version: anchorVersion } = extractAnchorVersion(spec.constraint);

  if (spec.ecosystem === "npm") {
    const versionsObj = data.versions && typeof data.versions === "object" ? data.versions : {};
    const distLatest = data["dist-tags"]?.latest || null;
    latestStable =
      (distLatest && !distLatest.includes("-") && versionsObj[distLatest] ? distLatest : null) ||
      selectLatestStable("npm", Object.keys(versionsObj));
    const latestMeta = (latestStable && versionsObj[latestStable]) || (distLatest && versionsObj[distLatest]) || {};
    const requestedMeta = anchorVersion && versionsObj[anchorVersion] ? versionsObj[anchorVersion] : null;

    if (latestMeta.deprecated) {
      deprecated = true;
      deprecationMessage = String(latestMeta.deprecated).slice(0, 200);
    } else if (requestedMeta?.deprecated) {
      deprecated = true;
      deprecationMessage = `Requested version ${anchorVersion}: ${String(requestedMeta.deprecated).slice(0, 180)}`;
    }

    lastReleaseAt = (latestStable && data.time?.[latestStable]) || data.time?.modified || null;
    maintainerCount = extractNpmMaintainerCount(data, latestMeta);
    license = classifyLicense(extractNpmLicense(latestMeta, data), { commercialMode });
  } else {
    const info = data.info && typeof data.info === "object" ? data.info : {};
    const releases = data.releases && typeof data.releases === "object" ? data.releases : {};

    const isYankedRelease = (ver) => {
      const files = releases[ver];
      return Array.isArray(files) && files.length > 0 && files.every((f) => Boolean(f?.yanked));
    };

    const infoVersion = info.version || null;
    const parsedInfoVersion = infoVersion ? parseVersion("pypi", infoVersion) : null;
    latestStable =
      (parsedInfoVersion && !parsedInfoVersion.isPrerelease && !info.yanked && !isYankedRelease(infoVersion)
        ? infoVersion
        : null) || selectLatestStable("pypi", Object.keys(releases), isYankedRelease);

    if (anchorVersion && isYankedRelease(anchorVersion)) {
      yankedVersionRequested = true;
    }

    // PyPI marks deprecation via trove classifier "Development Status :: 7 - Inactive".
    const classifiers = Array.isArray(info.classifiers) ? info.classifiers : [];
    if (classifiers.some((c) => typeof c === "string" && c.includes("7 - Inactive"))) {
      deprecated = true;
      deprecationMessage = "Marked 'Development Status :: 7 - Inactive' on PyPI.";
    }

    const latestFiles = latestStable && Array.isArray(releases[latestStable]) ? releases[latestStable] : [];
    lastReleaseAt = latestFiles
      .map((f) => f?.upload_time_iso_8601)
      .filter(Boolean)
      .sort()
      .pop() || null;

    maintainerCount = extractPypiMaintainerCount(info);
    license = classifyLicense(info.license, { commercialMode, classifiers });
  }

  const daysSinceLastRelease = daysBetween(lastReleaseAt, nowMs);
  const upgrade = analyzeUpgradeLag(spec.ecosystem, spec.name, spec.constraint, latestStable);

  let score = 100;
  let minRisk = "low";
  const elevateRisk = (level) => {
    const order = { low: 0, medium: 1, high: 2, critical: 3 };
    if (order[level] > order[minRisk]) minRisk = level;
  };

  if (deprecated) {
    score -= 35;
    elevateRisk("high");
    issues.push({
      code: "DEPRECATED",
      severity: "high",
      message: deprecationMessage || "Package or requested version is deprecated.",
    });
    recommendations.push(`Migrate off deprecated package '${id}' or follow the maintainer's replacement notice.`);
  }

  if (yankedVersionRequested) {
    score -= 30;
    elevateRisk("high");
    issues.push({
      code: "YANKED_VERSION",
      severity: "high",
      message: `Requested version '${anchorVersion}' is marked yanked on PyPI.`,
    });
    if (upgrade.command) recommendations.push(`Replace yanked version immediately: \`${upgrade.command}\``);
  }

  if (typosquat.suspicious) {
    if (typosquat.riskLevel === "high") {
      score -= 40;
      elevateRisk("high");
    } else {
      score -= 20;
      elevateRisk("medium");
    }
    issues.push({
      code: "TYPOSQUAT_SUSPECT",
      severity: typosquat.riskLevel,
      message: typosquat.reasons[0],
    });
    recommendations.push(`Confirm '${id}' is legitimate and not a typosquat of '${spec.ecosystem}:${typosquat.closestTarget}'.`);
  }

  if (license.commercialConflict) {
    score -= 25;
    elevateRisk("high");
    issues.push({
      code: "LICENSE_COMMERCIAL_CONFLICT",
      severity: "high",
      message: `License '${license.raw}' (${license.category}) conflicts with commercial closed-source distribution.`,
    });
    recommendations.push(`Seek legal review or replace '${id}' with a permissively licensed alternative (MIT/Apache-2.0/BSD).`);
  } else if (license.category === "weak-copyleft") {
    score -= 5;
    issues.push({
      code: "LICENSE_WEAK_COPYLEFT",
      severity: "low",
      message: `License '${license.raw}' (${license.category}) requires dynamic linking / modification notice review.`,
    });
  } else if (license.category === "unknown") {
    score -= 10;
    issues.push({
      code: "LICENSE_UNKNOWN",
      severity: "medium",
      message: "No recognizable SPDX license identifier found.",
    });
    recommendations.push(`Manually inspect the repository LICENSE file for '${id}' before shipping.`);
  } else if (license.category === "proprietary") {
    score -= 15;
    elevateRisk("medium");
    issues.push({
      code: "LICENSE_PROPRIETARY",
      severity: "medium",
      message: `Custom or proprietary license detected: '${license.raw}'.`,
    });
  }

  if (daysSinceLastRelease !== null) {
    if (daysSinceLastRelease >= staleDaysThreshold * 2) {
      score -= 20;
      elevateRisk("medium");
      issues.push({
        code: "STALE_CRITICAL",
        severity: "medium",
        message: `No stable release for ${daysSinceLastRelease} days (>= 2x threshold ${staleDaysThreshold}d).`,
      });
      recommendations.push(`Check issue tracker activity for '${id}' and consider actively maintained alternatives.`);
    } else if (daysSinceLastRelease >= staleDaysThreshold) {
      score -= 10;
      elevateRisk("medium");
      issues.push({
        code: "STALE_RELEASE",
        severity: "low",
        message: `No stable release for ${daysSinceLastRelease} days (threshold ${staleDaysThreshold}d).`,
      });
    }
  }

  if (maintainerCount === 0) {
    score -= 15;
    issues.push({
      code: "NO_MAINTAINER_INFO",
      severity: "medium",
      message: "Registry metadata exposes zero identifiable maintainers/authors.",
    });
  } else if (maintainerCount === 1) {
    score -= 10;
    issues.push({
      code: "SINGLE_MAINTAINER",
      severity: "low",
      message: "Bus-factor risk: only 1 maintainer/author listed in registry metadata.",
    });
  }

  if (upgrade.lag === "major") {
    score -= 15;
    elevateRisk("medium");
    issues.push({
      code: "MAJOR_UPGRADE_LAG",
      severity: "medium",
      message: `Pinned version ${upgrade.current} is behind latest major release ${upgrade.latest}.`,
    });
    if (upgrade.command) recommendations.push(`Plan major upgrade after reviewing breaking changes: \`${upgrade.command}\``);
  } else if (upgrade.lag === "minor") {
    score -= 5;
    issues.push({
      code: "MINOR_UPGRADE_LAG",
      severity: "low",
      message: `Version ${upgrade.current} is behind latest minor release ${upgrade.latest}.`,
    });
    if (upgrade.command) recommendations.push(`Upgrade minor release: \`${upgrade.command}\``);
  } else if (upgrade.lag === "patch") {
    score -= 2;
    if (upgrade.command) recommendations.push(`Apply patch update: \`${upgrade.command}\``);
  } else if (upgrade.lag === "unpinned") {
    score -= 3;
    issues.push({
      code: "UNPINNED_VERSION",
      severity: "low",
      message: "No version constraint provided; builds may drift unpredictably.",
    });
    if (upgrade.command) recommendations.push(`Pin explicitly to latest stable: \`${upgrade.command}\``);
  }

  score = Math.max(0, Math.min(100, score));
  const grade = gradeFromScore(score);
  if (score < 35) elevateRisk("critical");
  else if (score < 60) elevateRisk("high");
  else if (score < 80) elevateRisk("medium");

  const record = {
    id,
    ecosystem: spec.ecosystem,
    name: spec.name,
    status: "ok",
    source: spec.source || "packages",
    requestedConstraint: spec.constraint || null,
    latestStable,
    healthScore: score,
    grade,
    riskLevel: minRisk,
    deprecated,
    deprecationMessage,
    yankedVersionRequested,
    maintainerCount,
    daysSinceLastRelease,
    lastReleaseAt,
    typosquat,
    license,
    upgrade,
    issues,
    recommendations,
  };
  if (includeMarkdownSummary) record.tokenOptimizedMarkdown = buildMarkdownSummary(record);
  return record;
}

/**
 * Fetch registry metadata for a single package spec and return its audit digest.
 */
export async function auditPackage(spec, options = {}) {
  const fetchResult = await fetchPackageMetadata(spec.ecosystem, spec.name, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
  });
  return evaluatePackageMetadata(spec, fetchResult, options);
}
