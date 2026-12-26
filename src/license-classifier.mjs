/**
 * SPDX & PyPI classifier license compliance analyzer.
 */

const PERMISSIVE_PATTERNS = [
  /^MIT(?:-0)?$/i,
  /^Apache[- ]?2(?:\.0)?$/i,
  /^BSD(?:[- ]?[23][- ]?Clause(?:[- ]?(?:Clear|No-Nuclear-Warranty|Attribution))?)?$/i,
  /^ISC$/i,
  /^Zlib$/i,
  /^BlueOak-1\.0\.0$/i,
  /^0BSD$/i,
  /^BSL-1\.0$/i,
  /^Python-2\.0(?:\.1)?$/i,
  /^PSF(?:[- ]?2(?:\.0)?)?$/i,
  /^Artistic-2\.0$/i,
  /^PostgreSQL$/i,
  /^WTFPL$/i,
  /^Unlicense$/i,
  /^CC0[- ]?1\.0$/i,
  /^CC-BY(?:-\d\.\d)?$/i,
];

const PUBLIC_DOMAIN_PATTERNS = [/^Unlicense$/i, /^CC0[- ]?1\.0$/i, /^Public\s+Domain$/i];

const WEAK_COPYLEFT_PATTERNS = [
  /^LGPL(?:[- ]?(?:2\.0|2\.1|3\.0)(?:[- ]?(?:only|or-later|\+))?)?$/i,
  /^MPL[- ]?2\.0$/i,
  /^EPL[- ]?(?:1\.0|2\.0)$/i,
  /^CDDL[- ]?1\.0$/i,
  /^CPL[- ]?1\.0$/i,
  /^CECILL-C$/i,
];

const STRONG_COPYLEFT_PATTERNS = [
  /^(?:A)?GPL(?:[- ]?(?:1\.0|2\.0|3\.0)(?:[- ]?(?:only|or-later|\+))?)?$/i,
  /^SSPL(?:[- ]?1\.0)?$/i,
  /^EUPL[- ]?1\.\d$/i,
  /^CPAL[- ]?1\.0$/i,
  /^OSL[- ]?3\.0$/i,
];

const SOURCE_AVAILABLE_PATTERNS = [/^BSL-1\.1$/i, /^BUSL-1\.1$/i, /^Elastic-2\.0$/i, /^PolyForm-/i];
const PROPRIETARY_PATTERNS = [/^SEE LICENSE IN /i, /^UNLICENSED$/i, /^Proprietary$/i, /^Commercial$/i];

function classifySingleToken(token) {
  const t = String(token ?? "")
    .trim()
    .replace(/^\(+|\)+$/g, "")
    .replace(/\s+License$/i, "")
    .replace(/^The\s+/i, "")
    .trim();

  if (!t) return "unknown";
  if (PUBLIC_DOMAIN_PATTERNS.some((re) => re.test(t))) return "public-domain";
  if (STRONG_COPYLEFT_PATTERNS.some((re) => re.test(t))) return "strong-copyleft";
  if (WEAK_COPYLEFT_PATTERNS.some((re) => re.test(t))) return "weak-copyleft";
  if (SOURCE_AVAILABLE_PATTERNS.some((re) => re.test(t))) return "source-available";
  if (PROPRIETARY_PATTERNS.some((re) => re.test(t))) return "proprietary";
  if (PERMISSIVE_PATTERNS.some((re) => re.test(t))) return "permissive";

  // Fuzzy keyword fallbacks for free-text PyPI license strings.
  if (/\b(?:AGPL|SSPL)\b/i.test(t)) return "strong-copyleft";
  if (/\bGPL\b/i.test(t) && !/\bLGPL\b/i.test(t)) return "strong-copyleft";
  if (/\b(?:LGPL|MPL|EPL)\b/i.test(t)) return "weak-copyleft";
  if (/\bMIT\b/i.test(t)) return "permissive";
  if (/\bApache(?:\s+Software)?(?:\s+2(?:\.0)?)?\b/i.test(t)) return "permissive";
  if (/\bBSD\b/i.test(t)) return "permissive";
  if (/\bISC\b/i.test(t)) return "permissive";
  if (/\bPSF\b|Python Software Foundation/i.test(t)) return "permissive";

  return "unknown";
}

/**
 * Extract SPDX-like license hint from PyPI trove classifiers.
 */
export function extractLicenseFromClassifiers(classifiers) {
  if (!Array.isArray(classifiers)) return null;
  const found = [];
  for (const c of classifiers) {
    if (typeof c !== "string") continue;
    if (c.startsWith("License ::")) {
      const parts = c.split("::").map((p) => p.trim());
      const leaf = parts[parts.length - 1];
      if (leaf && !/^OSI Approved$/i.test(leaf)) found.push(leaf);
    }
  }
  return found.length > 0 ? found.join(" OR ") : null;
}

/**
 * Normalize npm `license` / legacy `licenses` field into a string.
 */
export function extractNpmLicense(pkgVersionMeta, pkgRootMeta) {
  const candidate = pkgVersionMeta?.license ?? pkgRootMeta?.license;
  if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
  if (candidate && typeof candidate === "object" && typeof candidate.type === "string") {
    return candidate.type.trim();
  }
  const list = pkgVersionMeta?.licenses ?? pkgRootMeta?.licenses;
  if (Array.isArray(list) && list.length > 0) {
    const types = list.map((item) => (typeof item === "string" ? item : item?.type)).filter(Boolean);
    if (types.length > 0) return types.join(" OR ");
  }
  return null;
}

/**
 * Classify a license string/SPDX expression and evaluate commercial closed-source compliance.
 */
export function classifyLicense(rawLicense, { commercialMode = true, classifiers = [] } = {}) {
  let raw = typeof rawLicense === "string" ? rawLicense.trim() : "";

  // PyPI authors sometimes paste the entire license body into info.license; prefer trove classifiers.
  if (!raw || raw.length > 100 || raw.includes("\n")) {
    const fromClassifiers = extractLicenseFromClassifiers(classifiers);
    if (fromClassifiers) raw = fromClassifiers;
  }

  if (!raw) {
    return {
      raw: null,
      category: "unknown",
      commercialConflict: false,
      reviewRequired: true,
    };
  }

  const normalizedExpr = raw.replace(/\s+/g, " ").trim();

  // Check compound SPDX expressions (`OR` means licensee may choose any branch; `AND` requires all).
  let category;
  if (/\s+OR\s+/i.test(normalizedExpr) && !/\s+AND\s+/i.test(normalizedExpr)) {
    const branches = normalizedExpr.split(/\s+OR\s+/i).map(classifySingleToken);
    const hasPermissive = branches.some((b) => b === "permissive" || b === "public-domain");
    const hasCopyleft = branches.some((b) => b === "strong-copyleft" || b === "weak-copyleft");
    if (hasPermissive && hasCopyleft) category = "dual-permissive-copyleft";
    else if (hasPermissive) category = "permissive";
    else if (branches.includes("weak-copyleft")) category = "weak-copyleft";
    else if (branches.includes("source-available")) category = "source-available";
    else if (branches.includes("strong-copyleft")) category = "strong-copyleft";
    else if (branches.includes("proprietary")) category = "proprietary";
    else category = "unknown";
  } else if (/\s+AND\s+/i.test(normalizedExpr)) {
    // For AND conjunctions, the most restrictive clause dominates.
    const parts = normalizedExpr.split(/\s+AND\s+/i).map((part) => {
      if (/\s+OR\s+/i.test(part)) {
        return classifyLicense(part, { commercialMode }).category;
      }
      return classifySingleToken(part);
    });
    if (parts.includes("strong-copyleft")) category = "strong-copyleft";
    else if (parts.includes("proprietary")) category = "proprietary";
    else if (parts.includes("source-available")) category = "source-available";
    else if (parts.includes("weak-copyleft")) category = "weak-copyleft";
    else if (parts.includes("unknown")) category = "unknown";
    else if (parts.every((p) => p === "public-domain")) category = "public-domain";
    else category = "permissive";
  } else {
    category = classifySingleToken(normalizedExpr);
  }

  const commercialConflict = Boolean(
    commercialMode && (category === "strong-copyleft" || category === "source-available"),
  );
  const reviewRequired =
    category === "weak-copyleft" ||
    category === "strong-copyleft" ||
    category === "source-available" ||
    category === "proprietary" ||
    category === "unknown";

  return {
    raw: normalizedExpr.slice(0, 120),
    category,
    commercialConflict,
    reviewRequired,
  };
}
