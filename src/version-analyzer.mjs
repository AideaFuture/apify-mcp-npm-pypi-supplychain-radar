/**
 * Semver & PEP-440 version parser, comparison, stable-release selector, and upgrade lag analyzer.
 */

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const PEP440_RE = /^(?:(\d+)!)?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:(a|b|c|rc|alpha|beta|pre|preview)\.?(\d+)?)?(?:\.?post\.?(\d+)?)?(?:\.?dev\.?(\d+)?)?(?:\+[0-9A-Za-z.-]+)?$/i;

export function parseVersion(ecosystem, raw) {
  const s = String(raw ?? "").trim();
  if (!s) return null;

  if (ecosystem === "pypi") {
    const m = s.match(PEP440_RE);
    if (!m) return null;
    const preTag = m[6] ? m[6].toLowerCase() : null;
    const isDev = m[9] !== undefined;
    const isPrerelease = Boolean(preTag || isDev);
    return {
      raw: s,
      epoch: Number(m[1] || 0),
      major: Number(m[2]),
      minor: Number(m[3] || 0),
      patch: Number(m[4] || 0),
      micro: Number(m[5] || 0),
      preTag,
      preNum: m[7] !== undefined ? Number(m[7]) : 0,
      postNum: m[8] !== undefined ? Number(m[8]) : -1,
      devNum: m[9] !== undefined ? Number(m[9]) : -1,
      isPrerelease,
    };
  }

  const m = s.match(SEMVER_RE);
  if (!m) return null;
  return {
    raw: s,
    epoch: 0,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    micro: 0,
    preTag: m[4] || null,
    preNum: 0,
    postNum: -1,
    devNum: -1,
    isPrerelease: Boolean(m[4]),
  };
}

function preRank(tag) {
  if (!tag) return 100;
  if (tag === "a" || tag === "alpha") return 1;
  if (tag === "b" || tag === "beta") return 2;
  if (tag === "c" || tag === "rc" || tag === "pre" || tag === "preview") return 3;
  return 0;
}

export function compareParsedVersions(a, b) {
  if (a.epoch !== b.epoch) return a.epoch - b.epoch;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.micro !== b.micro) return a.micro - b.micro;
  if (a.isPrerelease !== b.isPrerelease) return a.isPrerelease ? -1 : 1;
  if (a.isPrerelease && b.isPrerelease) {
    const rDiff = preRank(a.preTag) - preRank(b.preTag);
    if (rDiff !== 0) return rDiff;
    if (a.preNum !== b.preNum) return a.preNum - b.preNum;
    if (a.devNum !== b.devNum) return a.devNum - b.devNum;
    return String(a.preTag ?? "").localeCompare(String(b.preTag ?? ""));
  }
  return a.postNum - b.postNum;
}

/**
 * Extract the exact or anchor version string from a range/constraint.
 */
export function extractAnchorVersion(constraint) {
  if (!constraint || typeof constraint !== "string") return { version: null, exact: false };
  const trimmed = constraint.trim();
  if (!trimmed || trimmed === "*" || /^latest$/i.test(trimmed)) return { version: null, exact: false };

  // Handle exact pins (`==2.31.0`, `===2.31.0`, `=4.18.2`, `4.18.2`).
  const exactMatch = trimmed.match(/^(?:===|==|=)?\s*(v?\d+(?:\.\d+){0,3}(?:[-a-zA-Z0-9.+!]+)?)$/);
  if (exactMatch) {
    return { version: exactMatch[1].replace(/^v/, ""), exact: true };
  }

  // Handle compound ranges (`>=2.0,<3.0`, `^4.18.2`, `~2.31.0`).
  const clauses = trimmed.split(/[,|\s]+/).filter(Boolean);
  for (const clause of clauses) {
    const m = clause.match(/^(?:\^|~=|~|>=|==|=|<=|>|<)?\s*(v?\d+(?:\.\d+){0,3}(?:[-a-zA-Z0-9.+!]+)?)$/);
    if (m) {
      return {
        version: m[1].replace(/^v/, ""),
        exact: /^(?:==|=)/.test(clause) && clauses.length === 1,
      };
    }
  }
  return { version: null, exact: false };
}

/**
 * Select latest stable (non-prerelease, non-yanked) version from a list of version strings.
 */
export function selectLatestStable(ecosystem, versions, isYankedFn = () => false) {
  let best = null;
  for (const v of versions) {
    if (isYankedFn(v)) continue;
    const parsed = parseVersion(ecosystem, v);
    if (!parsed || parsed.isPrerelease) continue;
    if (!best || compareParsedVersions(parsed, best) > 0) {
      best = parsed;
    }
  }
  return best ? best.raw : null;
}

/**
 * Analyze upgrade lag and produce an actionable upgrade command.
 */
export function analyzeUpgradeLag(ecosystem, name, constraint, latestStable) {
  const upgradeCmd = latestStable
    ? ecosystem === "pypi"
      ? `pip install "${name}==${latestStable}"`
      : `npm install ${name}@${latestStable}`
    : null;

  const { version: current, exact } = extractAnchorVersion(constraint);
  if (!current) {
    return {
      lag: "unpinned",
      current: null,
      exact: false,
      latest: latestStable || null,
      command: upgradeCmd,
    };
  }
  if (!latestStable) {
    return {
      lag: "unknown",
      current,
      exact,
      latest: null,
      command: null,
    };
  }

  const parsedCurrent = parseVersion(ecosystem, current);
  const parsedLatest = parseVersion(ecosystem, latestStable);
  if (!parsedCurrent || !parsedLatest) {
    return {
      lag: "unknown",
      current,
      exact,
      latest: latestStable,
      command: upgradeCmd,
    };
  }

  const cmp = compareParsedVersions(parsedCurrent, parsedLatest);
  if (cmp === 0) {
    return { lag: "up-to-date", current, exact, latest: latestStable, command: null };
  }
  if (cmp > 0) {
    return { lag: "prerelease-ahead", current, exact, latest: latestStable, command: upgradeCmd };
  }

  let lag = "patch";
  if (parsedLatest.epoch > parsedCurrent.epoch || parsedLatest.major > parsedCurrent.major) lag = "major";
  else if (parsedLatest.minor > parsedCurrent.minor) lag = "minor";
  else lag = "patch";

  return { lag, current, exact, latest: latestStable, command: upgradeCmd };
}
