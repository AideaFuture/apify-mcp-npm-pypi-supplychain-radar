/**
 * Package specifier, package.json, and PEP-508 requirements.txt parsers.
 * Strict validation prevents path traversal or non-registry URL injection.
 */

const NPM_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const PYPI_NAME_RE = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i;

export function normalizePypiName(name) {
  return String(name).trim().toLowerCase().replace(/[-_.]+/g, "-");
}

export function isValidPackageName(ecosystem, name) {
  if (typeof name !== "string" || name.length === 0 || name.length > 214) return false;
  if (name.includes("..") || name.includes("\\") || name.includes("?") || name.includes("#") || /\s/.test(name)) {
    return false;
  }
  if (ecosystem === "npm") return NPM_NAME_RE.test(name);
  if (ecosystem === "pypi") return PYPI_NAME_RE.test(name);
  return false;
}

/**
 * Split an npm package spec with optional version (handles scoped `@scope/pkg@^1.2.3`).
 */
function splitNpmNameAndVersion(spec) {
  const trimmed = spec.trim();
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    if (slashIdx === -1) return { name: trimmed, constraint: null };
    const atAfterScope = trimmed.indexOf("@", slashIdx + 1);
    if (atAfterScope === -1) return { name: trimmed, constraint: null };
    return {
      name: trimmed.slice(0, atAfterScope),
      constraint: trimmed.slice(atAfterScope + 1).trim() || null,
    };
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx === -1) return { name: trimmed, constraint: null };
  return {
    name: trimmed.slice(0, atIdx),
    constraint: trimmed.slice(atIdx + 1).trim() || null,
  };
}

/**
 * Parse a single PEP-508 requirement string (without leading `pypi:` prefix).
 */
export function parsePep508Requirement(rawLine) {
  let line = String(rawLine ?? "").trim();
  if (!line) return { skip: true, reason: "empty" };

  // Strip inline comments only outside quotes (simple state machine).
  let inQuote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if ((ch === '"' || ch === "'") && line[i - 1] !== "\\") {
      inQuote = inQuote === ch ? null : inQuote === null ? ch : inQuote;
    } else if (ch === "#" && inQuote === null && (i === 0 || /\s/.test(line[i - 1]))) {
      line = line.slice(0, i).trim();
      break;
    }
  }
  if (!line) return { skip: true, reason: "comment" };

  // Skip pip CLI flags/options and direct VCS/archive lines.
  if (line.startsWith("-")) return { skip: true, reason: "pip_option", raw: line };
  if (/^(?:git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:\/\/)/i.test(line)) {
    return { skip: true, reason: "direct_url", raw: line };
  }

  // Strip trailing --hash=... tokens.
  line = line.replace(/\s+--hash=\S+/g, "").trim();

  // Separate PEP-508 environment marker `; ...`.
  let marker = null;
  const semiIdx = line.indexOf(";");
  if (semiIdx !== -1) {
    marker = line.slice(semiIdx + 1).trim() || null;
    line = line.slice(0, semiIdx).trim();
  }

  // Skip direct URL reference `pkg @ https://...`.
  if (/\s+@\s+/.test(line)) {
    return { skip: true, reason: "direct_url_ref", raw: rawLine };
  }

  const match = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$/);
  if (!match) {
    return { error: `Invalid PEP-508 requirement: ${rawLine}` };
  }

  const rawName = match[1];
  const name = normalizePypiName(rawName);
  if (!isValidPackageName("pypi", name)) {
    return { error: `Invalid PyPI package name: ${rawName}` };
  }

  const extras = match[2]
    ? match[2].split(",").map((e) => e.trim()).filter(Boolean)
    : [];

  let constraint = match[3]?.trim() || null;
  if (constraint && constraint.startsWith("(") && constraint.endsWith(")")) {
    constraint = constraint.slice(1, -1).trim() || null;
  }

  return {
    skip: false,
    ecosystem: "pypi",
    name,
    rawName,
    extras,
    constraint,
    marker,
    source: "requirements.txt",
  };
}

/**
 * Parse a single package spec such as:
 * - "npm:express@4.18.2"
 * - "npm:@types/node@^20.0.0"
 * - "pypi:requests==2.31.0"
 * - "pypi:Flask[async]>=2.0,<3.0"
 * - "lodash@4.17.21"
 */
export function parsePackageSpec(raw, defaultEcosystem = "npm") {
  const input = String(raw ?? "").trim();
  if (!input) return { error: "Empty package specifier" };

  let ecosystem = defaultEcosystem;
  let body = input;

  const prefixMatch = input.match(/^(npm|pypi|py|python|node|js):(.+)$/i);
  if (prefixMatch) {
    const p = prefixMatch[1].toLowerCase();
    ecosystem = p === "pypi" || p === "py" || p === "python" ? "pypi" : "npm";
    body = prefixMatch[2].trim();
  } else if (body.startsWith("@")) {
    ecosystem = "npm";
  }

  if (ecosystem === "pypi") {
    const parsed = parsePep508Requirement(body);
    if (parsed.error) return parsed;
    if (parsed.skip) return { error: `Unsupported PyPI specifier: ${input}` };
    return { ...parsed, source: "packages" };
  }

  const { name: rawName, constraint } = splitNpmNameAndVersion(body);
  const name = rawName.toLowerCase();
  if (!isValidPackageName("npm", name)) {
    return { error: `Invalid npm package name: ${rawName}` };
  }

  return {
    ecosystem: "npm",
    name,
    rawName,
    extras: [],
    constraint,
    marker: null,
    source: "packages",
  };
}

const SKIP_NPM_PROTOCOLS = /^(?:file:|link:|portal:|workspace:|git\+|git:\/\/|https?:\/\/|github:|bitbucket:|gitlab:)/i;

/**
 * Parse a raw package.json text string into normalized npm package specs + warnings.
 */
export function parsePackageJson(rawText, { includeDevDependencies = true, includeOptionalDependencies = true } = {}) {
  const specs = [];
  const warnings = [];
  if (!rawText || !String(rawText).trim()) return { specs, warnings };

  let parsed;
  try {
    parsed = JSON.parse(String(rawText));
  } catch (err) {
    return { specs: [], warnings: [`Invalid package.json JSON: ${err.message}`] };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { specs: [], warnings: ["package.json root must be a JSON object"] };
  }

  const sections = [["dependencies", parsed.dependencies]];
  if (includeDevDependencies) sections.push(["devDependencies", parsed.devDependencies]);
  if (includeOptionalDependencies) sections.push(["optionalDependencies", parsed.optionalDependencies]);

  for (const [sectionName, deps] of sections) {
    if (!deps || typeof deps !== "object" || Array.isArray(deps)) continue;
    for (const [rawName, rawRange] of Object.entries(deps)) {
      const range = String(rawRange ?? "").trim();
      const name = rawName.trim().toLowerCase();
      if (SKIP_NPM_PROTOCOLS.test(range)) {
        warnings.push(`Skipped non-registry ${sectionName} entry '${rawName}': '${range}'`);
        continue;
      }
      if (/^npm:/i.test(range)) {
        // Parse npm alias e.g. "npm:real-pkg@^1.0.0"
        const aliasTarget = range.slice(4);
        const { name: targetName, constraint } = splitNpmNameAndVersion(aliasTarget);
        if (!isValidPackageName("npm", targetName.toLowerCase())) {
          warnings.push(`Skipped invalid npm alias '${rawName}': '${range}'`);
          continue;
        }
        specs.push({
          ecosystem: "npm",
          name: targetName.toLowerCase(),
          rawName: targetName,
          extras: [],
          constraint,
          marker: null,
          source: `package.json:${sectionName}`,
          aliasFrom: rawName,
        });
        continue;
      }
      if (!isValidPackageName("npm", name)) {
        warnings.push(`Skipped invalid npm package name '${rawName}' in ${sectionName}`);
        continue;
      }
      specs.push({
        ecosystem: "npm",
        name,
        rawName,
        extras: [],
        constraint: range || null,
        marker: null,
        source: `package.json:${sectionName}`,
      });
    }
  }

  return { specs, warnings };
}

/**
 * Parse a raw PEP-508 requirements.txt file (handles line continuations, comments, extras, markers).
 */
export function parseRequirementsTxt(rawText) {
  const specs = [];
  const warnings = [];
  if (!rawText || !String(rawText).trim()) return { specs, warnings };

  // Join backslash line continuations.
  const unfolded = String(rawText).replace(/\\\r?\n/g, " ");
  const lines = unfolded.split(/\r?\n/);

  for (const rawLine of lines) {
    const res = parsePep508Requirement(rawLine);
    if (res.error) {
      warnings.push(res.error);
    } else if (res.skip) {
      if (res.reason === "direct_url" || res.reason === "direct_url_ref") {
        warnings.push(`Skipped direct URL requirement: '${res.raw.trim()}'`);
      }
    } else {
      specs.push(res);
    }
  }

  return { specs, warnings };
}

/**
 * Deduplicate specs by (ecosystem, name), preferring entries that carry a version constraint.
 */
export function deduplicatePackages(specs) {
  const map = new Map();
  for (const spec of specs) {
    const key = `${spec.ecosystem}:${spec.name}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, spec);
    } else if (!existing.constraint && spec.constraint) {
      map.set(key, spec);
    }
  }
  return Array.from(map.values());
}

/**
 * Combine packages[], packageJson, and requirementsTxt into a deduplicated capped list.
 */
export function collectAuditTargets(input = {}) {
  const maxPackages = Math.max(1, Math.min(200, Number(input.maxPackages) || 100));
  const includeDevDependencies = input.includeDevDependencies !== false;
  const collected = [];
  const warnings = [];

  if (Array.isArray(input.packages)) {
    for (const raw of input.packages) {
      const parsed = parsePackageSpec(raw);
      if (parsed.error) warnings.push(parsed.error);
      else collected.push(parsed);
    }
  }

  if (input.packageJson) {
    const res = parsePackageJson(input.packageJson, { includeDevDependencies });
    collected.push(...res.specs);
    warnings.push(...res.warnings);
  }

  if (input.requirementsTxt) {
    const res = parseRequirementsTxt(input.requirementsTxt);
    collected.push(...res.specs);
    warnings.push(...res.warnings);
  }

  const deduped = deduplicatePackages(collected);
  if (deduped.length > maxPackages) {
    warnings.push(`Truncated package list from ${deduped.length} to maxPackages=${maxPackages}`);
  }

  return {
    targets: deduped.slice(0, maxPackages),
    warnings,
    totalDiscovered: deduped.length,
  };
}
