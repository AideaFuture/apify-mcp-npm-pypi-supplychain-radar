# MCP npm & PyPI Supply-Chain Health, Typosquatting & License Radar

**Zero-browser, zero-dependency Apify Actor & MCP tool** built for DevSecOps teams, security pipelines, and autonomous AI coding agents (Cursor, Claude Code, Copilot Workspace).

Audit npm and PyPI dependencies from an explicit package list, raw `package.json`, or PEP-508 `requirements.txt` in sub-second HTTP calls directly against the official public registries (`registry.npmjs.org` and `pypi.org`)—returning compact, LLM-ready JSON digests with **health score (0–100)**, **typosquatting alerts**, **SPDX license compliance**, **staleness & bus-factor checks**, and **actionable upgrade commands**.

## Why Zero-Browser?
- **Near-zero compute cost**: Pure Node.js 20+ ESM (`node:22-alpine`), zero external npm dependencies, no Chromium.
- **Hardcoded registry allowlist**: Fetches only `https://registry.npmjs.org` and `https://pypi.org` (strict package name validation, zero SSRF surface).
- **Honest Pay-Per-Event pricing**: `$0.001` run start + `$0.01` per completed package audit. Network timeouts and HTTP 5xx errors are never charged.

## Core Capabilities
1. **Multi-format dependency ingestion**:
   - Explicit specs: `npm:express@4.18.2`, `npm:@types/node@^20.0.0`, `pypi:requests==2.31.0`, `pypi:Flask[async]>=2.0,<3.0`.
   - Raw `package.json` (`dependencies`, optional `devDependencies`, `optionalDependencies`, `npm:` aliases; safely skips `file:`, `workspace:`, `git+`).
   - Raw PEP-508 `requirements.txt` (backslash continuations, inline `#` comments, extras, environment markers, PEP-503 normalization, `--hash` stripping).
2. **Maintenance, Deprecation & Yanked Detection**:
   - Flags npm `deprecated` packages/versions and PyPI `Development Status :: 7 - Inactive`.
   - Flags PyPI **yanked** pinned versions and selects the latest non-yanked stable release.
   - Detects stale releases against configurable `staleDaysThreshold` (default `365` days) and single-maintainer bus-factor risk.
3. **Typosquatting & Slopsquatting Radar**:
   - Curated Top-100 npm and Top-100 PyPI benchmark lists.
   - Exact **Damerau-Levenshtein** (adjacent transposition) distance, delimiter confusion (`lo-dash` vs `lodash`), homoglyph folding (`l0dash`, `rn→m`, `vv→w`), and suspicious prefix/suffix wrapping (`express-official`, `py-requests`).
   - Non-existent (`404`) packages are flagged `PACKAGE_NOT_FOUND` (`critical`) to catch hallucinated / slopsquatted AI-suggested imports.
4. **SPDX & PyPI Classifier License Compliance**:
   - Distinguishes `permissive`, `public-domain`, `dual-permissive-copyleft`, `weak-copyleft`, `strong-copyleft`, `source-available`, `proprietary`, and `unknown`.
   - Handles compound `OR`/`AND` SPDX expressions and flags GPL/AGPL/SSPL conflicts when `commercialMode: true`.
5. **Semver & PEP-440 Upgrade Lag**:
   - Classifies lag (`up-to-date`, `patch`, `minor`, `major`, `unpinned`, `prerelease-ahead`) and generates ready-to-run `npm install` / `pip install` commands.

## Input Example
```json
{
  "packages": ["npm:express@4.18.2", "pypi:requests==2.31.0"],
  "packageJson": "{\"dependencies\":{\"lodash\":\"^4.17.20\"}}",
  "requirementsTxt": "Flask[async]>=2.0,<3.0; python_version >= \"3.8\"\n",
  "includeDevDependencies": true,
  "commercialMode": true,
  "staleDaysThreshold": 365,
  "concurrency": 6
}
```

## Output Digest Example
```json
{
  "id": "npm:express",
  "ecosystem": "npm",
  "name": "express",
  "status": "ok",
  "requestedConstraint": "4.18.2",
  "latestStable": "4.21.2",
  "healthScore": 95,
  "grade": "A",
  "riskLevel": "low",
  "deprecated": false,
  "yankedVersionRequested": false,
  "maintainerCount": 5,
  "daysSinceLastRelease": 42,
  "typosquat": { "suspicious": false, "riskLevel": "none", "closestTarget": "express", "distance": 0, "reasons": [] },
  "license": { "raw": "MIT", "category": "permissive", "commercialConflict": false, "reviewRequired": false },
  "upgrade": { "lag": "minor", "current": "4.18.2", "exact": true, "latest": "4.21.2", "command": "npm install express@4.21.2" },
  "issues": [{ "code": "MINOR_UPGRADE_LAG", "severity": "low", "message": "Version 4.18.2 is behind latest minor release 4.21.2." }],
  "recommendations": ["Upgrade minor release: `npm install express@4.21.2`"],
  "tokenOptimizedMarkdown": "**npm:express** (4.18.2 → 4.21.2) | Score: **95/100 (A)** | Risk: **low** | License: `MIT` | Maintainers: 5 | Stale: 42d | Issues: MINOR_UPGRADE_LAG"
}
```

## Local CLI & Testing
```bash
npm run check
npm test
npm run local
```

## MCP Tool Manifest
See [`mcp-manifest.json`](./mcp-manifest.json) for the `audit_supply_chain` tool definition and Pay-Per-Event pricing.

## License
MIT — Copyright (c) 2026 AideaFuture
