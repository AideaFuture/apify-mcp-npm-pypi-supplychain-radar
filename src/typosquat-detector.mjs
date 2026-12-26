/**
 * Typosquatting & slopsquatting similarity detector using Top-100 npm/PyPI benchmarks,
 * exact Damerau-Levenshtein distance, delimiter confusion, and homoglyph folding.
 */

export const TOP_NPM_PACKAGES = Object.freeze([
  "lodash", "chalk", "react", "react-dom", "express", "commander", "debug", "axios",
  "tslib", "moment", "dayjs", "uuid", "dotenv", "semver", "fs-extra", "glob",
  "minimist", "yargs", "inquirer", "typescript", "eslint", "prettier", "webpack",
  "vite", "rollup", "esbuild", "babel-core", "jest", "vitest", "mocha", "chai",
  "supertest", "next", "vue", "angular", "svelte", "tailwindcss", "postcss",
  "autoprefixer", "redux", "zustand", "zod", "yup", "joi", "ajv", "prisma",
  "mongoose", "sequelize", "pg", "mysql2", "redis", "ioredis", "graphql",
  "apollo-server", "fastify", "koa", "hono", "cors", "helmet", "morgan",
  "winston", "pino", "bcrypt", "bcryptjs", "jsonwebtoken", "passport", "multer",
  "sharp", "canvas", "puppeteer", "playwright", "cheerio", "jsdom", "ws",
  "socket.io", "ethers", "viem", "web3", "openai", "stripe", "nodemailer",
  "rxjs", "ramda", "underscore", "bluebird", "async", "got", "node-fetch",
  "undici", "cross-env", "rimraf", "mkdirp", "chokidar", "nodemon", "ora",
  "execa", "form-data", "qs", "body-parser", "cookie-parser", "clsx", "date-fns",
]);

export const TOP_PYPI_PACKAGES = Object.freeze([
  "requests", "numpy", "pandas", "urllib3", "boto3", "botocore", "certifi",
  "charset-normalizer", "idna", "setuptools", "wheel", "pip", "six", "python-dateutil",
  "pyyaml", "packaging", "typing-extensions", "cryptography", "cffi", "pycparser",
  "attrs", "jsonschema", "click", "flask", "django", "fastapi", "uvicorn",
  "starlette", "pydantic", "sqlalchemy", "alembic", "psycopg2", "psycopg2-binary",
  "pymysql", "redis", "celery", "pytest", "coverage", "mypy", "ruff", "black",
  "flake8", "isort", "tox", "virtualenv", "poetry", "scipy", "scikit-learn",
  "matplotlib", "seaborn", "pillow", "opencv-python", "torch", "torchvision",
  "tensorflow", "keras", "transformers", "datasets", "huggingface-hub", "openai",
  "anthropic", "langchain", "httpx", "aiohttp", "websockets", "grpcio", "protobuf",
  "jinja2", "markupsafe", "werkzeug", "itsdangerous", "beautifulsoup4", "lxml",
  "scrapy", "selenium", "playwright", "tqdm", "colorama", "rich", "typer",
  "loguru", "python-dotenv", "pyjwt", "passlib", "bcrypt", "paramiko", "psutil",
  "regex", "networkx", "sympy", "jupyter", "ipython", "stripe", "twilio",
  "boto", "s3transfer", "jmespath", "pytz", "tzdata", "filelock", "tenacity", "orjson",
]);

const CONFUSABLE_SUFFIX_PREFIX_RE = /^(?:node-|js-|py-|python-|official-|real-|the-)|(?:-js|-py|-node|-python|-lib|-pkg|-official|-new|-v2|-v3|2|3)$/;

/**
 * Optimal string alignment (Damerau-Levenshtein) distance with adjacent transposition cost = 1.
 */
export function damerauLevenshtein(a, b) {
  const s = String(a);
  const t = String(b);
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

function foldHomoglyphs(name) {
  return String(name)
    .toLowerCase()
    .replace(/vv/g, "w")
    .replace(/rn/g, "m")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s");
}

function stripDelimiters(name) {
  return String(name).toLowerCase().replace(/[-_.]+/g, "");
}

function normalizeForLookup(ecosystem, name) {
  const lower = String(name ?? "").trim().toLowerCase();
  if (ecosystem === "pypi") return lower.replace(/[-_.]+/g, "-");
  return lower;
}

/**
 * Evaluate a package name against the curated Top-100 popular benchmark list.
 */
export function detectTyposquat(ecosystem, rawName) {
  const name = normalizeForLookup(ecosystem, rawName);
  const topList = ecosystem === "pypi" ? TOP_PYPI_PACKAGES : TOP_NPM_PACKAGES;
  const topSet = new Set(topList);

  // Scoped npm packages: check scope spoof like `@express/express` separately from unscoped name.
  if (ecosystem === "npm" && name.startsWith("@")) {
    const [scopeRaw, pkgPart] = name.split("/");
    const scope = scopeRaw.slice(1);
    if (pkgPart && scope === pkgPart && topSet.has(pkgPart)) {
      return {
        suspicious: true,
        riskLevel: "medium",
        closestTarget: pkgPart,
        distance: 0,
        reasons: [`Scoped name '${name}' mirrors unscoped top package '${pkgPart}'`],
      };
    }
    return {
      suspicious: false,
      riskLevel: "none",
      closestTarget: null,
      distance: null,
      reasons: [],
    };
  }

  // Exact match with a canonical top package is never flagged.
  if (topSet.has(name)) {
    return {
      suspicious: false,
      riskLevel: "none",
      closestTarget: name,
      distance: 0,
      reasons: [],
    };
  }

  const nameNoDelim = stripDelimiters(name);
  const nameFolded = foldHomoglyphs(nameNoDelim);
  const strippedAffix = name.replace(CONFUSABLE_SUFFIX_PREFIX_RE, "");

  let bestTarget = null;
  let bestDist = Infinity;
  let riskLevel = "none";
  const reasons = [];

  for (const target of topList) {
    const targetNoDelim = stripDelimiters(target);
    const targetFolded = foldHomoglyphs(targetNoDelim);

    // 1. Delimiter confusion (npm only; PyPI PEP-503 treats -/_/./ as identical).
    if (ecosystem === "npm" && targetNoDelim === nameNoDelim && target !== name) {
      return {
        suspicious: true,
        riskLevel: "high",
        closestTarget: target,
        distance: damerauLevenshtein(name, target),
        reasons: [`Delimiter-confused variant of popular package '${target}'`],
      };
    }

    // 2. Homoglyph / visual lookalike folding (e.g. `l0dash` -> `lodash`, `reqvv` -> `reqw`).
    if (targetFolded === nameFolded && targetNoDelim !== nameNoDelim && target.length >= 4) {
      return {
        suspicious: true,
        riskLevel: "high",
        closestTarget: target,
        distance: damerauLevenshtein(name, target),
        reasons: [`Visual homoglyph/lookalike match for popular package '${target}'`],
      };
    }

    // 3. Misleading prefix/suffix wrapping a popular package (e.g. `express-official`, `py-requests`).
    if (
      strippedAffix !== name &&
      strippedAffix === target &&
      target.length >= 4 &&
      !topSet.has(name)
    ) {
      if (riskLevel === "none") {
        bestTarget = target;
        bestDist = damerauLevenshtein(name, target);
        riskLevel = "medium";
        reasons.push(`Prefix/suffix variant wrapping popular package '${target}'`);
      }
      continue;
    }

    // 4. Damerau-Levenshtein edit distance check.
    const dist = damerauLevenshtein(name, target);
    if (dist < bestDist) {
      bestDist = dist;
      bestTarget = target;
    }
  }

  if (riskLevel === "none" && bestTarget) {
    if (bestDist === 1 && bestTarget.length >= 4) {
      riskLevel = "high";
      reasons.push(`Damerau-Levenshtein distance 1 from popular package '${bestTarget}'`);
    } else if (bestDist === 2 && bestTarget.length >= 7) {
      riskLevel = "medium";
      reasons.push(`Damerau-Levenshtein distance 2 from popular package '${bestTarget}'`);
    }
  }

  return {
    suspicious: riskLevel !== "none",
    riskLevel,
    closestTarget: riskLevel !== "none" ? bestTarget : null,
    distance: riskLevel !== "none" ? bestDist : null,
    reasons,
  };
}
