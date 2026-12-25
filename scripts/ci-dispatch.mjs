#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all peer Layer checks/runs are success.
import { execFileSync } from 'node:child_process';

const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  HEAD_SHA,
  GITHUB_SHA,
  EVENT_NAME = '',
  BEFORE_SHA = '',
  FORCE_ALL = 'false',
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  WAIT_RUN_TITLES = '',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
} = process.env;

const SHA_RE = /^[0-9a-f]{40}$/i;
const ZERO_SHA = '0'.repeat(40);
const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const eventName = EVENT_NAME.trim();
const beforeSha = BEFORE_SHA.trim();
const forceAll = FORCE_ALL.trim().toLowerCase() === 'true';
const waitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);

if (!GITHUB_SERVER_URL || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}
if (!SHA_RE.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9._-]+\.yml$/.test(file)) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);

const RUST_CONTEXTS = new Set([
  'CI Rust / rust (push)',
  'CI Fmt / fmt (push)',
  'CI Audit / audit (push)',
]);
const WEB_CONTEXTS = new Set([
  'CI Web / web (push)',
]);

function matchesRustPath(file) {
  return (
    file.startsWith('src/') ||
    file.startsWith('tests/') ||
    file.startsWith('vendor/') ||
    file === 'Cargo.toml' ||
    file === 'Cargo.lock' ||
    file.startsWith('.cargo/') ||
    file.startsWith('.forgejo/workflows/') ||
    file.startsWith('.github/workflows/') ||
    file.startsWith('scripts/') ||
    file.startsWith('Dockerfile')
  );
}

function matchesWebPath(file) {
  return (
    file.startsWith('static/') ||
    file.startsWith('public/') ||
    file.startsWith('frontend/') ||
    file.endsWith('.html') ||
    file.endsWith('.css') ||
    file.endsWith('.js') ||
    file.startsWith('tests_blackbox/') ||
    file.startsWith('.forgejo/workflows/') ||
    file.startsWith('.github/workflows/')
  );
}

function detectScope() {
  if (forceAll) {
    console.log('FORCE_ALL=true; expecting all Layer 1 peers.');
    return { needsRust: true, needsWeb: true };
  }
  if (!beforeSha || beforeSha === ZERO_SHA || !SHA_RE.test(beforeSha)) {
    console.log('BEFORE_SHA missing, all-zeros, or invalid; failing closed to all Layer 1 peers.');
    return { needsRust: true, needsWeb: true };
  }
  try {
    const out = execFileSync('git', ['diff', '--name-only', beforeSha, sha], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const files = out.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (files.length === 0) {
      console.log(`No changed files reported between ${beforeSha} and ${sha}; failing closed to all Layer 1 peers.`);
      return { needsRust: true, needsWeb: true };
    }
    const needsRust = files.some(matchesRustPath);
    const needsWeb = files.some(matchesWebPath);
    console.log(`Path scope for ${beforeSha}..${sha} (${files.length} file(s)): needsRust=${needsRust}, needsWeb=${needsWeb}`);
    return { needsRust, needsWeb };
  } catch (err) {
    console.log(`git diff failed (${err.message}); failing closed to all Layer 1 peers.`);
    return { needsRust: true, needsWeb: true };
  }
}

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = body.workflow_runs || [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload,
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

async function main() {
  const { needsRust, needsWeb } = detectScope();

  // Skip ci-e2e.yml on web-only pushes: it enforces commit.txt == HEAD_SHA against the binary published by ci-rust.yml.
  if (!needsRust && !forceAll && targets.includes('ci-e2e.yml')) {
    console.log('ci-rust not triggered for this path scope; skipping ci-e2e.yml dispatch to avoid commit mismatch');
    return;
  }

  let effectiveWaitCtxs;
  if (eventName === 'workflow_dispatch') {
    console.log('EVENT_NAME=workflow_dispatch; skipping (push) peer status checks.');
    effectiveWaitCtxs = [];
  } else {
    effectiveWaitCtxs = waitCtxs.filter((ctx) => {
      if (RUST_CONTEXTS.has(ctx)) return needsRust;
      if (WEB_CONTEXTS.has(ctx)) return needsWeb;
      return true;
    });
  }

  let byCtx = new Map();
  let byTitle = new Map();

  if (effectiveWaitCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    byCtx = new Map((body.statuses || []).map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of effectiveWaitCtxs) {
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
