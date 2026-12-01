#!/usr/bin/env node
/**
 * @mergenotary/action — Zero-dependency Node 24 GitHub Action for AI-PR SoD Governance.
 *
 * SECURITY INVARIANTS:
 * - Zero external dependencies; zero child_process / eval / Function.
 * - Strict path containment inside GITHUB_WORKSPACE via realpathSync + O_NOFOLLOW.
 * - Neutralizes secrets & GitHub Actions workflow-command directives (`::`) in logs.
 * - Enforces `assertZeroCustomerPayload` before ANY outbound HTTP upload.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertNoPrototypePollution,
  assertZeroCustomerPayload,
  evaluatePullRequestSod,
  EXIT_CODES,
  redactSecrets,
  sanitizeMarkdownInline,
  validateOutboundUrl,
} from './core/index.mjs';
             
            
                     
                
                   
                 
                          
                           
                        
                           
                      
                                 

                                                                                                 

const O_NOFOLLOW_FLAG = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
const O_NONBLOCK_FLAG = typeof fs.constants.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0;

const BOT_MENTION_TOKENS                                                                      = [
  { token: '@claude', pattern: /(?:^|\s)@claude(?:\b|\[bot\])/i },
  { token: '/claude', pattern: /(?:^|\s)\/claude\b/i },
  { token: '@codex', pattern: /(?:^|\s)@codex(?:\b|\[bot\])/i },
  { token: '/codex', pattern: /(?:^|\s)\/codex\b/i },
  { token: '@copilot', pattern: /(?:^|\s)@copilot(?:\b|\[bot\])/i },
  { token: '@devin', pattern: /(?:^|\s)@devin(?:\b|\[bot\])/i },
  { token: '@cursor', pattern: /(?:^|\s)@cursor(?:\b|\[bot\])/i },
];

function extractBotMentionTokens(rawBody                    )           {
  if (!rawBody) return [];
  const out           = [];
  for (const item of BOT_MENTION_TOKENS) {
    if (item.pattern.test(rawBody)) out.push(item.token);
  }
  return out;
}

function parseCommitTrailers(rawMessage                    )   
                               
                                            
  {
  const coAuthors           = [];
  const trailers                         = {};
  if (!rawMessage) return { coAuthors, trailers };
  for (const line of rawMessage.split(/\r?\n/)) {
    const co = /^\s*Co-authored-by:\s*([^<\r\n]+?)(?:\s*<[^>]*>)?\s*$/i.exec(line);
    if (co?.[1]) {
      coAuthors.push(co[1].trim());
      continue;
    }
    const tr = /^\s*(MergeNotary-[A-Za-z0-9-]+|Triggered-By|Agent-Tool):\s*(.{1,120})\s*$/i.exec(line);
    if (tr?.[1] && tr[2]) trailers[tr[1].toLowerCase()] = tr[2].trim();
  }
  return { coAuthors, trailers };
}

function isWithinRoot(canonicalRoot        , candidate        )          {
  if (candidate === canonicalRoot) return true;
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidate.startsWith(prefix);
}

export function sanitizeLogLine(raw        , extraSecrets                    = [])         {
  let out = redactSecrets(String(raw));
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join('[REDACTED:secret]');
    }
  }
  return `[mergenotary-action] ${out
    .replace(/[\r\n]+/g, ' ')
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/::/g, ': :')
    .trim()}`;
}

function resolveContainedWriteFile(workspaceDir        , targetRel        )         {
  if (!targetRel || targetRel.includes('\0') || /[\u0000-\u001F\u007F]/.test(targetRel)) {
    throw new Error('Invalid receipt-output path');
  }
  const root = fs.realpathSync(workspaceDir);
  const abs = path.resolve(root, targetRel);
  if (!isWithinRoot(root, abs)) {
    throw new Error(`Output path "${targetRel}" escapes workspace root`);
  }
  const rel = path.relative(root, abs);
  const segs = rel.split(path.sep).filter(Boolean);
  let cur = root;
  for (let i = 0; i < segs.length - 1; i++) {
    const s = segs[i] ;
    if (s === '.' || s === '..') throw new Error('Invalid directory traversal');
    cur = path.join(cur, s);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('Refusing symlink in output path');
    } catch (err) {
      if ((err                         ).code === 'ENOENT') fs.mkdirSync(cur, { mode: 0o755 });
      else throw err;
    }
  }
  try {
    const leaf = fs.lstatSync(abs);
    if (leaf.isSymbolicLink() || leaf.isDirectory()) throw new Error('Output path must be a regular file');
  } catch (err) {
    if ((err                         ).code !== 'ENOENT') throw err;
  }
  return abs;
}

function writeFileNoFollow(absPath        , content        )       {
  const fd = fs.openSync(
    absPath,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG,
    0o644,
  );
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error('Refusing to write non-regular file');
    fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function formatGitHubOutput(outputs                                  )         {
  const lines           = [];
  for (const [k, raw] of Object.entries(outputs)) {
    if (!/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(k)) throw new Error(`Invalid output key "${k}"`);
    const safe = redactSecrets(String(raw));
    let delim = `EOF_${crypto.randomBytes(16).toString('hex')}`;
    while (safe.includes(delim)) delim = `EOF_${crypto.randomBytes(16).toString('hex')}`;
    lines.push(`${k}<<${delim}`, safe, delim);
  }
  return `${lines.join('\n')}\n`;
}

function loadContainedSessionDigests(workspaceDir        )                       {
  const root = fs.realpathSync(workspaceDir);
  const digestsDir = path.join(root, '.mergenotary', 'digests');
  if (!fs.existsSync(digestsDir)) return [];
  const realDir = fs.realpathSync(digestsDir);
  if (!isWithinRoot(root, realDir)) return [];

  const out                       = [];
  for (const entry of fs.readdirSync(realDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const f = path.join(realDir, entry.name);
    try {
      const st = fs.lstatSync(f);
      if (st.isSymbolicLink() || !st.isFile() || st.size > 256 * 1024) continue;
      const parsed = JSON.parse(fs.readFileSync(f, 'utf8'))                      ;
      assertNoPrototypePollution(parsed);
      if (parsed && parsed.schemaVersion === 'mergenotary.session-digest.v1') out.push(parsed);
    } catch {
      // ignore invalid digest file
    }
  }
  return out;
}

                                
                                
                              
                            
                                
                                 
                                     
                                          
                                  
                              
                           
                                     
                                          
                                                      
                                 
                                            
                                           
 

                               
                                             
                                         
                              
                               
                               
                                                     
 

async function fetchPrInputFromGitHub(opts   
                              
                            
                               
                                
                                
                                           
                                                       
 )                                    {
  const [owner, repo] = opts.repository.split('/')                    ;
  const base = opts.githubApiUrl.replace(/\/+$/, '');
  const prefix = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  const get = async    (urlStr        )             => {
    const safe = validateOutboundUrl(urlStr, { allowInsecureLocalhost: opts.allowInsecureLocalhost });
    const res = await opts.fetchImpl(safe.toString(), {
      method: 'GET',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${opts.githubToken}`,
        'User-Agent': 'MergeNotary-Action/0.1.0',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) throw new Error(`GitHub API HTTP ${res.status} on ${safe.pathname}`);
    return (await res.json())     ;
  };

                  
                   
                  
                                             
                       
                             
                       
                                                  
                            
                                          
   
  const pr = await get      (`${prefix}/pulls/${opts.prNumber}`);
  const [reviewsRaw, commitsRaw, commentsRaw, timelineRaw, runsRaw] = await Promise.all([
    get                                                                                                                             (
      `${prefix}/pulls/${opts.prNumber}/reviews?per_page=100`,
    ),
    get                                                                                                                                                                               (
      `${prefix}/pulls/${opts.prNumber}/commits?per_page=100`,
    ),
    get                                                                                        (
      `${prefix}/issues/${opts.prNumber}/comments?per_page=100`,
    ).catch(() => []),
    get                                                                                                                                              (
      `${prefix}/issues/${opts.prNumber}/timeline?per_page=100`,
    ).catch(() => []),
    get                                                                                                                                                                                                          (
      `${prefix}/actions/runs?per_page=50`,
    ).catch(() => ({ workflow_runs: [] })),
  ]);

  const toType = (t         )            => (t === 'Bot' || t === 'User' || t === 'Organization' ? t : 'Unknown');

  const reviews                   = reviewsRaw.map((r) => ({
    id: r.id,
    reviewer: r.user?.login ?? 'unknown',
    reviewerType: toType(r.user?.type),
    state: (r.state                           ) ?? 'COMMENTED',
    submittedAt: r.submitted_at ?? pr.updated_at,
    ...(r.commit_id ? { commitId: r.commit_id } : {}),
  }));

  const commitShas = new Set        ();
  const commits                     = commitsRaw.map((c) => {
    commitShas.add(c.sha.toLowerCase());
    const parsed = parseCommitTrailers(c.commit?.message);
    return {
      sha: c.sha,
      ...(c.author?.login ? { authorLogin: c.author.login } : {}),
      ...(c.committer?.login ? { committerLogin: c.committer.login } : {}),
      ...(c.commit?.author?.date ? { authoredAt: c.commit.author.date } : {}),
      ...(c.commit?.committer?.date ? { committedAt: c.commit.committer.date } : {}),
      ...(parsed.coAuthors.length > 0 ? { coAuthors: parsed.coAuthors } : {}),
      ...(Object.keys(parsed.trailers).length > 0 ? { trailers: parsed.trailers } : {}),
    };
  });

  const triggerComments                             = [];
  for (const c of commentsRaw) {
    const tokens = extractBotMentionTokens(c.body);
    if (tokens.length > 0) {
      triggerComments.push({
        author: c.user?.login ?? 'unknown',
        authorType: toType(c.user?.type),
        createdAt: c.created_at,
        matchedBotTriggers: tokens,
      });
    }
  }

  const timelineEvents                            = [];
  let mergedByTimeline                    ;
  let mergedByTypeTimeline                       ;
  for (const ev of timelineRaw) {
    if (ev.event === 'merged' && ev.actor?.login) {
      mergedByTimeline = ev.actor.login;
      mergedByTypeTimeline = toType(ev.actor.type);
    }
    const kind = ev.event ?? 'other';
    timelineEvents.push({
      event:
        kind === 'assigned' ||
        kind === 'head_ref_force_pushed' ||
        kind === 'committed' ||
        kind === 'reviewed' ||
        kind === 'merged' ||
        kind === 'labeled' ||
        kind === 'mentioned' ||
        kind === 'cross-referenced'
          ? kind
          : 'other',
      ...(ev.actor?.login ? { actor: ev.actor.login, actorType: toType(ev.actor.type) } : {}),
      ...(ev.assignee?.login ? { assignee: ev.assignee.login, assigneeType: toType((ev.assignee                     ).type) } : {}),
      createdAt: ev.created_at ?? pr.created_at,
      ...(ev.commit_id ? { commitId: ev.commit_id } : {}),
    });
  }

  const headBranch = pr.head?.ref ?? '';
  const headSha = (pr.head?.sha ?? '').toLowerCase();
  const workflowRuns                        = (runsRaw.workflow_runs ?? [])
    .filter((r) => (r.head_branch && r.head_branch === headBranch) || (r.head_sha && r.head_sha.toLowerCase() === headSha))
    .map((r) => ({
      id: r.id,
      ...(r.name ? { name: r.name } : {}),
      ...(r.event ? { event: r.event } : {}),
      ...(r.triggering_actor?.login ? { triggeringActor: r.triggering_actor.login } : {}),
      ...(r.actor?.login ? { actor: r.actor.login } : {}),
      ...(r.head_sha ? { headSha: r.head_sha } : {}),
      ...(r.head_branch ? { headBranch: r.head_branch } : {}),
      createdAt: r.created_at,
    }));

  const sessionDigests = opts.localDigests.filter(
    (d) => !d.commitSha || commitShas.has(d.commitSha.toLowerCase()),
  );

  return {
    repository: opts.repository,
    prNumber: pr.number,
    baseBranch: pr.base?.ref ?? 'main',
    headBranch: headBranch || `pr-${pr.number}`,
    headSha: pr.head?.sha ?? '0'.repeat(40),
    state: pr.merged_at ? 'merged' : pr.state === 'open' ? 'open' : 'closed',
    prAuthor: pr.user?.login ?? 'unknown',
    prAuthorType: toType(pr.user?.type),
    openedAt: pr.created_at,
    mergedAt: pr.merged_at,
    mergedBy: pr.merged_by?.login ?? mergedByTimeline ?? null,
    mergedByType: pr.merged_by?.type ? toType(pr.merged_by.type) : mergedByTypeTimeline,
    reviews,
    commits,
    timelineEvents,
    triggerComments,
    workflowRuns,
    sessionDigests,
  };
}

export async function runAction(options               )                        {
  const extraSecrets = [options.githubToken ?? '', options.apiKey ?? ''].filter(Boolean);
  const log = (msg        )       => {
    const line = sanitizeLogLine(msg, extraSecrets);
    if (options.logger) options.logger(line);
    else console.log(line);
  };

  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const allowLocalhost = options.allowInsecureLocalhost ?? false;
  const localDigests = loadContainedSessionDigests(options.workspaceDir);

  let prInput                          ;
  if (options.prInputOverride) {
    prInput = options.prInputOverride;
  } else {
    if (!options.githubToken) throw new Error('github-token is required to evaluate Pull Request SoD');
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(options.repository)) {
      throw new Error(`Invalid repository slug "${options.repository}" (expected owner/repo)`);
    }
    if (!Number.isInteger(options.prNumber) || options.prNumber < 1) {
      throw new Error(`Invalid prNumber "${options.prNumber}" (expected positive integer)`);
    }
    prInput = await fetchPrInputFromGitHub({
      repository: options.repository,
      prNumber: options.prNumber,
      githubToken: options.githubToken,
      githubApiUrl: options.githubApiUrl ?? 'https://api.github.com',
      fetchImpl: fetchFn,
      allowInsecureLocalhost: allowLocalhost,
      localDigests,
    });
  }

  assertZeroCustomerPayload(prInput, 'mergenotary-action-pr-input');
  const evaluation = await evaluatePullRequestSod(prInput, {
    strictBotAttribution: options.strictBotAttribution,
  });

  let receipt                       = null;
  let notarized = false;

  if (options.notaryUrl && options.notaryUrl.trim().length > 0) {
    const safeUrl = validateOutboundUrl(`${options.notaryUrl.trim().replace(/\/+$/, '')}/api/v1/notarize`, {
      allowInsecureLocalhost: allowLocalhost,
    });
    const payload = { pr: prInput, evaluation };
    assertNoPrototypePollution(payload);
    assertZeroCustomerPayload(payload, 'mergenotary-action-upload');
    const headers                         = {
      'Content-Type': 'application/json',
      'User-Agent': 'MergeNotary-Action/0.1.0',
    };
    if (options.apiKey && options.apiKey.trim()) {
      headers['Authorization'] = `Bearer ${options.apiKey.trim()}`;
    }
    const resp = await fetchFn(safeUrl.toString(), {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!resp.ok) {
      throw new Error(`Notary upload failed with HTTP ${resp.status}`);
    }
    const resData = (await resp.json())                               ;
    receipt = resData.receipt ?? null;
    notarized = Boolean(receipt);
  }

  const receiptRel = (options.receiptOutput ?? 'mergenotary-receipt.json').trim() || 'mergenotary-receipt.json';
  const receiptAbs = resolveContainedWriteFile(options.workspaceDir, receiptRel);
  const artifactDoc = receipt ?? { evaluation };
  writeFileNoFollow(receiptAbs, `${JSON.stringify(artifactDoc, null, 2)}\n`);

  const deterministicCount = evaluation.findings.filter((f) => f.track === 'deterministic_github_bot').length;
  const externalCount = evaluation.findings.filter((f) => f.track === 'external_or_local_agent').length;

  const cleanSingleLine = (v        )         => redactSecrets(v).replace(/[\r\n\u0000-\u001F\u007F]+/g, ' ').trim();
  const safeMd = (v        )         => redactSecrets(sanitizeMarkdownInline(v));

  const outputs                         = {
    'sod-status': evaluation.verdict,
    'sod-compliant': String(evaluation.sodCompliant),
    'attribution-track': evaluation.track,
    'trigger-actor': cleanSingleLine(evaluation.triggerActor ?? ''),
    'independent-approvers': evaluation.independentApprovers.map(cleanSingleLine).join(','),
    'finding-count': String(evaluation.findings.length),
    'deterministic-bot-findings': String(deterministicCount),
    'external-agent-findings': String(externalCount),
    'receipt-path': receiptRel,
    'receipt-id': cleanSingleLine(receipt?.receiptId ?? ''),
    notarized: String(notarized),
  };

  if (options.githubOutputPath) {
    fs.appendFileSync(options.githubOutputPath, formatGitHubOutput(outputs), 'utf8');
  }

  if (options.githubStepSummaryPath) {
    const safeApprovers = evaluation.independentApprovers.map(safeMd).join(', ') || '_none_';
    const summaryLines = [
      `## MergeNotary AI-PR Segregation-of-Duties — PR #${evaluation.prNumber}`,
      '',
      `- **Verdict**: \`${evaluation.verdict.toUpperCase()}\` (Compliant: \`${evaluation.sodCompliant}\`)`,
      `- **Attribution Track**: \`${evaluation.track}\` (Confidence: \`${evaluation.confidence}\`)`,
      `- **PR Author**: \`${safeMd(evaluation.prAuthor)}\` · **Trigger Actor**: \`${safeMd(evaluation.triggerActor ?? 'unresolved')}\` (${safeMd(evaluation.triggerAttributionSource)})`,
      `- **Independent Approvers at Head SHA**: ${safeApprovers}`,
      `- **External Notary Receipt**: ${receipt ? `\`${safeMd(receipt.receiptId)}\` (Ed25519 + RFC-3161=${receipt.rfc3161Timestamped})` : '_local evaluation only_'}`,
      '',
    ];
    if (evaluation.findings.length > 0) {
      summaryLines.push('### Findings');
      for (const f of evaluation.findings) {
        summaryLines.push(`- **${f.severity.toUpperCase()}** \`${f.ruleId}\` (\`${f.track}\`): ${safeMd(f.title)}`);
      }
      summaryLines.push('');
    }
    fs.appendFileSync(options.githubStepSummaryPath, `${summaryLines.join('\n')}\n`, 'utf8');
  }

  log(
    `PR #${evaluation.prNumber} verdict=${evaluation.verdict} track=${evaluation.track} trigger=${evaluation.triggerActor ?? 'unresolved'} findings=${evaluation.findings.length} notarized=${notarized}`,
  );

  const failOnViolation = options.failOnViolation !== false;
  const shouldFail = failOnViolation && evaluation.verdict === 'fail';
  return { evaluation, receipt, notarized, receiptPath: receiptRel, shouldFail, outputs };
}

function readInput(name        , fallback = '')         {
  const upper = name.toUpperCase();
  const v = process.env[`INPUT_${upper}`] ?? process.env[`INPUT_${upper.replace(/-/g, '_')}`];
  const trimmed = v?.trim();
  return trimmed !== undefined && trimmed !== '' ? trimmed : fallback;
}

function isDirectExecution()          {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(entry);
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  const workspaceDir = process.env.GITHUB_WORKSPACE || process.cwd();
  const repository = process.env.GITHUB_REPOSITORY || '';
  const eventPath = process.env.GITHUB_EVENT_PATH || '';
  const explicitPr = readInput('pr-number', '');
  let prNumber = explicitPr ? Number.parseInt(explicitPr, 10) : NaN;
  if (!Number.isInteger(prNumber) && eventPath && fs.existsSync(eventPath)) {
    try {
      const ev = JSON.parse(fs.readFileSync(eventPath, 'utf8'))                                          ;
      if (ev.pull_request?.number) prNumber = ev.pull_request.number;
    } catch {
      // ignore
    }
  }
  const ghToken = readInput('github-token', '') || process.env.GITHUB_TOKEN || '';
  const apiKey = readInput('api-key', '');

  runAction({
    workspaceDir,
    repository,
    prNumber,
    githubToken: ghToken,
    githubApiUrl: process.env.GITHUB_API_URL || 'https://api.github.com',
    failOnViolation: readInput('fail-on-violation', 'true').toLowerCase() !== 'false',
    strictBotAttribution: readInput('strict-bot-attribution', 'false').toLowerCase() === 'true',
    receiptOutput: readInput('receipt-output', 'mergenotary-receipt.json'),
    notaryUrl: readInput('notary-url', ''),
    apiKey,
    githubOutputPath: process.env.GITHUB_OUTPUT || '',
    githubStepSummaryPath: process.env.GITHUB_STEP_SUMMARY || '',
  })
    .then((res) => {
      if (res.shouldFail) {
        console.error(sanitizeLogLine(`SoD gate failed on PR #${res.evaluation.prNumber}`, [ghToken, apiKey]));
        process.exitCode = EXIT_CODES.SOD_VIOLATION;
      }
    })
    .catch((err) => {
      console.error(sanitizeLogLine(`Action failed: ${err instanceof Error ? err.message : String(err)}`, [ghToken, apiKey]));
      process.exitCode = 1;
    });
}
