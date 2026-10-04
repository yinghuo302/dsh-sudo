import { defineTool } from '@deepseek-ai/dsh-tools';

export const name = 'dsh-sudo-review';
export const inject = ['tools', 'approval', 'subprocess', 'webServer'];

const ROUTE = '/api/dsh-sudo/secret';
const MAX_SECRET_BYTES = 4096;
const SECRET_WAIT_MS = 5 * 60 * 1000;

/**
 * Browser-only, one-use password handoff. Secret bytes are accepted only while
 * the exact tool call is awaiting its password, after its approval succeeded.
 */
export function apply(ctx) {
  const pending = new Map();

  function respond(res, status, value) {
    const body = JSON.stringify(value);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store, no-cache, must-revalidate, private',
      pragma: 'no-cache',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer'
    });
    res.end(body);
  }

  function sameOrigin(req) {
    const origin = req.headers.origin;
    const host = req.headers.host;
    if (typeof origin !== 'string' || typeof host !== 'string') return false;
    try {
      const parsed = new URL(origin);
      if (parsed.host !== host || !['http:', 'https:'].includes(parsed.protocol)) return false;
      const fetchSite = req.headers['sec-fetch-site'];
      return fetchSite === undefined || fetchSite === 'same-origin';
    } catch {
      return false;
    }
  }

  async function readSecretBytes(req) {
    const chunks = [];
    let total = 0;
    try {
      for await (const value of req) {
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += chunk.length;
        if (total > MAX_SECRET_BYTES) throw new Error('password exceeds the 4096-byte limit');
        chunks.push(chunk);
      }
      if (total === 0) throw new Error('empty password refused');
      const secret = Buffer.concat(chunks, total);
      if (secret.includes(0) || secret.includes(10) || secret.includes(13)) {
        secret.fill(0);
        throw new Error('password contains a line delimiter or NUL byte');
      }
      return secret;
    } finally {
      for (const chunk of chunks) chunk.fill(0);
    }
  }

  function resolvePassword(entry, secret) {
    if (entry.stage !== 'password' || entry.resolve === undefined) {
      secret.fill(0);
      return false;
    }
    entry.stage = 'submitted';
    const resolve = entry.resolve;
    entry.resolve = undefined;
    resolve(secret);
    return true;
  }

  const disposeRoute = ctx.webServer.register({
    kind: 'exact',
    path: ROUTE,
    async handler(req, res) {
      if (!sameOrigin(req)) return respond(res, 403, { error: 'same-origin request required' });
      const url = new URL(req.url || '/', 'http://localhost');
      const callId = url.searchParams.get('callId');
      if (!callId || callId.length > 200) return respond(res, 400, { error: 'callId required' });
      const entry = pending.get(callId);
      if (!entry) return respond(res, 404, { error: 'no active sudo request' });

      if (req.method === 'GET') {
        return respond(res, 200, { state: entry.stage });
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'GET, POST', 'cache-control': 'no-store' });
        return res.end();
      }
      if (req.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/octet-stream') {
        return respond(res, 415, { error: 'application/octet-stream required' });
      }
      if (entry.stage !== 'password') return respond(res, 409, { error: 'not waiting for password' });

      // Lock before reading request bytes, preventing a duplicate concurrent POST.
      entry.stage = 'receiving';
      let secret;
      try {
        secret = await readSecretBytes(req);
        if (!resolvePassword(entry, secret)) return respond(res, 409, { error: 'request expired' });
        return respond(res, 200, { accepted: true });
      } catch (error) {
        entry.stage = 'password';
        if (secret) secret.fill(0);
        return respond(res, 400, { error: error instanceof Error ? error.message : 'invalid secret body' });
      }
    }
  });

  const tool = defineTool({
    name: 'sudo_command',
    description: 'Run one root command. Every call requires human approval, then the user enters the sudo password in a separate masked DSH UI field. Never include passwords in arguments, prompts, or command text.',
    parameters: {
      command: { type: 'string', required: true, description: 'The exact command to run as root, passed to /bin/sh -c.' },
      cwd: { type: 'string', description: 'Optional working directory. Defaults to this session workspace.' }
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        properties: {
          approved: { type: 'boolean' },
          exitCode: { type: 'number' },
          stdout: { type: 'string' },
          stderr: { type: 'string' }
        }
      },
      render(_args, value) {
        const lines = [`Human approval: ${value.approved ? 'granted' : 'denied'}`];
        if (value.exitCode !== undefined) lines.push(`Exit code: ${value.exitCode}`);
        if (value.stdout) lines.push(`stdout:\n${value.stdout}`);
        if (value.stderr) lines.push(`stderr:\n${value.stderr}`);
        return [{ type: 'text', text: lines.join('\n\n') }];
      }
    },
    timeoutMs: SECRET_WAIT_MS + 120000,
    async execute(args, exec) {
      const command = typeof args?.command === 'string' ? args.command : '';
      if (!command.trim()) throw new Error('A non-empty command is required.');
      const agent = exec.agent;
      if (!agent || !exec.callId) throw new Error('No live Agent or Tool call id; refusing sudo.');

      const entry = { stage: 'approval', resolve: undefined };
      pending.set(exec.callId, entry);
      let secret;
      let timer;
      let abortListener;
      try {
        const decision = await ctx.approval.request({
          agent,
          toolName: 'sudo_command',
          callId: exec.callId,
          reason: `Approve this exact root command?\n\n${command}`,
          signal: exec.signal
        });
        if (decision !== 'allowed-once') throw new Error(`sudo request not approved (${decision}); nothing was executed.`);
        if (exec.signal?.aborted) throw new Error('sudo request cancelled before password entry.');

        entry.stage = 'password';
        const secretPromise = new Promise((resolve, reject) => {
          entry.resolve = resolve;
          timer = setTimeout(() => {
            entry.stage = 'closed';
            entry.resolve = undefined;
            reject(new Error('password entry timed out; nothing was executed.'));
          }, SECRET_WAIT_MS);
          abortListener = () => {
            entry.stage = 'closed';
            entry.resolve = undefined;
            reject(new Error('sudo request cancelled during password entry.'));
          };
          exec.signal?.addEventListener('abort', abortListener, { once: true });
        });
        secret = await secretPromise;
        if (exec.signal?.aborted) throw new Error('sudo request cancelled before execution.');

        const executable = await ctx.subprocess.resolveExecutable('sudo', undefined, exec.signal);
        const cwd = typeof args.cwd === 'string' && args.cwd.length > 0
          ? args.cwd
          : agent.session?.header?.cwd || '/';
        const handle = ctx.subprocess.spawn({
          argv: [executable, '-S', '-p', '', '--', '/bin/sh', '-c', command],
          cwd,
          stdio: { stdin: 'pipe', stdout: { maxBytes: 65536 }, stderr: { maxBytes: 65536 } },
          graceMs: 1000,
          signal: exec.signal
        });
        if (!handle.stdin) throw new Error('sudo stdin pipe unavailable; refusing to execute.');
        const passwordLine = Buffer.concat([secret, Buffer.from('\n')]);
        secret.fill(0);
        secret = undefined;
        try {
          handle.stdin.end(passwordLine);
        } finally {
          passwordLine.fill(0);
        }
        const outcome = await handle.done;
        const stdout = handle.collected.stdout?.readFrom(0).text || '';
        const stderr = handle.collected.stderr?.readFrom(0).text || '';
        return {
          approved: true,
          exitCode: outcome.exitCode === null ? -1 : outcome.exitCode,
          stdout: stdout.slice(0, 16000),
          stderr: stderr.slice(0, 16000)
        };
      } finally {
        if (timer) clearTimeout(timer);
        if (abortListener) exec.signal?.removeEventListener('abort', abortListener);
        if (secret) secret.fill(0);
        entry.stage = 'closed';
        entry.resolve = undefined;
        pending.delete(exec.callId);
      }
    }
  });

  const disposeTool = ctx.tools.register(tool);
  ctx.effect(() => () => {
    disposeTool();
    disposeRoute();
    for (const entry of pending.values()) {
      entry.stage = 'closed';
      entry.resolve?.(Buffer.alloc(0));
      entry.resolve = undefined;
    }
    pending.clear();
  }, 'sudo-review: tool and transient secret endpoint');
}
