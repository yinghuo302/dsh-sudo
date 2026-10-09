import z from '@deepseek-ai/schemastery'

const TOOL = 'sudo_execute'
const ROUTE = '/api/dsh-sudo/secret'
const MAX_SECRET_BYTES = 4096
const MAX_OUTPUT = 256 * 1024
const DEFAULT_PASSWORD_WAIT_MS = 3 * 60 * 1000

export const name = '@local/dsh-sudo-approval'
export const inject = ['tools', 'subprocess', 'webServer', 'connection', 'configEditor']

export const Config = z.object({
  sudoPath: z.string().default('sudo').volatile(),
  cwd: z.string().default(process.cwd()).volatile(),
  timeoutMs: z.number().step(1).min(1000).max(300000).default(120000).volatile(),
  passwordWaitMs: z.number().step(1).min(10000).max(300000).default(DEFAULT_PASSWORD_WAIT_MS).volatile(),
})

function json(res, status, value) {
  const body = JSON.stringify(value)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store, no-cache, must-revalidate, private',
    pragma: 'no-cache',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  })
  res.end(body)
}

function sameOrigin(req) {
  const origin = req.headers.origin
  const host = req.headers.host
  if (typeof origin !== 'string' || typeof host !== 'string') return false
  try {
    const parsed = new URL(origin)
    return parsed.host === host && ['http:', 'https:'].includes(parsed.protocol)
      && (req.headers['sec-fetch-site'] === undefined || req.headers['sec-fetch-site'] === 'same-origin')
  } catch {
    return false
  }
}

async function readSecret(req) {
  const chunks = []
  let total = 0
  try {
    for await (const value of req) {
      const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value)
      total += chunk.length
      if (total > MAX_SECRET_BYTES) throw new Error('oversize')
      chunks.push(chunk)
    }
    if (!total) throw new Error('empty')
    const secret = Buffer.concat(chunks, total)
    if (secret.includes(0) || secret.includes(10) || secret.includes(13)) {
      secret.fill(0)
      throw new Error('invalid')
    }
    return secret
  } finally {
    for (const chunk of chunks) chunk.fill(0)
  }
}

export function apply(ctx, config = {}) {
  const pending = new Map()
  const sudoPath = config.sudoPath.get()
  const defaultCwd = config.cwd.get() || process.cwd()
  const timeoutMs = config.timeoutMs.get()
  const passwordWaitMs = config.passwordWaitMs.get()
  if (!sudoPath || sudoPath.includes('\0')) throw new Error('sudoPath is invalid')

  // Drop the old volatile ciphertext from the profile's explicit override after
  // upgrade. Inspect only key presence; never read, log, or migrate its value.
  const legacy = ctx.configEditor.configuration().find(({ entry, override }) =>
    entry.id === 'include:dsh-sudo-approval' && Object.prototype.hasOwnProperty.call(override, 'sudoPasswordCiphertext'))
  if (legacy) {
    void ctx.configEditor.edit(legacy.entry, (current) => {
      if (!Object.prototype.hasOwnProperty.call(current, 'sudoPasswordCiphertext')) return current
      const next = { ...current }
      delete next.sudoPasswordCiphertext
      return next
    }).catch(() => {
      ctx.logger.warn('dsh-sudo: could not remove the obsolete saved credential field; remove it from the plugin config manually')
    })
  }

  async function runSudo(executable, args, cwd, signal, password) {
    const handle = ctx.subprocess.spawn({
      argv: [executable, ...args],
      cwd,
      stdio: {
        stdin: password !== undefined ? 'pipe' : 'ignore',
        stdout: { maxBytes: MAX_OUTPUT },
        stderr: { maxBytes: MAX_OUTPUT },
      },
      graceMs: 2000,
      signal,
    })
    if (password !== undefined) {
      const stdin = handle.stdin
      if (!stdin) {
        password.fill(0)
        throw new Error('sudo password input channel unavailable')
      }
      const line = Buffer.concat([password, Buffer.from('\n')])
      password.fill(0)
      try {
        await new Promise((resolve, reject) => {
          const onError = (error) => reject(error)
          stdin.once('error', onError)
          stdin.end(line, () => {
            stdin.removeListener('error', onError)
            resolve()
          })
        })
      } finally {
        line.fill(0)
      }
    }
    const outcome = await handle.done
    return {
      outcome,
      stdout: handle.collected.stdout?.readFrom(0).text ?? '',
      stderr: handle.collected.stderr?.readFrom(0).text ?? '',
    }
  }

  function askForPassword(callId, entry, signal) {
    entry.stage = 'password'
    return new Promise((resolve, reject) => {
      let settled = false
      const finish = (error, value) => {
        if (settled) {
          value?.fill(0)
          return
        }
        settled = true
        clearTimeout(timer)
        signal?.removeEventListener('abort', onAbort)
        entry.resolve = undefined
        entry.reject = undefined
        if (pending.get(callId) === entry) entry.stage = error ? 'closed' : 'submitted'
        error ? reject(error) : resolve(value)
      }
      const onAbort = () => finish(new Error('sudo request cancelled during password entry.'))
      const timer = setTimeout(() => finish(new Error('sudo password entry timed out; nothing was executed.')), passwordWaitMs)
      entry.resolve = (value) => finish(undefined, value)
      entry.reject = (error) => finish(error)
      signal?.addEventListener('abort', onAbort, { once: true })
      if (signal?.aborted) onAbort()
    })
  }

  const disposeRoute = ctx.webServer.register({
    kind: 'exact',
    path: ROUTE,
    async handler(req, res) {
      const rejection = ctx.connection.requestRejection({ headers: req.headers })
      if (rejection) return json(res, rejection, { error: 'authenticated same-origin request required' })
      if (!sameOrigin(req)) return json(res, 403, { error: 'same-origin request required' })
      const url = new URL(req.url || '/', 'http://localhost')
      const callId = url.searchParams.get('callId')
      if (!callId || callId.length > 200) return json(res, 400, { error: 'invalid call id' })
      const entry = pending.get(callId)
      if (!entry) return json(res, 404, { error: 'no active sudo request' })
      if (req.method === 'GET') return json(res, 200, { state: entry.stage })
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'GET, POST', 'cache-control': 'no-store' })
        return res.end()
      }
      if (req.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/octet-stream') {
        return json(res, 415, { error: 'application/octet-stream required' })
      }
      if (entry.stage !== 'password') return json(res, 409, { error: 'not waiting for a password' })
      entry.stage = 'receiving'
      let secret
      try {
        secret = await readSecret(req)
        if (pending.get(callId) !== entry || entry.stage !== 'receiving' || !entry.resolve) {
          secret.fill(0)
          return json(res, 409, { error: 'request expired' })
        }
        const resolve = entry.resolve
        entry.resolve = undefined
        entry.reject = undefined
        entry.stage = 'submitted'
        resolve(secret)
        secret = undefined
        return json(res, 200, { accepted: true })
      } catch {
        if (secret) secret.fill(0)
        if (pending.get(callId) === entry && entry.stage === 'receiving') entry.stage = 'password'
        return json(res, 400, { error: 'invalid password submission' })
      }
    },
  })

  const unregisterTool = ctx.tools.register({
    name: TOOL,
    description: 'Run one sudo command after a separate, one-time human approval. If the OS sudo timestamp is expired, enter the password only in the masked DSH tool card; never put it in arguments or chat. The password is not persisted by this plugin.',
    parameters: {
      type: 'object',
      properties: {
        command: {
          type: 'array',
          description: 'Executable and arguments after sudo. Passed directly without a shell.',
          items: { type: 'string' },
        },
        cwd: { type: 'string', description: 'Optional absolute working directory.' },
      },
      required: ['command'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: { stdout: { type: 'string' }, stderr: { type: 'string' }, exitCode: { type: 'string' }, signal: { type: 'string' } },
        required: ['stdout', 'stderr', 'exitCode', 'signal'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    timeoutMs: timeoutMs + passwordWaitMs,
    async execute(args, exec) {
      const argv = args.command
      if (!Array.isArray(argv) || argv.length === 0 || argv.some((part) => typeof part !== 'string' || part.includes('\0'))) {
        throw new Error('command must be a non-empty array of NUL-free strings')
      }
      if (!exec.callId) throw new Error('missing call id; refusing sudo')
      const cwd = typeof args.cwd === 'string' && args.cwd.length ? args.cwd : defaultCwd
      if (!cwd.startsWith('/') || cwd.includes('\0')) throw new Error('cwd must be an absolute path')

      const entry = { stage: 'checking', resolve: undefined }
      pending.set(exec.callId, entry)
      let password
      try {
        const executable = await ctx.subprocess.resolveExecutable(sudoPath, undefined, exec.signal)
        // First use sudo's own timestamp. A live OS ticket avoids asking again;
        // the plugin never retains a password or maintains an auth lease itself.
        const cached = await runSudo(executable, ['-n', '-v'], cwd, exec.signal)
        let result
        if (cached.outcome.exitCode !== 0) {
          password = await askForPassword(exec.callId, entry, exec.signal)
          if (exec.signal?.aborted) throw new Error('sudo request cancelled before authentication.')
          // Use the one-time password on the actual command invocation. A
          // separate `sudo -v` followed by another sudo process can fail when
          // this host's sudo ticket scope is not shared between child processes.
          entry.stage = 'executing'
          result = await runSudo(executable, ['-S', '-p', '', '--', ...argv], cwd, exec.signal, password)
          password = undefined
        } else {
          entry.stage = 'executing'
          result = await runSudo(executable, ['-n', '--', ...argv], cwd, exec.signal)
        }
        return {
          stdout: result.stdout,
          stderr: result.stderr,
          exitCode: result.outcome.exitCode === null ? '' : String(result.outcome.exitCode),
          signal: result.outcome.signal ?? '',
        }
      } finally {
        password?.fill(0)
        entry.reject?.(new Error('sudo password prompt was closed.'))
        entry.resolve = undefined
        entry.reject = undefined
        entry.stage = 'closed'
        pending.delete(exec.callId)
      }
    },
    presentCall(args) {
      const command = Array.isArray(args.command) ? args.command.join(' ') : '(invalid command)'
      return { card: 'terminal', title: `sudo ${command}`, description: 'Requires one-time approval; password prompt appears only when the sudo timestamp has expired.', cwd: args.cwd ?? defaultCwd }
    },
    presentResult(_args, result) {
      const value = result.content?.[0]?.text ?? ''
      return { card: 'terminal', title: 'sudo result', output: value }
    },
  })

  const unregisterApproval = ctx.on('tools/pre-execute', (execution, next) => {
    if (execution.name !== TOOL) return next()
    const command = JSON.stringify(execution.arguments?.command ?? [])
    return {
      kind: 'ask',
      reason: `Approve sudo command: ${command}`,
      displayReason: { en: `Run sudo command: ${command}`, zh: `执行 sudo 命令：${command}` },
    }
  })

  ctx.effect(() => () => {
    unregisterApproval()
    unregisterTool()
    disposeRoute()
    for (const entry of pending.values()) {
      entry.stage = 'closed'
      entry.reject?.(new Error('sudo plugin stopped before password entry completed.'))
      entry.resolve = undefined
      entry.reject = undefined
    }
    pending.clear()
  })
}

export const __test = { readSecret, sameOrigin }
