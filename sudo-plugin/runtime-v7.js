import z from '@deepseek-ai/schemastery'
import { decryptSudoPassword } from './lib/sudo-fixed-crypto.js'

const TOOL = 'sudo_execute'
const MAX_OUTPUT = 256 * 1024

export const name = '@local/dsh-sudo-approval'
export const inject = ['tools', 'approval', 'subprocess']

export const Config = z.object({
  sudoPasswordCiphertext: z.string().role('secret').volatile(),
  sudoPath: z.string().default('sudo').volatile(),
  cwd: z.string().default(process.cwd()).volatile(),
  timeoutMs: z.number().step(1).min(1000).max(300000).default(120000).volatile(),
})

export function apply(ctx, config = {}) {
  const sudoPath = config.sudoPath.get()
  const timeoutMs = config.timeoutMs.get()
  const defaultCwd = config.cwd.get() || process.cwd()

  if (sudoPath.includes('\0')) throw new Error('sudoPath contains an invalid NUL character')

  const unregisterTool = ctx.tools.register({
    name: TOOL,
    description: 'Run one sudo command after an explicit, one-time human approval. Each invocation is separately reviewed. Pass argv as an array; no shell is used.',
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'array', description: 'The executable and its arguments after sudo; the first item must be an executable name or absolute path.', items: { type: 'string' } },
        cwd: { type: 'string', description: 'Working directory. Defaults to the configured plugin cwd.' },
      },
      required: ['command'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          stdout: { type: 'string' },
          stderr: { type: 'string' },
          exitCode: { type: 'string' },
          signal: { type: 'string' },
        },
        required: ['stdout', 'stderr', 'exitCode', 'signal'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    timeoutMs,
    async execute(args, exec) {
      const argv = args.command
      if (!Array.isArray(argv) || argv.length === 0 || argv.some((part) => typeof part !== 'string' || part.includes('\0'))) {
        throw new Error('command must be a non-empty array of NUL-free strings')
      }
      const cwd = typeof args.cwd === 'string' && args.cwd.length ? args.cwd : defaultCwd
      if (!cwd.startsWith('/')) throw new Error('cwd must be an absolute path')

      const ciphertext = config.sudoPasswordCiphertext.get()
      const password = ciphertext ? decryptSudoPassword(ciphertext) : undefined
      const sudo = await ctx.subprocess.resolveExecutable(sudoPath, undefined, exec.signal)
      const command = password
        ? [sudo, '-S', '-p', '', '--', ...argv]
        : [sudo, '-n', '--', ...argv]
      const handle = ctx.subprocess.spawn({
        argv: command,
        cwd,
        stdio: {
          stdin: password ? { data: `${password}\n` } : 'ignore',
          stdout: { maxBytes: MAX_OUTPUT },
          stderr: { maxBytes: MAX_OUTPUT },
        },
        graceMs: 2000,
        signal: exec.signal,
      })
      const outcome = await handle.done
      const stdout = handle.collected.stdout?.readFrom(0).text ?? ''
      const stderr = handle.collected.stderr?.readFrom(0).text ?? ''
      return { stdout, stderr, exitCode: outcome.exitCode === null ? '' : String(outcome.exitCode), signal: outcome.signal ?? '' }
    },
    presentCall(args) {
      const command = Array.isArray(args.command) ? args.command.join(' ') : '(invalid command)'
      return { card: 'terminal', title: `sudo ${command}`, description: 'Requires one-time human approval', cwd: args.cwd ?? defaultCwd }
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
      displayReason: {
        en: `Run sudo command: ${command}`,
        zh: `执行 sudo 命令：${command}`,
      },
    }
  })

  ctx.effect(() => () => {
    unregisterApproval()
    unregisterTool()
  })
}
