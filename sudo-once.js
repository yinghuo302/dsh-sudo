import { spawn as nodeSpawn } from 'node:child_process'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const MAX_SECRET_BYTES = 4096

function validateRequest(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid sudo helper request')
  const { sudoPath, command, cwd } = value
  if (typeof sudoPath !== 'string' || !sudoPath.startsWith('/') || sudoPath.includes('\0')) throw new Error('invalid sudo executable')
  if (!Array.isArray(command) || command.length === 0 || command.some((part) => typeof part !== 'string' || part.includes('\0'))) throw new Error('invalid command arguments')
  if (typeof cwd !== 'string' || !cwd.startsWith('/') || cwd.includes('\0')) throw new Error('invalid working directory')
  return { sudoPath, command, cwd }
}

async function readPassword(input) {
  const chunks = []
  let total = 0
  try {
    for await (const chunk of input) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      total += bytes.length
      if (total > MAX_SECRET_BYTES + 1) {
        bytes.fill(0)
        throw new Error('sudo password input is too large')
      }
      chunks.push(Buffer.from(bytes))
      bytes.fill(0)
    }
    if (total < 2) throw new Error('sudo password input is empty')
    const password = Buffer.concat(chunks, total)
    if (password[password.length - 1] !== 10 || password.subarray(0, -1).includes(0)
      || password.subarray(0, -1).includes(10) || password.subarray(0, -1).includes(13)) {
      password.fill(0)
      throw new Error('sudo password input is malformed')
    }
    return password
  } finally {
    for (const chunk of chunks) chunk.fill(0)
  }
}

function waitForExit(child) {
  return new Promise((resolveResult, reject) => {
    child.once('error', reject)
    child.once('close', (exitCode, signal) => {
      child.removeListener('error', reject)
      resolveResult({ exitCode, signal })
    })
  })
}

async function authenticate(sudoPath, cwd, password, spawnProcess) {
  const child = spawnProcess(sudoPath, ['-k', '-S', '-p', '', '-v'], {
    cwd,
    stdio: ['pipe', 'ignore', 'ignore'],
    shell: false,
  })
  const closed = waitForExit(child)
  const stdin = child.stdin
  if (!stdin) {
    password.fill(0)
    throw new Error('sudo authentication input channel unavailable')
  }
  try {
    await new Promise((resolveWrite, rejectWrite) => {
      const onError = (error) => rejectWrite(error)
      stdin.once('error', onError)
      stdin.end(password, () => {
        stdin.removeListener('error', onError)
        resolveWrite()
      })
    })
  } finally {
    password.fill(0)
  }
  return closed
}

/**
 * Authenticate once, then execute argv with stdin ignored. Both sudo children
 * share this one-shot helper as their parent, so no-tty PPID timestamp scopes
 * work within this invocation without reusing credentials across invocations.
 */
export async function runOnce(request, {
  passwordInput = process.stdin,
  spawnProcess = nodeSpawn,
  stderr = process.stderr,
} = {}) {
  const { sudoPath, command, cwd } = validateRequest(request)
  const password = await readPassword(passwordInput)
  try {
    const authentication = await authenticate(sudoPath, cwd, password, spawnProcess)
    if (authentication.exitCode !== 0) {
      stderr.write('sudo password authentication failed.\n')
      return { exitCode: authentication.exitCode ?? 1, signal: authentication.signal }
    }
    const result = await waitForExit(spawnProcess(sudoPath, ['-n', '--', ...command], {
      cwd,
      stdio: ['ignore', 'inherit', 'inherit'],
      shell: false,
    }))
    return { exitCode: result.exitCode, signal: result.signal }
  } finally {
    password.fill(0)
  }
}

async function main() {
  let request
  try {
    request = JSON.parse(process.argv[2] ?? '')
    const result = await runOnce(request)
    if (result.signal) {
      process.kill(process.pid, result.signal)
      await new Promise(() => {})
    }
    process.exitCode = result.exitCode ?? 1
  } catch {
    process.stderr.write('sudo helper failed before command execution.\n')
    process.exitCode = 1
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
  && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  void main()
}
