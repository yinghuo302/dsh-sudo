import { spawn } from 'node:child_process'

const MAX_FRAME_BYTES = 1024 * 1024
const MAX_SECRET_BYTES = 4096
let inputBuffer = Buffer.alloc(0)
let activeRequest
let stopping = false

function encodeFrame(type, payload) {
  const frame = Buffer.allocUnsafe(5 + payload.length)
  frame.writeUInt32BE(payload.length + 1, 0)
  frame[4] = type
  payload.copy(frame, 5)
  return frame
}
function writeFrame(type, payload) {
  const frame = encodeFrame(type, payload)
  return new Promise((resolve, reject) => {
    process.stdout.write(frame, (error) => {
      frame.fill(0)
      if (error) reject(error)
      else resolve()
    })
  })
}
function sendJson(message) {
  return writeFrame(1, Buffer.from(JSON.stringify(message), 'utf8'))
}
function waitForExit(child) {
  return new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', (exitCode, signal) => {
      child.removeListener('error', reject)
      resolve({ exitCode, signal })
    })
  })
}
function spawnCommand(executable, args, options) {
  const child = spawn(executable, args, { ...options, shell: false })
  return { child, done: waitForExit(child) }
}
function waitForPassword(state) {
  return new Promise((resolve, reject) => {
    state.passwordResolve = resolve
    state.passwordReject = reject
    const onAbort = () => reject(state.controller.signal.reason ?? new Error('sudo request cancelled'))
    state.controller.signal.addEventListener('abort', onAbort, { once: true })
    state.clearPasswordAbort = () => state.controller.signal.removeEventListener('abort', onAbort)
  }).finally(() => {
    state.clearPasswordAbort?.()
    state.passwordResolve = undefined
    state.passwordReject = undefined
    state.clearPasswordAbort = undefined
  })
}
async function authenticate(sudoPath, cwd, password, signal) {
  const { child, done } = spawnCommand(sudoPath, ['-k', '-S', '-p', '', '-v'], {
    cwd,
    stdio: ['pipe', 'ignore', 'ignore'],
    signal,
  })
  const line = Buffer.concat([password, Buffer.from('\n')])
  password.fill(0)
  if (!child.stdin) {
    line.fill(0)
    throw new Error('sudo authentication input channel unavailable')
  }
  try {
    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error)
      child.stdin.once('error', onError)
      child.stdin.end(line, () => {
        child.stdin.removeListener('error', onError)
        resolve()
      })
    })
  } finally {
    line.fill(0)
  }
  return done
}
function sendOutput(requestId, streamId, chunk) {
  const id = Buffer.from(requestId, 'utf8')
  const payload = Buffer.allocUnsafe(2 + id.length + chunk.length)
  payload[0] = id.length
  id.copy(payload, 1)
  payload[1 + id.length] = streamId
  chunk.copy(payload, 2 + id.length)
  id.fill(0)
  return writeFrame(3, payload).finally(() => payload.fill(0))
}
async function forwardOutput(readable, requestId, streamId, signal) {
  for await (const chunk of readable) {
    signal.throwIfAborted()
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    for (let offset = 0; offset < bytes.length; offset += 64 * 1024) {
      await sendOutput(requestId, streamId, bytes.subarray(offset, Math.min(offset + 64 * 1024, bytes.length)))
    }
  }
}
function validRequest(message) {
  return message && typeof message.requestId === 'string' && message.requestId.length > 0
    && typeof message.sudoPath === 'string' && message.sudoPath.startsWith('/') && !message.sudoPath.includes('\0')
    && Array.isArray(message.command) && message.command.length > 0
    && message.command.every((part) => typeof part === 'string' && !part.includes('\0'))
    && typeof message.cwd === 'string' && message.cwd.startsWith('/') && !message.cwd.includes('\0')
}
async function finishRequest(state, message) {
  if (activeRequest === state) activeRequest = undefined
  await sendJson(message)
}
async function runRequest(message, state) {
  if (!validRequest(message)) {
    await finishRequest(state, { type: 'result', requestId: message?.requestId, message: 'invalid sudo worker request' })
    return
  }
  try {
    const probe = spawnCommand(message.sudoPath, ['-n', '-v'], {
      cwd: message.cwd,
      stdio: ['ignore', 'ignore', 'ignore'],
      signal: state.controller.signal,
    })
    const probeResult = await probe.done
    if (probeResult.signal !== null) throw new Error('sudo timestamp probe was interrupted')
    if (probeResult.exitCode !== 0) {
      await sendJson({ type: 'password-needed', requestId: message.requestId })
      const password = await waitForPassword(state)
      const result = await authenticate(message.sudoPath, message.cwd, password, state.controller.signal)
      if (result.signal !== null || result.exitCode !== 0) {
        await finishRequest(state, {
          type: 'result', requestId: message.requestId, authFailed: true,
          exitCode: result.exitCode ?? 1, signal: result.signal,
          message: 'sudo password authentication failed.',
        })
        return
      }
    }

    await sendJson({ type: 'executing', requestId: message.requestId })
    const command = spawnCommand(message.sudoPath, ['-n', '--', ...message.command], {
      cwd: message.cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      signal: state.controller.signal,
    })
    const stdoutPump = forwardOutput(command.child.stdout, message.requestId, 0, state.controller.signal)
    const stderrPump = forwardOutput(command.child.stderr, message.requestId, 1, state.controller.signal)
    const outcome = await command.done
    await Promise.all([stdoutPump, stderrPump])
    await finishRequest(state, {
      type: 'result', requestId: message.requestId, exitCode: outcome.exitCode,
      signal: outcome.signal,
    })
  } catch (error) {
    await finishRequest(state, {
      type: 'result', requestId: message.requestId,
      cancelled: state.controller.signal.aborted,
      message: state.controller.signal.aborted ? 'sudo request cancelled.' : 'sudo worker execution failed.',
      errorName: error instanceof Error ? error.name : 'Error',
    }).catch(() => {})
  }
}
function acceptFrame(type, payload) {
  if (type === 2) {
    const password = Buffer.from(payload)
    payload.fill(0)
    if (password.length === 0 || password.length > MAX_SECRET_BYTES || !activeRequest?.passwordResolve) {
      password.fill(0)
      return
    }
    activeRequest.passwordResolve(password)
    return
  }
  if (type !== 1) return
  let message
  try { message = JSON.parse(payload.toString('utf8')) } catch {
    payload.fill(0)
    void sendJson({ type: 'worker-error', message: 'invalid control frame' })
    return
  }
  payload.fill(0)
  if (message.type === 'cancel') {
    if (activeRequest?.requestId === message.requestId) {
      activeRequest.controller.abort(new Error('sudo request cancelled'))
      activeRequest.passwordReject?.(new Error('sudo request cancelled'))
    }
    return
  }
  if (message.type === 'shutdown') {
    stopping = true
    activeRequest?.controller.abort(new Error('sudo worker shutting down'))
    activeRequest?.passwordReject?.(new Error('sudo worker shutting down'))
    process.stdin.pause()
    return
  }
  if (message.type !== 'execute') return
  if (stopping || activeRequest !== undefined) {
    void sendJson({ type: 'result', requestId: message.requestId, message: 'sudo worker is busy or stopping' })
    return
  }
  const state = { requestId: message.requestId, controller: new AbortController() }
  activeRequest = state
  void runRequest(message, state).finally(() => {
    if (activeRequest === state) activeRequest = undefined
    if (stopping) process.exit(0)
  })
}
function parseInput() {
  while (inputBuffer.length >= 4) {
    const size = inputBuffer.readUInt32BE(0)
    if (size < 1 || size > MAX_FRAME_BYTES) {
      inputBuffer.fill(0)
      inputBuffer = Buffer.alloc(0)
      void sendJson({ type: 'worker-error', message: 'control frame size is invalid' })
      return
    }
    if (inputBuffer.length < size + 4) return
    const frame = Buffer.from(inputBuffer.subarray(4, size + 4))
    const remaining = Buffer.from(inputBuffer.subarray(size + 4))
    inputBuffer.fill(0)
    inputBuffer = remaining
    const type = frame[0]
    const payload = frame.subarray(1)
    acceptFrame(type, payload)
    frame.fill(0)
  }
}
process.stdin.on('data', (chunk) => {
  const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
  const combined = Buffer.concat([inputBuffer, bytes])
  inputBuffer.fill(0)
  bytes.fill(0)
  inputBuffer = combined
  parseInput()
})
process.stdin.on('end', () => {
  activeRequest?.controller.abort(new Error('sudo worker input closed'))
  activeRequest?.passwordReject?.(new Error('sudo worker input closed'))
})
