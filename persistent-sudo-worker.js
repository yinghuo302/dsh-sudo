import { randomUUID } from 'node:crypto'
import { createReadStream, openSync, closeSync, writeSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const MAX_FRAME_BYTES = 1024 * 1024

function encodeFrame(type, payload) {
  const frame = Buffer.allocUnsafe(5 + payload.length)
  frame.writeUInt32BE(payload.length + 1, 0)
  frame[4] = type
  payload.copy(frame, 5)
  return frame
}
function encodeJson(message) {
  return encodeFrame(1, Buffer.from(JSON.stringify(message), 'utf8'))
}
function encodePassword(password) {
  return encodeFrame(2, password)
}
function createQueue() {
  const values = []
  const waiters = []
  let failure
  return {
    push(value) {
      if (failure) return
      const waiter = waiters.shift()
      if (waiter) waiter.resolve(value)
      else values.push(value)
    },
    fail(error) {
      failure ??= error
      for (const waiter of waiters.splice(0)) waiter.reject(failure)
    },
    next() {
      if (values.length) return Promise.resolve(values.shift())
      if (failure) return Promise.reject(failure)
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }))
    },
  }
}
async function* readRange(path, start, length) {
  if (length <= 0) return
  const stream = createReadStream(path, { start, end: start + length - 1 })
  for await (const chunk of stream) yield chunk
}
class RingCapture {
  constructor(directory, name, capacity, prefixLimit) {
    this.path = join(directory, `${name}.ring`)
    this.capacity = capacity
    this.prefixLimit = prefixLimit
    this.fd = openSync(this.path, 'wx', 0o600)
    this.totalBytes = 0
    this.position = 0
    this.prefixParts = []
    this.prefixBytes = 0
    this.failed = false
    this.closed = false
  }
  append(chunk) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    this.totalBytes += bytes.length
    const remaining = this.prefixLimit - this.prefixBytes
    if (remaining > 0) {
      const prefix = Buffer.from(bytes.subarray(0, remaining))
      this.prefixParts.push(prefix)
      this.prefixBytes += prefix.length
    }
    if (this.failed || bytes.length === 0) return
    try {
      let sourceOffset = 0
      while (sourceOffset < bytes.length) {
        const length = Math.min(this.capacity - this.position, bytes.length - sourceOffset)
        let written = 0
        while (written < length) {
          const count = writeSync(this.fd, bytes, sourceOffset + written, length - written, this.position + written)
          if (count <= 0) throw new Error('zero-byte output ring write')
          written += count
        }
        sourceOffset += length
        this.position = (this.position + length) % this.capacity
      }
    } catch {
      this.failed = true
      this.close()
    }
  }
  close() {
    if (this.closed) return
    this.closed = true
    try { closeSync(this.fd) } catch { this.failed = true }
  }
  get truncated() { return this.totalBytes > this.capacity }
  inlineText() { return Buffer.concat(this.prefixParts, this.prefixBytes).toString('utf8') }
  async *stream() {
    this.close()
    if (this.failed || this.totalBytes === 0) return
    const length = Math.min(this.totalBytes, this.capacity)
    const start = this.truncated ? this.position : 0
    const first = Math.min(length, this.capacity - start)
    yield* readRange(this.path, start, first)
    if (first < length) yield* readRange(this.path, 0, length - first)
  }
}

export function createPersistentSudoWorkers(ctx) {
  const workers = new Map()
  const creating = new Map()
  const ownerControllers = new Map()
  let disposing = false
  const lifecycle = new AbortController()

  function failWorker(worker, error) {
    if (worker.failed) return
    worker.failed = error instanceof Error ? error : new Error(String(error))
    for (const queue of worker.pending.values()) queue.fail(worker.failed)
    worker.pending.clear()
  }
  function routeMessage(worker, message) {
    if (message.type === 'worker-error') {
      failWorker(worker, new Error(message.message || 'sudo worker protocol error'))
      return
    }
    worker.pending.get(message.requestId)?.push(message)
  }
  function parseFrames(worker, chunk) {
    const combined = Buffer.concat([worker.inputBuffer, chunk])
    worker.inputBuffer.fill(0)
    worker.inputBuffer = Buffer.alloc(0)
    let offset = 0
    while (combined.length - offset >= 4) {
      const length = combined.readUInt32BE(offset)
      if (length < 1 || length > MAX_FRAME_BYTES) {
        failWorker(worker, new Error('sudo worker returned an invalid frame size'))
        combined.fill(0)
        return
      }
      if (combined.length - offset < length + 4) break
      const frame = Buffer.from(combined.subarray(offset + 4, offset + 4 + length))
      offset += length + 4
      const type = frame[0]
      const payload = frame.subarray(1)
      if (type === 1) {
        try { routeMessage(worker, JSON.parse(payload.toString('utf8'))) }
        catch { failWorker(worker, new Error('sudo worker returned invalid JSON')) }
      } else if (type === 3) {
        const idLength = payload[0]
        if (!Number.isInteger(idLength) || idLength <= 0 || payload.length < idLength + 2) {
          failWorker(worker, new Error('sudo worker output frame is malformed'))
        } else {
          const requestId = payload.subarray(1, 1 + idLength).toString('utf8')
          const streamId = payload[1 + idLength]
          const request = worker.requests.get(requestId)
          if (request && (streamId === 0 || streamId === 1)) request.captures[streamId].append(payload.subarray(2 + idLength))
        }
      } else {
        failWorker(worker, new Error(`sudo worker returned unknown frame type ${type}`))
      }
      frame.fill(0)
      if (worker.failed) break
    }
    if (!worker.failed) worker.inputBuffer = Buffer.from(combined.subarray(offset))
    combined.fill(0)
  }
  async function writeBytes(worker, frame) {
    if (worker.failed) throw worker.failed
    const current = worker.writeTail.then(() => new Promise((resolve, reject) => {
      if (!worker.stdin || worker.stdin.destroyed) return reject(new Error('sudo worker input is closed'))
      worker.stdin.write(frame, (error) => error ? reject(error) : resolve())
    }))
    worker.writeTail = current.catch(() => {})
    try { await current } finally { frame.fill(0) }
  }
  async function sendJson(worker, message) {
    const frame = encodeJson(message)
    await writeBytes(worker, frame)
  }
  async function sendPassword(worker, password) {
    const frame = encodePassword(password)
    password.fill(0)
    await writeBytes(worker, frame)
  }

  async function createWorker(owner, signal) {
    if (disposing) throw new Error('sudo worker manager is shutting down')
    const existing = workers.get(owner)
    if (existing && !existing.failed && !existing.closed) return existing
    const inProgress = creating.get(owner)
    if (inProgress) return inProgress
    const ownerController = new AbortController()
    ownerControllers.set(owner, ownerController)
    const scopeSignal = AbortSignal.any([lifecycle.signal, ownerController.signal])
    const lookupSignal = signal ? AbortSignal.any([signal, scopeSignal]) : scopeSignal
    const work = (async () => {
      try {
        const node = await ctx.subprocess.resolveExecutable(process.execPath, undefined, lookupSignal)
        signal?.throwIfAborted()
        scopeSignal.throwIfAborted()
        const workerPath = fileURLToPath(new URL('./sudo-session-worker.js', import.meta.url))
        const handle = ctx.subprocess.spawn({
          argv: [node, workerPath],
          cwd: process.cwd(),
          stdio: { stdin: 'pipe', stdout: 'pipe', stderr: 'ignore' },
          graceMs: 2000,
          signal: scopeSignal,
        })
        if (disposing || scopeSignal.aborted) {
          handle.terminate()
          await handle.done.catch(() => {})
          throw scopeSignal.reason ?? new Error('sudo worker creation cancelled')
        }
        if (!handle.stdin || !handle.stdout) {
          handle.terminate()
          await handle.done.catch(() => {})
          throw new Error('sudo worker control pipes are unavailable')
        }
        const worker = {
          owner, handle, stdin: handle.stdin, stdout: handle.stdout,
          pending: new Map(), requests: new Map(), inputBuffer: Buffer.alloc(0),
          writeTail: Promise.resolve(), failed: undefined, closed: false, busy: false,
        }
        workers.set(owner, worker)
        worker.stdout.on('data', (chunk) => parseFrames(worker, Buffer.from(chunk)))
        worker.stdout.once('error', (error) => failWorker(worker, error))
        worker.stdout.once('end', () => {
          if (!worker.closed) failWorker(worker, new Error('sudo worker exited unexpectedly'))
        })
        void handle.done.then((outcome) => {
          if (!worker.closed) failWorker(worker, new Error(`sudo worker exited (${String(outcome.exitCode ?? outcome.signal)})`))
          if (workers.get(owner) === worker) workers.delete(owner)
        }, (error) => {
          failWorker(worker, error)
          if (workers.get(owner) === worker) workers.delete(owner)
        })
        return worker
      } finally {
        if (ownerControllers.get(owner) === ownerController) ownerControllers.delete(owner)
      }
    })().finally(() => creating.delete(owner))
    creating.set(owner, work)
    return work
  }

  async function saveCapture(capture, streamName, signal) {
    if (capture.totalBytes === 0) return { file: null, truncated: false, deliveryError: false }
    if (capture.failed) return { file: null, truncated: true, deliveryError: true }
    const name = capture.truncated ? `sudo-${streamName}-tail-truncated.log` : `sudo-${streamName}.log`
    try {
      const file = await ctx.attachments.saveFileStream({ name, data: capture.stream(), signal })
      return { file, truncated: capture.truncated, deliveryError: false }
    } catch {
      return { file: null, truncated: true, deliveryError: true }
    }
  }

  async function execute(owner, request, { signal, askForPassword, onExecuting }) {
    if (!owner) throw new Error('stable sudo authentication requires an owning Agent')
    const worker = await createWorker(owner, signal)
    if (worker.busy) throw new Error('a sudo command is already active for this Agent')
    worker.busy = true
    const requestId = randomUUID()
    let directory
    let captures = []
    let queue
    let aborting = false
    const onAbort = () => {
      aborting = true
      void sendJson(worker, { type: 'cancel', requestId }).catch(() => {})
    }
    try {
      directory = await mkdtemp(join(tmpdir(), `dsh-sudo-output-${requestId}-`))
      captures = [
        new RingCapture(directory, 'stdout', request.maxOutputFileBytes, request.maxInlineOutputBytes),
        new RingCapture(directory, 'stderr', request.maxOutputFileBytes, request.maxInlineOutputBytes),
      ]
      queue = createQueue()
      worker.pending.set(requestId, queue)
      worker.requests.set(requestId, { captures })
      signal?.addEventListener('abort', onAbort, { once: true })
      await sendJson(worker, { type: 'execute', requestId, ...request })
      let message
      while (message === undefined) {
        const next = await queue.next()
        if (next.type === 'password-needed') {
          const password = await askForPassword()
          await sendPassword(worker, password)
        } else if (next.type === 'executing') {
          onExecuting?.()
        } else if (next.type === 'result') {
          message = next
        } else if (next.type === 'worker-error') {
          throw new Error(next.message || 'sudo worker failed')
        }
      }
      if (aborting || signal?.aborted) throw signal?.reason ?? new Error('sudo request cancelled')
      for (const capture of captures) capture.close()
      if (message.authFailed) {
        return {
          outputMode: 'inline', stdout: '', stderr: message.message || 'sudo password authentication failed.',
          stdoutFile: null, stderrFile: null, totalOutputBytes: 0, outputTruncated: false,
          deliveryError: '', exitCode: String(message.exitCode ?? 1), signal: message.signal ?? '',
        }
      }
      if (message.message && message.exitCode === undefined) throw new Error(message.message)

      const totalOutputBytes = captures[0].totalBytes + captures[1].totalBytes
      const captureFailed = captures.some((capture) => capture.failed)
      if (totalOutputBytes <= request.maxInlineOutputBytes && !captureFailed && !captures.some((capture) => capture.truncated)) {
        return {
          outputMode: 'inline', stdout: captures[0].inlineText(), stderr: captures[1].inlineText(),
          stdoutFile: null, stderrFile: null, totalOutputBytes, outputTruncated: false,
          deliveryError: '', exitCode: message.exitCode === null ? '' : String(message.exitCode), signal: message.signal ?? '',
        }
      }
      const [stdoutArtifact, stderrArtifact] = await Promise.all([
        saveCapture(captures[0], 'stdout', signal),
        saveCapture(captures[1], 'stderr', signal),
      ])
      const deliveryFailed = stdoutArtifact.deliveryError || stderrArtifact.deliveryError || captureFailed
      return {
        outputMode: deliveryFailed ? 'file-error' : 'files', stdout: '', stderr: '',
        stdoutFile: stdoutArtifact.file, stderrFile: stderrArtifact.file, totalOutputBytes,
        outputTruncated: stdoutArtifact.truncated || stderrArtifact.truncated || deliveryFailed,
        deliveryError: deliveryFailed ? 'One or more output files could not be delivered.' : '',
        exitCode: message.exitCode === null ? '' : String(message.exitCode), signal: message.signal ?? '',
      }
    } catch (error) {
      await sendJson(worker, { type: 'cancel', requestId }).catch(() => {})
      for (const capture of captures) capture.close()
      await disposeOwner(owner)
      throw error
    } finally {
      signal?.removeEventListener('abort', onAbort)
      worker.pending.delete(requestId)
      worker.requests.delete(requestId)
      worker.busy = false
      if (directory) await rm(directory, { recursive: true, force: true }).catch(() => {})
    }
  }

  async function disposeOwner(owner) {
    ownerControllers.get(owner)?.abort(new Error('Agent disposed during sudo worker creation'))
    const creatingWorker = creating.get(owner)
    if (creatingWorker) await creatingWorker.catch(() => {})
    const worker = workers.get(owner)
    workers.delete(owner)
    if (!worker) return
    worker.closed = true
    failWorker(worker, new Error('sudo worker disposed with its Agent'))
    worker.handle.terminate()
    await Promise.all([worker.handle.done.catch(() => {}), worker.handle.waitForExit().catch(() => {})])
  }

  async function dispose() {
    if (disposing) return
    disposing = true
    lifecycle.abort(new Error('sudo worker manager shutting down'))
    for (const controller of ownerControllers.values()) controller.abort(new Error('sudo worker manager shutting down'))
    await Promise.all([...creating.values()].map((work) => work.catch(() => {})))
    await Promise.all([...workers.keys()].map(disposeOwner))
    workers.clear()
    ownerControllers.clear()
  }

  return { execute, disposeOwner, dispose }
}
