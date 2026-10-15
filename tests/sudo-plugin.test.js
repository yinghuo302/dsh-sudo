import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { apply } from '../index.js'

function workerFrame(type, payload) {
  const frame = Buffer.alloc(5 + payload.length)
  frame.writeUInt32BE(payload.length + 1, 0)
  frame[4] = type
  payload.copy(frame, 5)
  return frame
}
function workerJson(stream, value) {
  stream.write(workerFrame(1, Buffer.from(JSON.stringify(value))))
}
function workerOutput(stream, requestId, streamId, bytes) {
  const id = Buffer.from(requestId)
  const payload = Buffer.alloc(2 + id.length + bytes.length)
  payload[0] = id.length
  id.copy(payload, 1)
  payload[1 + id.length] = streamId
  bytes.copy(payload, 2 + id.length)
  stream.write(workerFrame(3, payload))
}

function makeHarness({ connectionAllowed = true, passwordAccepted = true, timestampValid = false, legacyConfig = undefined, output = { stdout: 'root\n', stderr: '' }, maxInlineOutputBytes = 64 * 1024, maxOutputFileBytes = 20 * 1024 * 1024, attachmentFailure = false } = {}) {
  let tool
  let approvalListener
  let route
  let currentLegacyConfig = legacyConfig
  let cleanup
  const spawns = []
  const helperRequests = []
  const passwordBytes = []
  const savedFiles = []
  const agent = { id: 'agent-test' }
  let attachmentIndex = 0
  function saveFile(name, data) {
    const bytes = Buffer.from(data)
    const file = { attachmentId: `test-attachment-${++attachmentIndex}`, name, bytes: bytes.length }
    savedFiles.push({ file, data: bytes })
    return file
  }
  const ctx = {
    tools: { register(definition) { tool = definition; return () => {} } },
    subprocess: {
      async resolveExecutable(name) {
        if (name === 'sudo') return '/usr/bin/sudo'
        if (name === process.execPath) return process.execPath
        throw new Error(`unexpected executable lookup: ${name}`)
      },
      spawn(spec) {
        spawns.push(spec)
        assert.ok(spec.argv[1].endsWith('/sudo-session-worker.js'))
        assert.deepEqual(spec.stdio, { stdin: 'pipe', stdout: 'pipe', stderr: 'ignore' })
        let settle
        const done = new Promise((resolve) => { settle = resolve })
        const stdin = new PassThrough()
        const stdout = new PassThrough()
        const worker = { timestamp: timestampValid, request: undefined, input: Buffer.alloc(0), closed: false }
        async function outputBytes(name) {
          const value = output[name]
          if (typeof value === 'string') return Buffer.from(value)
          if (Buffer.isBuffer(value)) return Buffer.from(value)
          if (value?.spillPath) return readFile(value.spillPath)
          if (typeof value?.text === 'string') return Buffer.from(value.text)
          return Buffer.alloc(0)
        }
        async function finishCommand(request) {
          const stdoutData = await outputBytes('stdout')
          const stderrData = await outputBytes('stderr')
          for (let offset = 0; offset < stdoutData.length; offset += 32 * 1024) {
            workerOutput(stdout, request.requestId, 0, stdoutData.subarray(offset, Math.min(offset + 32 * 1024, stdoutData.length)))
          }
          for (let offset = 0; offset < stderrData.length; offset += 32 * 1024) {
            workerOutput(stdout, request.requestId, 1, stderrData.subarray(offset, Math.min(offset + 32 * 1024, stderrData.length)))
          }
          workerJson(stdout, { type: 'result', requestId: request.requestId, exitCode: 0, signal: null })
          worker.request = undefined
        }
        async function acceptFrame(frame) {
          const type = frame[0]
          const payload = frame.subarray(1)
          if (type === 1) {
            const message = JSON.parse(payload.toString('utf8'))
            if (message.type === 'execute') {
              helperRequests.push(message)
              worker.request = message
              if (worker.timestamp) await finishCommand(message)
              else workerJson(stdout, { type: 'password-needed', requestId: message.requestId })
            } else if (message.type === 'cancel') {
              workerJson(stdout, { type: 'result', requestId: message.requestId, cancelled: true, message: 'cancelled' })
              worker.request = undefined
            }
          } else if (type === 2) {
            const secret = Buffer.from(payload)
            passwordBytes.push(Buffer.from(secret))
            assert.equal(secret.toString('utf8'), 'test-secret')
            secret.fill(0)
            if (passwordAccepted && worker.request) {
              worker.timestamp = true
              await finishCommand(worker.request)
            } else if (worker.request) {
              workerJson(stdout, { type: 'result', requestId: worker.request.requestId, authFailed: true, exitCode: 1, signal: null, message: 'sudo password authentication failed.' })
              worker.request = undefined
            }
          }
          frame.fill(0)
        }
        let inputBuffer = Buffer.alloc(0)
        stdin.on('data', (chunk) => {
          inputBuffer = Buffer.concat([inputBuffer, chunk])
          while (inputBuffer.length >= 5) {
            const size = inputBuffer.readUInt32BE(0)
            if (inputBuffer.length < size + 4) break
            const frame = Buffer.from(inputBuffer.subarray(4, size + 4))
            const remaining = Buffer.from(inputBuffer.subarray(size + 4))
            inputBuffer.fill(0)
            inputBuffer = remaining
            void acceptFrame(frame)
          }
        })
        return {
          stdin,
          stdout,
          done,
          terminate() {
            if (worker.closed) return
            worker.closed = true
            stdin.destroy()
            stdout.end()
            settle({ exitCode: null, signal: 'SIGTERM' })
          },
          waitForExit() { return done },
        }
      },
    },
    attachments: {
      async saveFile({ name, data }) {
        if (attachmentFailure) throw new Error('storage unavailable')
        return saveFile(name, data)
      },
      async saveFileStream({ name, data }) {
        if (attachmentFailure) throw new Error('storage unavailable')
        const chunks = []
        for await (const chunk of data) chunks.push(Buffer.from(chunk))
        return saveFile(name, Buffer.concat(chunks))
      },
    },
    connection: { requestRejection({ headers }) { return connectionAllowed && headers.authorization === 'harness-token' ? undefined : 401 } },
    configEditor: {
      configuration() { return currentLegacyConfig ? [{ entry: { id: 'include:dsh-sudo-approval' }, inherited: {}, override: currentLegacyConfig }] : [] },
      async edit(_entry, change) { currentLegacyConfig = change(currentLegacyConfig, {}) },
    },
    logger: { warn() {} },
    webServer: { register(value) { route = value; return () => {} } },
    on(name, listener) {
      if (name === 'tools/pre-execute') { approvalListener = listener; return () => {} }
      if (name === 'agent/disposed') return () => {}
      throw new Error(`unexpected event registration: ${name}`)
    },
    effect(setup) { cleanup = setup() },
  }
  const volatile = (value) => ({ get: () => value })
  apply(ctx, {
    sudoPath: volatile('sudo'), cwd: volatile('/tmp'), timeoutMs: volatile(10000), passwordWaitMs: volatile(10000),
    maxInlineOutputBytes: volatile(maxInlineOutputBytes), maxOutputFileBytes: volatile(maxOutputFileBytes),
  })
  return {
    tool,
    get approvalListener() { return approvalListener },
    get route() { return route },
    agent,
    spawns,
    helperRequests,
    passwordBytes,
    savedFiles,
    get legacyConfig() { return currentLegacyConfig },
    cleanup,
  }
}

function responseCapture() {
  return {
    status: undefined,
    headers: undefined,
    body: '',
    writeHead(status, headers) { this.status = status; this.headers = headers },
    end(body = '') { this.body = body },
  }
}
function request(method, callId, body) {
  return {
    method,
    url: `/api/dsh-sudo/secret-v2?callId=${encodeURIComponent(callId)}`,
    headers: { origin: 'http://localhost', host: 'localhost', 'sec-fetch-site': 'same-origin', authorization: 'harness-token', ...(method === 'POST' ? { 'content-type': 'application/octet-stream' } : {}) },
    async *[Symbol.asyncIterator]() { if (body) yield body },
  }
}
async function getState(harness, callId) {
  const res = responseCapture()
  await harness.route.handler(request('GET', callId), res)
  return { status: res.status, ...JSON.parse(res.body) }
}
async function waitForState(harness, callId, expected) {
  for (let attempt = 0; attempt < 200; attempt++) {
    const value = await getState(harness, callId)
    if (value.state === expected) return value
    if (value.state === 'closed') throw new Error(`sudo call ${callId} closed before ${expected}`)
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  throw new Error(`sudo call ${callId} did not reach ${expected}`)
}
async function executeWithPassword(harness, args, callId, password = 'test-secret') {
  const execution = harness.tool.execute(args, { callId, signal: new AbortController().signal, agent: harness.agent })
  await waitForState(harness, callId, 'password')
  const response = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from(password)), response)
  assert.equal(response.status, 200)
  return execution
}

test('upgrade removes the obsolete ciphertext key without reading or logging its value', async () => {
  const harness = makeHarness({ legacyConfig: { sudoPasswordCiphertext: 'opaque-ciphertext', sudoPath: 'sudo' } })
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(harness.legacyConfig, { sudoPath: 'sudo' })
  await harness.cleanup()
})

test('tool registration failure cleans up the already registered password route', () => {
  let routeDisposed = false
  const ctx = {
    tools: { register() { throw new Error('invalid tool output schema') } },
    subprocess: {},
    webServer: { register() { return () => { routeDisposed = true } } },
    connection: {},
    configEditor: { configuration() { return [] } },
    attachments: {},
    logger: { warn() {} },
    on() { return () => {} },
    effect() {},
  }
  const volatile = (value) => ({ get: () => value })
  assert.throws(() => apply(ctx, {
    sudoPath: volatile('sudo'), cwd: volatile('/tmp'), timeoutMs: volatile(10000), passwordWaitMs: volatile(10000),
    maxInlineOutputBytes: volatile(64 * 1024), maxOutputFileBytes: volatile(20 * 1024 * 1024),
  }), /invalid tool output schema/)
  assert.equal(routeDisposed, true)
})

test('separate one-time approval is required for sudo tool dispatch', async () => {
  const harness = makeHarness()
  const args = { command: ['/usr/bin/id', '-un'] }
  const decision = harness.approvalListener({ name: 'sudo_execute', arguments: args }, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'ask')
  assert.match(decision.reason, /id/)
  await harness.cleanup()
})

test('password reaches only the persistent auth worker, never argv or command stdin', async () => {
  const harness = makeHarness()
  const callId = 'call-test-1'
  const execution = harness.tool.execute({ command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal, agent: harness.agent })
  await waitForState(harness, callId, 'password')

  const postRes = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), postRes)
  assert.equal(postRes.status, 200)
  assert.deepEqual(JSON.parse(postRes.body), { accepted: true })

  const result = await execution
  assert.equal(result.outputMode, 'inline')
  assert.equal(result.stdout, 'root\n')
  assert.equal(result.stderr, '')
  assert.equal(result.totalOutputBytes, 5)
  assert.equal(result.stdoutFile, null)
  assert.equal(result.outputTruncated, false)
  assert.equal(result.exitCode, '0')
  assert.equal(JSON.stringify(result).includes('test-secret'), false)
  assert.equal(harness.spawns.some(({ argv }) => argv.includes('/bin/sh')), false)
  assert.equal(harness.helperRequests.length, 1)
  assert.equal(harness.helperRequests[0].sudoPath, '/usr/bin/sudo')
  assert.deepEqual(harness.helperRequests[0].command, ['/usr/bin/id', '-un'])
  assert.equal(harness.helperRequests[0].cwd, '/tmp')
  assert.equal(JSON.stringify(harness.helperRequests).includes('test-secret'), false)
  assert.equal(harness.passwordBytes.length, 1)
  assert.equal(harness.passwordBytes[0].toString(), 'test-secret')
  await harness.cleanup()
})

test('one Agent reuses its helper-owned sudo timestamp across tool calls', async () => {
  const harness = makeHarness()
  const first = await executeWithPassword(harness, { command: ['/usr/bin/id', '-un'] }, 'call-cache-first')
  assert.equal(first.exitCode, '0')
  const second = await harness.tool.execute({ command: ['/usr/bin/id', '-un'] }, {
    callId: 'call-cache-second', signal: new AbortController().signal, agent: harness.agent,
  })
  assert.equal(second.exitCode, '0')
  assert.equal(harness.passwordBytes.length, 1)
  assert.equal(harness.spawns.length, 1)
  assert.equal(harness.helperRequests.length, 2)
  assert.deepEqual(harness.helperRequests.map(({ command }) => command), [
    ['/usr/bin/id', '-un'],
    ['/usr/bin/id', '-un'],
  ])
  await harness.cleanup()
})

test('different Agents receive separate persistent sudo helpers and timestamps', async () => {
  const harness = makeHarness()
  const first = await executeWithPassword(harness, { command: ['/usr/bin/id', '-un'] }, 'call-agent-one')
  assert.equal(first.exitCode, '0')
  const secondAgent = { id: 'agent-two' }
  const secondExecution = harness.tool.execute({ command: ['/usr/bin/id', '-un'] }, {
    callId: 'call-agent-two', signal: new AbortController().signal, agent: secondAgent,
  })
  await waitForState(harness, 'call-agent-two', 'password')
  const response = responseCapture()
  await harness.route.handler(request('POST', 'call-agent-two', Buffer.from('test-secret')), response)
  assert.equal(response.status, 200)
  assert.equal((await secondExecution).exitCode, '0')
  assert.equal(harness.passwordBytes.length, 2)
  assert.equal(harness.spawns.length, 2)
  await harness.cleanup()
})

test('the combined default inline output limit is 64 KiB and can be raised in configuration', async () => {
  const chunk = 'x'.repeat(32 * 1024)
  const harness = makeHarness({ output: { stdout: chunk, stderr: chunk } })
  const result = await executeWithPassword(harness, { command: ['/usr/bin/id'] }, 'call-inline-limit')
  assert.equal(result.outputMode, 'inline')
  assert.equal(result.totalOutputBytes, 64 * 1024)
  assert.equal(harness.savedFiles.length, 0)
  await harness.cleanup()

  const raised = makeHarness({ maxInlineOutputBytes: 128 * 1024, output: { stdout: 'y'.repeat(70 * 1024), stderr: '' } })
  const raisedResult = await executeWithPassword(raised, { command: ['/usr/bin/id'] }, 'call-inline-raised')
  assert.equal(raisedResult.outputMode, 'inline')
  assert.equal(raisedResult.totalOutputBytes, 70 * 1024)
  raised.cleanup()
})

test('output over the inline limit attaches the complete stream from byte zero, not only the overflow', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dsh-sudo-output-test-'))
  const spillPath = join(directory, 'stdout-spill.log')
  const streamHeader = Buffer.from('complete stream begins here\\n')
  const fullOutput = Buffer.concat([streamHeader, Buffer.alloc(70 * 1024 - streamHeader.length, 0x41)])
  await writeFile(spillPath, fullOutput)
  const harness = makeHarness({
    output: {
      stdout: { text: 'A'.repeat(64 * 1024), nextOffset: fullOutput.length, lossy: true, spillPath },
      stderr: 'warning\n',
    },
  })
  try {
    const result = await executeWithPassword(harness, { command: ['/usr/bin/id'] }, 'call-file-output')
    assert.equal(result.outputMode, 'files')
    assert.equal(result.stdout, '')
    assert.equal(result.stdoutFile.bytes, fullOutput.length)
    assert.equal(result.stderrFile.bytes, Buffer.byteLength('warning\n'))
    const deliveredOutput = harness.savedFiles.find(({ file }) => file.name === 'sudo-stdout.log').data
    assert.deepEqual(deliveredOutput, fullOutput)
    assert.deepEqual(deliveredOutput.subarray(0, streamHeader.length), streamHeader)
    assert.equal(result.outputTruncated, false)
    assert.deepEqual(await readFile(spillPath), fullOutput)
    const blocks = harness.tool.output.render({}, result)
    assert.equal(blocks.filter((block) => block.type === 'file').length, 2)
    assert.equal(harness.tool.presentResult({}, { content: blocks }), undefined)
  } finally {
    await harness.cleanup()
    await rm(directory, { recursive: true, force: true })
  }
})

test('output beyond the per-stream file cap marks and preserves the exact chronological tail', async () => {
  const fullOutput = Buffer.alloc(70 * 1024)
  for (let i = 0; i < fullOutput.length; i++) fullOutput[i] = i % 251
  const harness = makeHarness({
    maxOutputFileBytes: 64 * 1024,
    output: { stdout: fullOutput, stderr: '' },
  })
  const result = await executeWithPassword(harness, { command: ['/usr/bin/id'] }, 'call-file-cap')
  assert.equal(result.outputMode, 'files')
  assert.equal(result.outputTruncated, true)
  assert.equal(result.stdoutFile.name, 'sudo-stdout-tail-truncated.log')
  assert.deepEqual(harness.savedFiles[0].data, fullOutput.subarray(fullOutput.length - 64 * 1024))
  await harness.cleanup()
})

test('attachment failure returns a bounded error summary instead of overflowing inline output', async () => {
  const harness = makeHarness({
    attachmentFailure: true,
    output: { stdout: 't'.repeat(70 * 1024), stderr: '' },
  })
  const result = await executeWithPassword(harness, { command: ['/usr/bin/id'] }, 'call-attachment-failure')
  assert.equal(result.outputMode, 'file-error')
  assert.equal(result.stdout, '')
  assert.match(result.deliveryError, /could not be delivered/)
  assert.equal(result.outputTruncated, true)
  const blocks = harness.tool.output.render({}, result)
  assert.equal(blocks.filter((block) => block.type === 'file').length, 0)
  assert.ok(Buffer.byteLength(blocks[0].text) < 1024)
  await harness.cleanup()
})

test('rejected sudo password never dispatches the privileged command', async () => {
  const harness = makeHarness({ passwordAccepted: false })
  const callId = 'call-bad-password'
  const execution = harness.tool.execute({ command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal, agent: harness.agent })
  await waitForState(harness, callId, 'password')
  const response = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), response)
  assert.equal(response.status, 200)
  const result = await execution
  assert.equal(result.exitCode, '1')
  assert.equal(result.stdout, '')
  assert.equal(harness.helperRequests.length, 1)
  assert.deepEqual(harness.helperRequests[0].command, ['/usr/bin/id'])
  await harness.cleanup()
})

test('untrusted requests cannot poll or submit a pending password', async () => {
  const harness = makeHarness({ connectionAllowed: false })
  const callId = 'call-denied'
  const pendingExecution = harness.tool.execute({ command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal, agent: harness.agent })
  await new Promise((resolve) => setImmediate(resolve))
  const res = responseCapture()
  await harness.route.handler({ ...request('GET', callId), headers: { origin: 'http://localhost', host: 'localhost' } }, res)
  assert.equal(res.status, 401)
  await harness.cleanup()
  await assert.rejects(pendingExecution)
})
