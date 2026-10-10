import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'

function makeHarness({ connectionAllowed = true, timestampValid = false, passwordAccepted = true, legacyConfig = undefined, output = { stdout: 'root\n', stderr: '' }, maxInlineOutputBytes = 64 * 1024, maxOutputFileBytes = 20 * 1024 * 1024, attachmentFailure = false } = {}) {
  let tool
  let approvalListener
  let route
  let timestamp = timestampValid
  let currentLegacyConfig = legacyConfig
  let cleanup
  const spawns = []
  const passwordBytes = []
  const savedFiles = []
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
      async resolveExecutable(name) { assert.equal(name, 'sudo'); return '/usr/bin/sudo' },
      spawn(spec) {
        spawns.push(spec)
        let settle
        const done = new Promise((resolve) => { settle = resolve })
        const needsPassword = spec.stdio.stdin === 'pipe'
        const isTargetCommand = spec.argv.includes('/usr/bin/id') && (!needsPassword || passwordAccepted)
        const streamRead = (name) => {
          if (!isTargetCommand) return { text: '', nextOffset: 0, lossy: false }
          const value = output[name]
          if (typeof value === 'string') return { text: value, nextOffset: Buffer.byteLength(value), lossy: false }
          return value ?? { text: '', nextOffset: 0, lossy: false }
        }
        const stdout = streamRead('stdout')
        const stderr = streamRead('stderr')
        const stdin = spec.stdio.stdin === 'pipe' ? {
          once() {}, removeListener() {},
          end(chunk, callback) {
            const bytes = Buffer.from(chunk)
            passwordBytes.push(Buffer.from(bytes))
            assert.deepEqual(bytes, Buffer.from('test-secret\n'))
            bytes.fill(0)
            timestamp = passwordAccepted
            callback()
            settle({ exitCode: passwordAccepted ? 0 : 1, signal: null })
          },
        } : undefined
        if (spec.stdio.stdin !== 'pipe') {
          const validating = spec.argv.includes('-v')
          const offline = spec.argv.includes('-n')
          settle({ exitCode: !validating || timestamp || !offline ? 0 : 1, signal: null })
        }
        return {
          stdin,
          done,
          collected: {
            stdout: { readFrom() { return stdout } },
            stderr: { readFrom() { return stderr } },
          },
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
    on(name, listener) { assert.equal(name, 'tools/pre-execute'); approvalListener = listener; return () => {} },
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
    spawns,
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

test('upgrade removes the obsolete ciphertext key without reading or logging its value', async () => {
  const harness = makeHarness({ legacyConfig: { sudoPasswordCiphertext: 'opaque-ciphertext', sudoPath: 'sudo' } })
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(harness.legacyConfig, { sudoPath: 'sudo' })
  harness.cleanup()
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
  harness.cleanup()
})

test('valid password runs the approved command directly and is never persisted or returned', async () => {
  const harness = makeHarness()
  const callId = 'call-test-1'
  const execution = harness.tool.execute({ command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal((await getState(harness, callId)).state, 'password')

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
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [
    ['-n', '-v'],
    ['-S', '-p', '', '--', '/usr/bin/id', '-un'],
  ])
  assert.equal(harness.passwordBytes.length, 1)
  assert.equal(harness.passwordBytes[0].toString(), 'test-secret\n')
  harness.cleanup()
})

test('valid OS sudo ticket skips password prompt but still invokes sudo noninteractively', async () => {
  const harness = makeHarness({ timestampValid: true })
  const callId = 'call-cached'
  // Establish a simulated OS-owned sudo timestamp before the plugin call.
  harness.spawns.length = 0
  const result = await harness.tool.execute({ command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal })
  assert.equal(result.outputMode, 'inline')
  assert.equal(result.stdout, 'root\n')
  assert.equal(result.stderr, '')
  assert.equal(result.totalOutputBytes, 5)
  assert.equal(result.exitCode, '0')
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [['-n', '-v'], ['-n', '--', '/usr/bin/id', '-un']])
  harness.cleanup()
})

test('the combined default inline output limit is 64 KiB and can be raised in configuration', async () => {
  const chunk = 'x'.repeat(32 * 1024)
  const harness = makeHarness({ timestampValid: true, output: { stdout: chunk, stderr: chunk } })
  const result = await harness.tool.execute({ command: ['/usr/bin/id'] }, { callId: 'call-inline-limit', signal: new AbortController().signal })
  assert.equal(result.outputMode, 'inline')
  assert.equal(result.totalOutputBytes, 64 * 1024)
  assert.equal(harness.savedFiles.length, 0)
  harness.cleanup()

  const raised = makeHarness({ timestampValid: true, maxInlineOutputBytes: 128 * 1024, output: { stdout: 'y'.repeat(70 * 1024), stderr: '' } })
  const raisedResult = await raised.tool.execute({ command: ['/usr/bin/id'] }, { callId: 'call-inline-raised', signal: new AbortController().signal })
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
    timestampValid: true,
    output: {
      stdout: { text: 'A'.repeat(64 * 1024), nextOffset: fullOutput.length, lossy: true, spillPath },
      stderr: 'warning\n',
    },
  })
  try {
    const result = await harness.tool.execute({ command: ['/usr/bin/id'] }, { callId: 'call-file-output', signal: new AbortController().signal })
    assert.equal(result.outputMode, 'files')
    assert.equal(result.stdout, '')
    assert.equal(result.stdoutFile.bytes, fullOutput.length)
    assert.equal(result.stderrFile.bytes, Buffer.byteLength('warning\n'))
    const deliveredOutput = harness.savedFiles.find(({ file }) => file.name === 'sudo-stdout.log').data
    assert.deepEqual(deliveredOutput, fullOutput)
    assert.deepEqual(deliveredOutput.subarray(0, streamHeader.length), streamHeader)
    assert.equal(result.outputTruncated, false)
    await assert.rejects(readFile(spillPath), { code: 'ENOENT' })
    const blocks = harness.tool.output.render({}, result)
    assert.equal(blocks.filter((block) => block.type === 'file').length, 2)
    assert.equal(harness.tool.presentResult({}, { content: blocks }), undefined)
  } finally {
    harness.cleanup()
    await rm(directory, { recursive: true, force: true })
  }
})

test('output beyond the per-stream file cap marks the delivered tail as truncated', async () => {
  const harness = makeHarness({
    timestampValid: true,
    output: { stdout: { text: 'tail-only', nextOffset: 21 * 1024 * 1024, lossy: true }, stderr: '' },
  })
  const result = await harness.tool.execute({ command: ['/usr/bin/id'] }, { callId: 'call-file-cap', signal: new AbortController().signal })
  assert.equal(result.outputMode, 'files')
  assert.equal(result.outputTruncated, true)
  assert.equal(result.stdoutFile.name, 'sudo-stdout-tail-truncated.log')
  assert.equal(harness.savedFiles[0].data.toString(), 'tail-only')
  harness.cleanup()
})

test('attachment failure returns a bounded error summary instead of overflowing inline output', async () => {
  const harness = makeHarness({
    timestampValid: true,
    attachmentFailure: true,
    output: { stdout: { text: 'tail'.repeat(1000), nextOffset: 70 * 1024, lossy: true }, stderr: '' },
  })
  const result = await harness.tool.execute({ command: ['/usr/bin/id'] }, { callId: 'call-attachment-failure', signal: new AbortController().signal })
  assert.equal(result.outputMode, 'file-error')
  assert.equal(result.stdout, '')
  assert.match(result.deliveryError, /could not be delivered/)
  assert.equal(result.outputTruncated, true)
  const blocks = harness.tool.output.render({}, result)
  assert.equal(blocks.filter((block) => block.type === 'file').length, 0)
  assert.ok(Buffer.byteLength(blocks[0].text) < 1024)
  harness.cleanup()
})

test('rejected sudo password never dispatches the privileged command', async () => {
  const harness = makeHarness({ passwordAccepted: false })
  const callId = 'call-bad-password'
  const execution = harness.tool.execute({ command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  const response = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), response)
  assert.equal(response.status, 200)
  const result = await execution
  assert.equal(result.exitCode, '1')
  assert.equal(result.stdout, '')
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [['-n', '-v'], ['-S', '-p', '', '--', '/usr/bin/id']])
  harness.cleanup()
})

test('untrusted requests cannot poll or submit a pending password', async () => {
  const harness = makeHarness({ connectionAllowed: false })
  const callId = 'call-denied'
  const pendingExecution = harness.tool.execute({ command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  const res = responseCapture()
  await harness.route.handler({ ...request('GET', callId), headers: { origin: 'http://localhost', host: 'localhost' } }, res)
  assert.equal(res.status, 401)
  harness.cleanup()
  await assert.rejects(pendingExecution)
})
