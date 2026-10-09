import test from 'node:test'
import assert from 'node:assert/strict'
import { apply } from '../runtime-v8.js'

function makeHarness({ connectionAllowed = true, timestampValid = false, passwordAccepted = true, legacyConfig = undefined } = {}) {
  let tool
  let approvalListener
  let route
  let timestamp = timestampValid
  let currentLegacyConfig = legacyConfig
  let cleanup
  const spawns = []
  const passwordBytes = []
  const ctx = {
    tools: { register(definition) { tool = definition; return () => {} } },
    subprocess: {
      async resolveExecutable(name) { assert.equal(name, 'sudo'); return '/usr/bin/sudo' },
      spawn(spec) {
        spawns.push(spec)
        let settle
        const done = new Promise((resolve) => { settle = resolve })
        const needsPassword = spec.stdio.stdin === 'pipe'
        const stdout = spec.argv.includes('/usr/bin/id') && (!needsPassword || passwordAccepted) ? 'root\n' : ''
        const stderr = ''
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
            stdout: { readFrom() { return { text: stdout, nextOffset: Buffer.byteLength(stdout), lossy: false } } },
            stderr: { readFrom() { return { text: stderr, nextOffset: 0, lossy: false } } },
          },
        }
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
  apply(ctx, { sudoPath: volatile('sudo'), cwd: volatile('/tmp'), timeoutMs: volatile(10000), passwordWaitMs: volatile(10000) })
  return {
    tool,
    get approvalListener() { return approvalListener },
    get route() { return route },
    spawns,
    passwordBytes,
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
    url: `/api/dsh-sudo/secret?callId=${encodeURIComponent(callId)}`,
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
  assert.deepEqual(result, { stdout: 'root\n', stderr: '', exitCode: '0', signal: '' })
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
  assert.deepEqual(result, { stdout: 'root\n', stderr: '', exitCode: '0', signal: '' })
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [['-n', '-v'], ['-n', '--', '/usr/bin/id', '-un']])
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
