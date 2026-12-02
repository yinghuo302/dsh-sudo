import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'

function makeHarness({ connectionAllowed = true, passwordAccepted = true, legacyConfig = undefined, output = { stdout: 'root\n', stderr: '' }, maxInlineOutputBytes = 64 * 1024, maxOutputFileBytes = 20 * 1024 * 1024, attachmentFailure = false, llmRiskReviewEnabled = false, llmAvailable = true, llmReviewResult = { risk: 'low', decision: 'allow', reason: 'The command is bounded.' }, llmReviewError = undefined } = {}) {
  let tool
  let approvalListener
  let route
  let currentLegacyConfig = legacyConfig
  let cleanup
  const spawns = []
  const passwordBytes = []
  const savedFiles = []
  const reviewCalls = []
  let attachmentIndex = 0
  const llm = {
    stream(options) {
      reviewCalls.push(options)
      return (async function* () {
        if (llmReviewError) {
          yield { type: 'finish', reason: { kind: 'error', failure: { code: 'TEST_REVIEW_ERROR', message: llmReviewError } } }
          return
        }
        const text = JSON.stringify(llmReviewResult)
        yield { type: 'block-start', index: 0, blockType: 'text' }
        yield { type: 'text-delta', index: 0, text }
        yield { type: 'block-end', index: 0, block: { type: 'text', text } }
        yield { type: 'finish', reason: { kind: 'stop' } }
      })()
    },
  }
  function saveFile(name, data) {
    const bytes = Buffer.from(data)
    const file = { attachmentId: `test-attachment-${++attachmentIndex}`, name, bytes: bytes.length }
    savedFiles.push({ file, data: bytes })
    return file
  }
  const ctx = {
    get(name) { return name === 'llm' && llmAvailable ? llm : undefined },
    tools: { register(definition) { tool = definition; return () => {} } },
    subprocess: {
      async resolveExecutable(name) { assert.equal(name, 'sudo'); return '/usr/bin/sudo' },
      spawn(spec) {
        spawns.push(spec)
        let settle
        const done = new Promise((resolve) => { settle = resolve })
        const isTargetCommand = spec.argv.includes('/usr/bin/id') && passwordAccepted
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
            callback()
            settle({ exitCode: passwordAccepted ? 0 : 1, signal: null })
          },
        } : undefined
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
  const live = { passwordWaitMs: 10000, llmRiskReviewEnabled }
  apply(ctx, {
    sudoPath: volatile('sudo'), cwd: volatile('/tmp'), timeoutMs: volatile(10000), passwordWaitMs: { get: () => live.passwordWaitMs },
    llmRiskReviewEnabled: { get: () => live.llmRiskReviewEnabled },
    maxInlineOutputBytes: volatile(maxInlineOutputBytes), maxOutputFileBytes: volatile(maxOutputFileBytes),
  })
  return {
    tool,
    get approvalListener() { return approvalListener },
    get route() { return route },
    spawns,
    passwordBytes,
    savedFiles,
    reviewCalls,
    live,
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
async function executeWithPassword(harness, args, callId, password = 'test-secret', agent = undefined) {
  const execution = harness.tool.execute({ description: 'Run the test command.', ...args }, { callId, signal: new AbortController().signal, ...(agent ? { agent } : {}) })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal((await getState(harness, callId)).state, 'password')
  const response = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from(password)), response)
  assert.equal(response.status, 200)
  return execution
}
function testAgent() {
  return {
    id: 'test-session',
    session: { requestHeader: () => ({ config: { provider: 'test-provider', model: 'test-reviewer' } }) },
  }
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
    llmRiskReviewEnabled: volatile(false),
    maxInlineOutputBytes: volatile(64 * 1024), maxOutputFileBytes: volatile(20 * 1024 * 1024),
  }), /invalid tool output schema/)
  assert.equal(routeDisposed, true)
})

test('command description is required and bounded before any sudo process starts', async () => {
  const harness = makeHarness()
  await assert.rejects(harness.tool.execute({ command: ['/usr/bin/id'] }, {
    callId: 'call-missing-description', signal: new AbortController().signal,
  }), /description must be a non-empty/)
  await assert.rejects(harness.tool.execute({ description: 'x'.repeat(1001), command: ['/usr/bin/id'] }, {
    callId: 'call-long-description', signal: new AbortController().signal,
  }), /description must be a non-empty/)
  assert.equal(harness.spawns.length, 0)
  assert.equal(harness.reviewCalls.length, 0)
  harness.cleanup()
})

test('password card replaces separate approval and rejection stops before sudo', async () => {
  const harness = makeHarness()
  assert.equal(harness.approvalListener, undefined)
  const callId = 'call-user-reject'
  const execution = harness.tool.execute({ description: 'Show the current identity.', command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal((await getState(harness, callId)).state, 'password')
  const response = responseCapture()
  await harness.route.handler(request('DELETE', callId), response)
  assert.equal(response.status, 200)
  assert.deepEqual(JSON.parse(response.body), { rejected: true })
  await assert.rejects(execution, /sudo request rejected by user/)
  assert.equal(harness.spawns.length, 0)
  harness.cleanup()
})

test('LLM risk review uses the active model route and still requires password confirmation', async () => {
  const review = { risk: 'medium', decision: 'allow', reason: 'The command is narrow but changes system state.' }
  const harness = makeHarness({ llmRiskReviewEnabled: true, llmReviewResult: review })
  const callId = 'call-risk-review-allow'
  const agent = testAgent()
  const args = { description: 'Show the current identity.', command: ['/usr/bin/id', '-un'], cwd: '/tmp' }
  const execution = harness.tool.execute(args, { callId, signal: new AbortController().signal, agent })
  await new Promise((resolve) => setImmediate(resolve))
  const state = await getState(harness, callId)
  assert.equal(state.state, 'password')
  assert.deepEqual(state.riskReview, { enabled: true, status: 'approved', ...review, provider: 'test-provider', model: 'test-reviewer' })
  assert.equal(harness.spawns.length, 0)
  assert.equal(harness.reviewCalls.length, 1)
  const llmRequest = harness.reviewCalls[0]
  assert.equal(llmRequest.provider, 'test-provider')
  assert.equal(llmRequest.model, 'test-reviewer')
  assert.equal(llmRequest.temperature, 0)
  assert.deepEqual(JSON.parse(llmRequest.messages[0].content[0].text), {
    description: args.description, command: args.command, cwd: args.cwd,
  })
  assert.equal(JSON.stringify(llmRequest).includes('test-secret'), false)

  const passwordResponse = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), passwordResponse)
  assert.equal(passwordResponse.status, 200)
  const result = await execution
  assert.equal(result.executionStatus, 'completed')
  assert.deepEqual(result.riskReview, state.riskReview)
  assert.equal(result.exitCode, '0')
  harness.cleanup()
})

test('LLM high-risk denial blocks sudo; invalid or unavailable review fails closed', async () => {
  const denied = makeHarness({ llmRiskReviewEnabled: true, llmReviewResult: { risk: 'high', decision: 'deny', reason: 'The command may destroy unrelated data.' } })
  const deniedResult = await denied.tool.execute({ description: 'Clean temporary files.', command: ['/usr/bin/id'], cwd: '/tmp' }, {
    callId: 'call-risk-denied', signal: new AbortController().signal, agent: testAgent(),
  })
  assert.equal(deniedResult.executionStatus, 'risk-denied')
  assert.equal(deniedResult.riskReview.risk, 'high')
  assert.equal(deniedResult.riskReview.decision, 'deny')
  assert.equal(denied.spawns.length, 0)
  assert.equal(denied.passwordBytes.length, 0)
  denied.cleanup()

  const malformed = makeHarness({ llmRiskReviewEnabled: true, llmReviewResult: { risk: 'high', decision: 'allow', reason: 'Unsafe allow.' } })
  const malformedResult = await malformed.tool.execute({ description: 'Do an operation.', command: ['/usr/bin/id'] }, {
    callId: 'call-risk-invalid', signal: new AbortController().signal, agent: testAgent(),
  })
  assert.equal(malformedResult.executionStatus, 'risk-error')
  assert.equal(malformedResult.riskReview.status, 'failed')
  assert.equal(malformed.spawns.length, 0)
  malformed.cleanup()

  const apiError = makeHarness({ llmRiskReviewEnabled: true, llmReviewError: 'provider offline' })
  const apiErrorResult = await apiError.tool.execute({ description: 'Do an operation.', command: ['/usr/bin/id'] }, {
    callId: 'call-risk-api-error', signal: new AbortController().signal, agent: testAgent(),
  })
  assert.equal(apiErrorResult.executionStatus, 'risk-error')
  assert.equal(apiErrorResult.riskReview.status, 'failed')
  assert.match(apiErrorResult.riskReview.reason, /TEST_REVIEW_ERROR/)
  assert.equal(apiError.spawns.length, 0)
  apiError.cleanup()

  const unavailable = makeHarness({ llmRiskReviewEnabled: true, llmAvailable: false })
  const unavailableResult = await unavailable.tool.execute({ description: 'Do an operation.', command: ['/usr/bin/id'] }, {
    callId: 'call-risk-unavailable', signal: new AbortController().signal, agent: testAgent(),
  })
  assert.equal(unavailableResult.executionStatus, 'risk-error')
  assert.match(unavailableResult.riskReview.reason, /LLM service is unavailable/)
  assert.equal(unavailable.spawns.length, 0)
  unavailable.cleanup()
})

test('risk switch is read for each new call without re-registering the tool', async () => {
  const harness = makeHarness({ llmRiskReviewEnabled: false })
  const args = { description: 'Show identity.', command: ['/usr/bin/id'] }
  const first = await executeWithPassword(harness, args, 'live-off')
  assert.equal(first.riskReview.status, 'skipped')
  harness.live.llmRiskReviewEnabled = true
  const second = await executeWithPassword(harness, args, 'live-on', 'test-secret', testAgent())
  assert.equal(second.riskReview.status, 'approved')
  assert.equal(harness.reviewCalls.length, 1)
  harness.cleanup()
})

test('password wait can time out or wait indefinitely until cancellation', async () => {
  const harness = makeHarness()
  assert.equal(harness.tool.timeoutMs, undefined)
  harness.live.passwordWaitMs = 10
  await assert.rejects(harness.tool.execute({ description: 'Show identity.', command: ['/usr/bin/id'] }, {
    callId: 'wait-timeout', signal: new AbortController().signal,
  }), /timed out/)
  harness.live.passwordWaitMs = 0
  const controller = new AbortController()
  const pending = harness.tool.execute({ description: 'Show identity.', command: ['/usr/bin/id'] }, {
    callId: 'wait-forever', signal: controller.signal,
  })
  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal((await getState(harness, 'wait-forever')).state, 'password')
  controller.abort()
  await assert.rejects(pending, /cancelled/)
  assert.equal(harness.spawns.length, 0)
  harness.cleanup()
})

test('valid password runs the approved command directly and is never persisted or returned', async () => {
  const harness = makeHarness()
  assert.deepEqual(harness.tool.parameters.required, ['command', 'description'])
  assert.match(harness.tool.parameters.properties.description.description, /intended effect/)
  const callId = 'call-test-1'
  const execution = harness.tool.execute({ description: 'Show the current identity.', command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal })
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
  assert.equal(result.executionStatus, 'completed')
  assert.equal(result.riskReview.status, 'skipped')
  assert.equal(harness.reviewCalls.length, 0)
  assert.equal(result.exitCode, '0')
  assert.equal(JSON.stringify(result).includes('test-secret'), false)
  assert.equal(harness.spawns.some(({ argv }) => argv.includes('/bin/sh')), false)
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [
    ['-k', '-S', '-p', '', '--', '/usr/bin/id', '-un'],
  ])
  assert.equal(harness.passwordBytes.length, 1)
  assert.equal(harness.passwordBytes[0].toString(), 'test-secret\n')
  harness.cleanup()
})

test('every invocation asks for a fresh password, even after a successful previous command', async () => {
  const harness = makeHarness()
  async function run(callId) {
    const execution = harness.tool.execute({ description: 'Show the current identity.', command: ['/usr/bin/id', '-un'] }, { callId, signal: new AbortController().signal })
    await new Promise((resolve) => setImmediate(resolve))
    assert.equal((await getState(harness, callId)).state, 'password')
    const response = responseCapture()
    await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), response)
    assert.equal(response.status, 200)
    return execution
  }

  const first = await run('call-fresh-password-1')
  assert.equal((await first).exitCode, '0')
  const second = await run('call-fresh-password-2')
  assert.equal((await second).exitCode, '0')
  assert.equal(harness.passwordBytes.length, 2)
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [
    ['-k', '-S', '-p', '', '--', '/usr/bin/id', '-un'],
    ['-k', '-S', '-p', '', '--', '/usr/bin/id', '-un'],
  ])
  harness.cleanup()
})

test('the combined default inline output limit is 64 KiB and can be raised in configuration', async () => {
  const chunk = 'x'.repeat(32 * 1024)
  const harness = makeHarness({ output: { stdout: chunk, stderr: chunk } })
  const result = await executeWithPassword(harness, { description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, 'call-inline-limit')
  assert.equal(result.outputMode, 'inline')
  assert.equal(result.totalOutputBytes, 64 * 1024)
  assert.equal(harness.savedFiles.length, 0)
  harness.cleanup()

  const raised = makeHarness({ maxInlineOutputBytes: 128 * 1024, output: { stdout: 'y'.repeat(70 * 1024), stderr: '' } })
  const raisedResult = await executeWithPassword(raised, { description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, 'call-inline-raised')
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
    const result = await executeWithPassword(harness, { description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, 'call-file-output')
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
    output: { stdout: { text: 'tail-only', nextOffset: 21 * 1024 * 1024, lossy: true }, stderr: '' },
  })
  const result = await executeWithPassword(harness, { description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, 'call-file-cap')
  assert.equal(result.outputMode, 'files')
  assert.equal(result.outputTruncated, true)
  assert.equal(result.stdoutFile.name, 'sudo-stdout-tail-truncated.log')
  assert.equal(harness.savedFiles[0].data.toString(), 'tail-only')
  harness.cleanup()
})

test('attachment failure returns a bounded error summary instead of overflowing inline output', async () => {
  const harness = makeHarness({
    attachmentFailure: true,
    output: { stdout: { text: 'tail'.repeat(1000), nextOffset: 70 * 1024, lossy: true }, stderr: '' },
  })
  const result = await executeWithPassword(harness, { description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, 'call-attachment-failure')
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
  const execution = harness.tool.execute({ description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  const response = responseCapture()
  await harness.route.handler(request('POST', callId, Buffer.from('test-secret')), response)
  assert.equal(response.status, 200)
  const result = await execution
  assert.equal(result.exitCode, '1')
  assert.equal(result.stdout, '')
  assert.deepEqual(harness.spawns.map(({ argv }) => argv.slice(1)), [['-k', '-S', '-p', '', '--', '/usr/bin/id']])
  harness.cleanup()
})

test('browser GET without Origin can poll, while cross-site and originless mutations are rejected', async () => {
  const harness = makeHarness()
  const callId = 'call-browser-headers'
  const execution = harness.tool.execute({ description: 'Show identity.', command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  for (const site of ['same-origin', undefined, 'none']) {
    const req = request('GET', callId)
    delete req.headers.origin
    if (site === undefined) delete req.headers['sec-fetch-site']
    else req.headers['sec-fetch-site'] = site
    const res = responseCapture()
    await harness.route.handler(req, res)
    assert.equal(res.status, 200)
    assert.equal(JSON.parse(res.body).state, 'password')
  }
  for (const [method, site] of [['GET', 'cross-site'], ['GET', 'same-site'], ['POST', 'same-origin'], ['DELETE', 'same-origin']]) {
    const req = request(method, callId, Buffer.from('test-secret'))
    delete req.headers.origin
    req.headers['sec-fetch-site'] = site
    const res = responseCapture()
    await harness.route.handler(req, res)
    assert.equal(res.status, 403, `${method} ${site}`)
  }
  const crossOrigin = request('GET', callId)
  crossOrigin.headers.origin = 'https://attacker.example'
  const res = responseCapture()
  await harness.route.handler(crossOrigin, res)
  assert.equal(res.status, 403)
  assert.equal(harness.spawns.length, 0)
  harness.cleanup()
  await assert.rejects(execution)
})

test('untrusted requests cannot poll, reject, or submit a pending password', async () => {
  const harness = makeHarness({ connectionAllowed: false })
  const callId = 'call-denied'
  const pendingExecution = harness.tool.execute({ description: 'Run a harmless identity check.', command: ['/usr/bin/id'] }, { callId, signal: new AbortController().signal })
  await new Promise((resolve) => setImmediate(resolve))
  const res = responseCapture()
  await harness.route.handler({ ...request('GET', callId), headers: { origin: 'http://localhost', host: 'localhost' } }, res)
  assert.equal(res.status, 401)
  const rejectResponse = responseCapture()
  await harness.route.handler({ ...request('DELETE', callId), headers: { origin: 'http://localhost', host: 'localhost' } }, rejectResponse)
  assert.equal(rejectResponse.status, 401)
  harness.cleanup()
  await assert.rejects(pendingExecution)
})
