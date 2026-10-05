import test from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { apply } from '../runtime-v7.js'
import { decryptSudoPassword, CIPHERTEXT_PREFIX, FIXED_AES_KEY_HEX } from '../lib/sudo-fixed-crypto.js'

async function encryptForTest(password) {
  const encoder = new TextEncoder()
  const key = await webcrypto.subtle.importKey('raw', Buffer.from(FIXED_AES_KEY_HEX, 'hex'), { name: 'AES-GCM' }, false, ['encrypt'])
  const iv = webcrypto.getRandomValues(new Uint8Array(12))
  const payload = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode('dsh-sudo-password-ciphertext:v1'), tagLength: 128 }, key, encoder.encode(password))
  return `${CIPHERTEXT_PREFIX}:${Buffer.from(iv).toString('base64url')}:${Buffer.from(payload).toString('base64url')}`
}

function makeHarness(encryptedPassword) {
  let tool
  let approvalListener
  let spawnSpec
  let toolRegistered = false
  let approvalRegistered = false
  let cleanup
  const ctx = {
    tools: { register(definition) { tool = definition; toolRegistered = true; return () => { toolRegistered = false } } },
    subprocess: {
      async resolveExecutable(name) { assert.equal(name, 'sudo'); return '/usr/bin/sudo' },
      spawn(spec) {
        spawnSpec = spec
        return {
          done: Promise.resolve({ exitCode: 0, signal: null }),
          collected: {
            stdout: { readFrom() { return { text: 'root\n', nextOffset: 5, lossy: false } } },
            stderr: { readFrom() { return { text: '', nextOffset: 0, lossy: false } } },
          },
        }
      },
    },
    get() { return undefined },
    on(event, listener) { assert.equal(event, 'tools/pre-execute'); approvalListener = listener; approvalRegistered = true; return () => { approvalRegistered = false } },
    effect(setup) { cleanup = setup() },
  }
  const volatile = (value) => ({ get: () => value })
  apply(ctx, { sudoPasswordCiphertext: volatile(encryptedPassword), sudoPath: volatile('sudo'), cwd: volatile('/tmp'), timeoutMs: volatile(10000) })
  return {
    ctx,
    get tool() { return tool },
    get approvalListener() { return approvalListener },
    get spawnSpec() { return spawnSpec },
    get toolRegistered() { return toolRegistered },
    get approvalRegistered() { return approvalRegistered },
    cleanup,
  }
}

test('AES-GCM encrypted profile value decrypts and tampering is rejected', async () => {
  const encrypted = await encryptForTest('unit-test-secret')
  assert.notEqual(encrypted, 'unit-test-secret')
  assert.equal(decryptSudoPassword(encrypted), 'unit-test-secret')
  const [prefix, iv, encodedPayload] = encrypted.split(':')
  const payload = Buffer.from(encodedPayload, 'base64url')
  payload[0] ^= 1
  const tampered = `${prefix}:${iv}:${payload.toString('base64url')}`
  assert.throws(() => decryptSudoPassword(tampered), /failed authentication/)
})

test('prompts per sudo call and passes decrypted password only through stdin', async () => {
  const harness = makeHarness(await encryptForTest('unit-test-secret'))
  assert.equal(harness.toolRegistered, true)
  assert.equal(harness.approvalRegistered, true)
  const args = { command: ['/usr/bin/id', '-un'] }
  const decision = harness.approvalListener({ name: 'sudo_execute', arguments: args, callId: 'call-1' }, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'ask')
  assert.match(decision.reason, /id/)

  const result = await harness.tool.execute(args, { signal: new AbortController().signal })
  assert.deepEqual(harness.spawnSpec.argv, ['/usr/bin/sudo', '-S', '-p', '', '--', '/usr/bin/id', '-un'])
  assert.equal(harness.spawnSpec.stdio.stdin.data, 'unit-test-secret\n')
  assert.equal(JSON.stringify(result).includes('unit-test-secret'), false)
  assert.deepEqual(result, { stdout: 'root\n', stderr: '', exitCode: '0', signal: '' })
  harness.cleanup()
  assert.equal(harness.toolRegistered, false)
  assert.equal(harness.approvalRegistered, false)
})

test('does not ask for or modify non-sudo tools', async () => {
  const harness = makeHarness('')
  const marker = { kind: 'allow' }
  assert.equal(await harness.approvalListener({ name: 'ordinary_tool' }, async () => marker), marker)
})
