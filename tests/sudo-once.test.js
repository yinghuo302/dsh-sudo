import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { runOnce } from '../sudo-once.js'

function passwordInput(value = 'test-secret\n') {
  return {
    async *[Symbol.asyncIterator]() { yield Buffer.from(value) },
  }
}
function fakeSpawn({ authExit = 0, commandExit = 0 } = {}) {
  const calls = []
  const passwords = []
  const spawn = (command, args, options) => {
    const child = new EventEmitter()
    const auth = args[0] === '-k'
    calls.push({ command, args, options, auth })
    if (auth) {
      child.stdin = {
        once(event, listener) { child.once(`stdin:${event}`, listener); return this },
        removeListener(event, listener) { child.removeListener(`stdin:${event}`, listener); return this },
        end(bytes, callback) {
          passwords.push(Buffer.from(bytes))
          callback()
          queueMicrotask(() => child.emit('close', authExit, null))
        },
      }
      return child
    }
    child.stdin = undefined
    queueMicrotask(() => child.emit('close', commandExit, null))
    return child
  }
  return { calls, passwords, spawn }
}

test('one-shot helper authenticates through sudo -v before running argv without stdin', async () => {
  const fake = fakeSpawn()
  const diagnostics = { text: '', write(value) { this.text += value } }
  const result = await runOnce({ sudoPath: '/usr/bin/sudo', command: ['/usr/bin/id', '-un'], cwd: '/tmp' }, {
    passwordInput: passwordInput(), spawnProcess: fake.spawn, stderr: diagnostics,
  })

  assert.deepEqual(result, { exitCode: 0, signal: null })
  assert.equal(fake.calls.length, 2)
  assert.deepEqual(fake.calls[0].args, ['-k', '-S', '-p', '', '-v'])
  assert.deepEqual(fake.calls[0].options.stdio, ['pipe', 'ignore', 'ignore'])
  assert.deepEqual(fake.passwords, [Buffer.from('test-secret\n')])
  assert.deepEqual(fake.calls[1].args, ['-n', '--', '/usr/bin/id', '-un'])
  assert.deepEqual(fake.calls[1].options.stdio, ['ignore', 'inherit', 'inherit'])
  assert.equal(JSON.stringify(fake.calls).includes('test-secret'), false)
  assert.equal(diagnostics.text, '')
})

test('failed password authentication never starts the privileged command', async () => {
  const fake = fakeSpawn({ authExit: 1 })
  const diagnostics = { text: '', write(value) { this.text += value } }
  const result = await runOnce({ sudoPath: '/usr/bin/sudo', command: ['/usr/bin/id'], cwd: '/tmp' }, {
    passwordInput: passwordInput(), spawnProcess: fake.spawn, stderr: diagnostics,
  })

  assert.deepEqual(result, { exitCode: 1, signal: null })
  assert.equal(fake.calls.length, 1)
  assert.match(diagnostics.text, /authentication failed/)
})
