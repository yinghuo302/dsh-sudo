import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const workerPath = fileURLToPath(new URL('../sudo-session-worker.js', import.meta.url))
const FRAME_LIMIT = 1024 * 1024

function frame(type, payload) {
  const value = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
  const result = Buffer.alloc(5 + value.length)
  result.writeUInt32BE(value.length + 1, 0)
  result[4] = type
  value.copy(result, 5)
  return result
}
function readFrames(stream) {
  let buffer = Buffer.alloc(0)
  const items = []
  const waiters = []
  let ended = false
  stream.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk])
    while (buffer.length >= 5) {
      const length = buffer.readUInt32BE(0)
      if (length < 1 || length > FRAME_LIMIT || buffer.length < length + 4) break
      const payload = Buffer.from(buffer.subarray(5, length + 4))
      const type = buffer[4]
      const rest = Buffer.from(buffer.subarray(length + 4))
      buffer.fill(0)
      buffer = rest
      const waiter = waiters.shift()
      if (waiter) waiter.resolve({ type, payload })
      else items.push({ type, payload })
    }
  })
  stream.once('end', () => {
    ended = true
    for (const waiter of waiters.splice(0)) waiter.reject(new Error('worker output ended'))
  })
  return {
    next() {
      if (items.length) return Promise.resolve(items.shift())
      if (ended) return Promise.reject(new Error('worker output ended'))
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }))
    },
  }
}
function sendJson(stdin, value) {
  return new Promise((resolve, reject) => stdin.write(frame(1, Buffer.from(JSON.stringify(value))), (error) => error ? reject(error) : resolve()))
}
function sendPassword(stdin, value) {
  return new Promise((resolve, reject) => stdin.write(frame(2, Buffer.from(value)), (error) => error ? reject(error) : resolve()))
}
async function completeRequest(reader, stdin, requestId, firstRequest) {
  const output = []
  let passwordNeeded = false
  for (;;) {
    const item = await reader.next()
    if (item.type === 3) {
      const idLength = item.payload[0]
      const id = item.payload.subarray(1, 1 + idLength).toString('utf8')
      if (id === requestId && item.payload[1 + idLength] === 0) output.push(Buffer.from(item.payload.subarray(2 + idLength)))
    } else if (item.type === 1) {
      const message = JSON.parse(item.payload.toString('utf8'))
      if (message.type === 'password-needed') {
        passwordNeeded = true
        await sendPassword(stdin, 'test-secret')
      } else if (message.type === 'result' && message.requestId === requestId) {
        return { message, output: Buffer.concat(output).toString('utf8'), passwordNeeded }
      }
    }
  }
}

test('persistent sudo worker reuses the same no-TTY PPID timestamp across requests', { timeout: 15000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dsh-sudo-worker-test-'))
  const fakeSudo = join(directory, 'fake-sudo')
  const fakeSudoSource = `#!${process.execPath}
const fs = require('node:fs')
const path = require('node:path')
const args = process.argv.slice(2)
const ticket = path.join(process.env.DSH_FAKE_SUDO_STATE, 'ticket-' + process.ppid)
if (args[0] === '-n' && args[1] === '-v') process.exit(fs.existsSync(ticket) ? 0 : 1)
if (args[0] === '-k' && args.includes('-S') && args.includes('-v')) {
  const chunks = []
  process.stdin.on('data', (chunk) => chunks.push(Buffer.from(chunk)))
  process.stdin.on('end', () => {
    const password = Buffer.concat(chunks).toString('utf8')
    for (const chunk of chunks) chunk.fill(0)
    if (password === 'test-secret\\n') {
      fs.writeFileSync(ticket, 'valid')
      process.exit(0)
    }
    process.exit(1)
  })
} else if (args[0] === '-n' && args[1] === '--') {
  if (!fs.existsSync(ticket)) {
    process.stderr.write('no PPID ticket')
    process.exit(1)
  }
  process.stdout.write(args.slice(2).join(' '))
  process.exit(0)
} else process.exit(2)
`
  await writeFile(fakeSudo, fakeSudoSource, { mode: 0o700 })
  await chmod(fakeSudo, 0o700)
  const child = spawn(process.execPath, [workerPath], {
    cwd: directory,
    env: { ...process.env, DSH_FAKE_SUDO_STATE: directory },
    stdio: ['pipe', 'pipe', 'ignore'],
  })
  const reader = readFrames(child.stdout)
  try {
    const firstId = 'worker-first-request'
    await sendJson(child.stdin, {
      type: 'execute', requestId: firstId, sudoPath: fakeSudo,
      command: ['echo', 'first'], cwd: directory,
    })
    const first = await completeRequest(reader, child.stdin, firstId, true)
    assert.equal(first.passwordNeeded, true)
    assert.equal(first.message.exitCode, 0)
    assert.equal(first.output, 'echo first')

    const secondId = 'worker-second-request'
    await sendJson(child.stdin, {
      type: 'execute', requestId: secondId, sudoPath: fakeSudo,
      command: ['echo', 'second'], cwd: directory,
    })
    const second = await completeRequest(reader, child.stdin, secondId, false)
    assert.equal(second.passwordNeeded, false)
    assert.equal(second.message.exitCode, 0)
    assert.equal(second.output, 'echo second')
  } finally {
    child.kill('SIGTERM')
    await new Promise((resolve) => child.once('close', resolve))
    await rm(directory, { recursive: true, force: true })
  }
})
