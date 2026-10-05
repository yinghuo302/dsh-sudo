import { createDecipheriv } from 'node:crypto'

export const FIXED_AES_KEY_HEX = '69f4690e4c31e3d386d5fc1c4139adf4a6513bbabb3e5e9b4b00d1a170e98fa2'
export const CIPHERTEXT_PREFIX = 'dsh-sudo-fixed-v1'
const FIELD_AAD = 'dsh-sudo-password-ciphertext:v1'

/** Decrypt one authenticated ciphertext produced by the browser config card. */
export function decryptSudoPassword(serialized) {
  if (typeof serialized !== 'string') throw new Error('sudo password ciphertext is not text')
  const [prefix, ivEncoded, payloadEncoded, extra] = serialized.split(':')
  if (prefix !== CIPHERTEXT_PREFIX || !ivEncoded || !payloadEncoded || extra !== undefined) {
    throw new Error('sudo password is not a recognized encrypted value; enter it again in Plugins')
  }
  const iv = Buffer.from(ivEncoded, 'base64url')
  const payload = Buffer.from(payloadEncoded, 'base64url')
  if (iv.length !== 12 || payload.length < 17) throw new Error('sudo password ciphertext is malformed')
  try {
    const key = Buffer.from(FIXED_AES_KEY_HEX, 'hex')
    const ciphertext = payload.subarray(0, payload.length - 16)
    const tag = payload.subarray(payload.length - 16)
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAAD(Buffer.from(FIELD_AAD, 'utf8'))
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
  } catch {
    throw new Error('sudo password ciphertext failed authentication; save the password again in Plugins')
  }
}
