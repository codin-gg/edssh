import { createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto'
import { SshWireWriter } from './wire.js'

const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex')

export function generateX25519KeyPair () {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  const rawPublicKey = Buffer.from(publicKey.export({ type: 'spki', format: 'der' }).subarray(12))
  return { privateKey, rawPublicKey }
}

export function deriveX25519SharedSecretMpint (localPrivateKey, remoteRawPublicKey) {
  if (!Buffer.isBuffer(remoteRawPublicKey) || remoteRawPublicKey.length !== 32) {
    throw new Error('Invalid X25519 ephemeral public key length')
  }
  const remotePublicKey = createPublicKey({
    key: Buffer.concat([SPKI_X25519_PREFIX, remoteRawPublicKey]),
    format: 'der',
    type: 'spki'
  })
  const rawSecret = diffieHellman({ privateKey: localPrivateKey, publicKey: remotePublicKey })
  let nonZero = 0
  for (let i = 0; i < rawSecret.length; i++) nonZero |= rawSecret[i]
  if (nonZero === 0) {
    throw new Error('Rejected all-zero X25519 shared secret')
  }
  return new SshWireWriter().writeMpint(rawSecret).toBuffer()
}
