import { createHash, createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto'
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

export function computeExchangeHash ({
  clientVersion,
  serverVersion,
  clientKexInit,
  serverKexInit,
  hostKeyBlob,
  clientEphPublic,
  serverEphPublic,
  sharedSecretMpint
}) {
  const preimage = new SshWireWriter()
    .writeString(clientVersion)
    .writeString(serverVersion)
    .writeString(clientKexInit)
    .writeString(serverKexInit)
    .writeString(hostKeyBlob)
    .writeString(clientEphPublic)
    .writeString(serverEphPublic)
    .writeRaw(sharedSecretMpint)
    .toBuffer()
  return createHash('sha256').update(preimage).digest()
}

export function deriveKey (sharedSecretMpint, exchangeHash, letter, sessionId, length) {
  const first = createHash('sha256')
    .update(sharedSecretMpint)
    .update(exchangeHash)
    .update(Buffer.from(letter, 'ascii'))
    .update(sessionId)
    .digest()
  if (first.length >= length) return Buffer.from(first.subarray(0, length))
  const blocks = [first]
  let size = first.length
  while (size < length) {
    const hash = createHash('sha256').update(sharedSecretMpint).update(exchangeHash)
    for (const block of blocks) hash.update(block)
    const next = hash.digest()
    blocks.push(next)
    size += next.length
  }
  return Buffer.concat(blocks, length)
}

export function deriveSessionKeys (sharedSecretMpint, exchangeHash, sessionId) {
  return {
    ivC2S: deriveKey(sharedSecretMpint, exchangeHash, 'A', sessionId, 12),
    ivS2C: deriveKey(sharedSecretMpint, exchangeHash, 'B', sessionId, 12),
    encKeyC2S: deriveKey(sharedSecretMpint, exchangeHash, 'C', sessionId, 32),
    encKeyS2C: deriveKey(sharedSecretMpint, exchangeHash, 'D', sessionId, 32),
    macKeyC2S: deriveKey(sharedSecretMpint, exchangeHash, 'E', sessionId, 32),
    macKeyS2C: deriveKey(sharedSecretMpint, exchangeHash, 'F', sessionId, 32)
  }
}
