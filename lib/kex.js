import { createHash, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes } from 'node:crypto'
import {
  CIPHER_AES256_GCM, COMPRESSION_NONE, EXT_INFO_C, EXT_INFO_S,
  HOSTKEY_ED25519, KEX_CURVE25519_SHA256, KEX_STRICT_C, KEX_STRICT_S,
  MAC_HMAC_SHA2_256, SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
  SSH_MSG_KEX_ECDH_INIT, SSH_MSG_KEX_ECDH_REPLY, SSH_MSG_KEXINIT
} from './constants.js'
import {
  encodeSshEd25519Signature, parseEd25519PublicKeyBlob, signEd25519, verifyEd25519
} from './keys.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex')

export function throwKexError (message) {
  const err = new Error(message)
  err.disconnectReason = SSH_DISCONNECT_KEY_EXCHANGE_FAILED
  throw err
}

export function buildEcdhInitPacket (rawPublicKey) {
  return new SshWireWriter().writeByte(SSH_MSG_KEX_ECDH_INIT).writeString(rawPublicKey).toBuffer()
}

export function buildKexInitPayload (role) {
  const kexList = role === 'client'
    ? [KEX_CURVE25519_SHA256, EXT_INFO_C, KEX_STRICT_C]
    : [KEX_CURVE25519_SHA256, EXT_INFO_S, KEX_STRICT_S]
  return new SshWireWriter()
    .writeByte(SSH_MSG_KEXINIT)
    .writeRaw(randomBytes(16))
    .writeNameList(kexList)
    .writeNameList([HOSTKEY_ED25519])
    .writeNameList([CIPHER_AES256_GCM])
    .writeNameList([CIPHER_AES256_GCM])
    .writeNameList([MAC_HMAC_SHA2_256])
    .writeNameList([MAC_HMAC_SHA2_256])
    .writeNameList([COMPRESSION_NONE])
    .writeNameList([COMPRESSION_NONE])
    .writeNameList([])
    .writeNameList([])
    .writeBoolean(false)
    .writeUint32(0)
    .toBuffer()
}

export function parseAndValidateKexInit (payload, role) {
  const r = new SshWireReader(payload, 1)
  r.readRaw(16)
  const kexAlgs = r.readNameList()
  const hostKeyAlgs = r.readNameList()
  const encC2S = r.readNameList()
  const encS2C = r.readNameList()
  r.readNameList()
  r.readNameList()
  const compC2S = r.readNameList()
  const compS2C = r.readNameList()
  r.readNameList()
  r.readNameList()
  const firstFollows = r.readBoolean()
  r.readUint32()

  if (!kexAlgs.includes(KEX_CURVE25519_SHA256) || !hostKeyAlgs.includes(HOSTKEY_ED25519) ||
    !encC2S.includes(CIPHER_AES256_GCM) || !encS2C.includes(CIPHER_AES256_GCM) ||
    !compC2S.includes(COMPRESSION_NONE) || !compS2C.includes(COMPRESSION_NONE)) {
    throw new Error('KEX negotiation failed: incompatible peer algorithm suite')
  }
  return {
    remoteExtInfo: kexAlgs.includes(role === 'server' ? EXT_INFO_C : EXT_INFO_S),
    strictKex: kexAlgs.includes(role === 'server' ? KEX_STRICT_C : KEX_STRICT_S),
    ignoreNextKexGuess: firstFollows && (kexAlgs[0] !== KEX_CURVE25519_SHA256 || hostKeyAlgs[0] !== HOSTKEY_ED25519)
  }
}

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
  if (nonZero === 0) throw new Error('Rejected all-zero X25519 shared secret')
  return new SshWireWriter().writeMpint(rawSecret).toBuffer()
}

export function computeExchangeHash ({
  clientVersion, serverVersion, clientKexInit, serverKexInit,
  hostKeyBlob, clientEphPublic, serverEphPublic, sharedSecretMpint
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

export function completeServerEcdh ({
  payload, clientVersion, serverVersion, clientKexInit, serverKexInit, hostKey, existingSessionId
}) {
  const r = new SshWireReader(payload, 1)
  const clientEphPublic = Buffer.from(r.readString())
  if (r.remaining !== 0) throw new Error('Trailing bytes in SSH_MSG_KEX_ECDH_INIT')
  const serverEph = generateX25519KeyPair()
  const sharedSecretMpint = deriveX25519SharedSecretMpint(serverEph.privateKey, clientEphPublic)
  const exchangeHash = computeExchangeHash({
    clientVersion,
    serverVersion,
    clientKexInit,
    serverKexInit,
    hostKeyBlob: hostKey.publicKeyBlob,
    clientEphPublic,
    serverEphPublic: serverEph.rawPublicKey,
    sharedSecretMpint
  })
  const sessionId = existingSessionId ?? exchangeHash
  const keys = deriveSessionKeys(sharedSecretMpint, exchangeHash, sessionId)
  const sigBlob = encodeSshEd25519Signature(signEd25519(exchangeHash, hostKey))
  const replyPacket = new SshWireWriter()
    .writeByte(SSH_MSG_KEX_ECDH_REPLY)
    .writeString(hostKey.publicKeyBlob)
    .writeString(serverEph.rawPublicKey)
    .writeString(sigBlob)
    .toBuffer()
  return { sessionId, keys, replyPacket }
}

export async function completeClientEcdh ({
  payload, clientVersion, serverVersion, clientKexInit, serverKexInit, clientEph, verifyHostKey, existingSessionId
}) {
  const r = new SshWireReader(payload, 1)
  const hostKeyBlob = Buffer.from(r.readString())
  const serverEphPublic = Buffer.from(r.readString())
  const sigBlob = Buffer.from(r.readString())
  if (r.remaining !== 0) throw new Error('Trailing bytes in SSH_MSG_KEX_ECDH_REPLY')

  const parsedHostKey = parseEd25519PublicKeyBlob(hostKeyBlob)
  if (verifyHostKey) {
    const authorizedKey = `${HOSTKEY_ED25519} ${hostKeyBlob.toString('base64')}`
    if (!(await verifyHostKey({ ...parsedHostKey, authorizedKey }))) {
      throw new Error('Host key verification rejected by client policy')
    }
  }
  const sharedSecretMpint = deriveX25519SharedSecretMpint(clientEph.privateKey, serverEphPublic)
  const exchangeHash = computeExchangeHash({
    clientVersion,
    serverVersion,
    clientKexInit,
    serverKexInit,
    hostKeyBlob,
    clientEphPublic: clientEph.rawPublicKey,
    serverEphPublic,
    sharedSecretMpint
  })
  if (!verifyEd25519(exchangeHash, sigBlob, parsedHostKey)) {
    throw new Error('Server Ed25519 exchange hash signature verification failed')
  }
  const sessionId = existingSessionId ?? exchangeHash
  const keys = deriveSessionKeys(sharedSecretMpint, exchangeHash, sessionId)
  return { sessionId, keys }
}
