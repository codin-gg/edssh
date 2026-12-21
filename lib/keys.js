import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify
} from 'node:crypto'
import { HOSTKEY_ED25519 } from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

export const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
export const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const OPENSSH_AUTH_MAGIC = Buffer.from('openssh-key-v1\0', 'ascii')
const OPENSSH_PEM_RE = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/

export function computeFingerprintSha256 (publicKeyBlob) {
  return 'SHA256:' + createHash('sha256').update(publicKeyBlob).digest('base64').replace(/=+$/, '')
}

export function encodeEd25519PublicKeyBlob (rawPublicKey) {
  if (!Buffer.isBuffer(rawPublicKey) || rawPublicKey.length !== 32) {
    throw new TypeError('Ed25519 raw public key must be a 32-byte Buffer')
  }
  return new SshWireWriter().writeString(HOSTKEY_ED25519).writeString(rawPublicKey).toBuffer()
}

export function parseEd25519PublicKeyBlob (blob) {
  const reader = new SshWireReader(blob)
  const algorithm = reader.readString('utf8')
  if (algorithm !== HOSTKEY_ED25519) {
    throw new Error(`Unsupported SSH public key algorithm: ${algorithm}`)
  }
  const rawPublicKey = Buffer.from(reader.readString())
  if (rawPublicKey.length !== 32 || reader.remaining !== 0) {
    throw new Error('Invalid ssh-ed25519 public key blob length')
  }
  const publicKeyBlob = Buffer.from(blob)
  return { algorithm, rawPublicKey, publicKeyBlob, fingerprintSha256: computeFingerprintSha256(publicKeyBlob) }
}

export function createEd25519PrivateKeyObject (rawSeed) {
  if (!Buffer.isBuffer(rawSeed) || rawSeed.length !== 32) {
    throw new TypeError('Ed25519 private seed must be a 32-byte Buffer')
  }
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, rawSeed]), format: 'der', type: 'pkcs8' })
}

export function createEd25519PublicKeyObject (rawPublicKey) {
  if (!Buffer.isBuffer(rawPublicKey) || rawPublicKey.length !== 32) {
    throw new TypeError('Ed25519 raw public key must be a 32-byte Buffer')
  }
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, rawPublicKey]), format: 'der', type: 'spki' })
}

export function parseAuthorizedKey (line) {
  if (typeof line !== 'string') throw new TypeError('Authorized key line must be a string')
  const match = /^(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(line.trim())
  if (!match) throw new Error('Invalid OpenSSH authorized_keys format')
  const [, alg, b64, comment = ''] = match
  if (alg !== HOSTKEY_ED25519) throw new Error(`Unsupported authorized_keys algorithm: ${alg}`)
  return { ...parseEd25519PublicKeyBlob(Buffer.from(b64, 'base64')), comment }
}

export function generateEd25519HostKey (comment = '') {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const rawPublicKey = Buffer.from(publicKey.export({ type: 'spki', format: 'der' }).subarray(12))
  const rawSeed = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(16))
  const publicKeyBlob = encodeEd25519PublicKeyBlob(rawPublicKey)
  const fingerprintSha256 = computeFingerprintSha256(publicKeyBlob)
  const b64Pub = publicKeyBlob.toString('base64')
  const authorizedKey = comment ? `${HOSTKEY_ED25519} ${b64Pub} ${comment}` : `${HOSTKEY_ED25519} ${b64Pub}`

  const checkInt = randomBytes(4).readUInt32BE(0)
  const privBody = new SshWireWriter()
    .writeUint32(checkInt)
    .writeUint32(checkInt)
    .writeString(HOSTKEY_ED25519)
    .writeString(rawPublicKey)
    .writeString(Buffer.concat([rawSeed, rawPublicKey]))
    .writeString(comment)
    .toBuffer()

  const padLen = (8 - (privBody.length % 8)) % 8
  const pad = Buffer.alloc(padLen)
  for (let i = 0; i < padLen; i++) pad[i] = i + 1

  const outer = new SshWireWriter()
    .writeRaw(OPENSSH_AUTH_MAGIC)
    .writeString('none')
    .writeString('none')
    .writeString(Buffer.alloc(0))
    .writeUint32(1)
    .writeString(publicKeyBlob)
    .writeString(Buffer.concat([privBody, pad]))
    .toBuffer()

  const wrapped = (outer.toString('base64').match(/.{1,70}/g) ?? []).join('\n')
  const privateKeyOpenSsh = `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`

  return {
    algorithm: HOSTKEY_ED25519,
    comment,
    rawPublicKey,
    rawSeed,
    publicKeyBlob,
    fingerprintSha256,
    authorizedKey,
    privateKeyOpenSsh
  }
}

export function parseOpenSshPrivateKey (pem) {
  const match = typeof pem === 'string' ? OPENSSH_PEM_RE.exec(pem) : null
  if (!match) throw new Error('Invalid OpenSSH private key PEM armor')
  const outer = Buffer.from(match[1].replace(/\s+/g, ''), 'base64')
  const reader = new SshWireReader(outer)
  if (!reader.readRaw(OPENSSH_AUTH_MAGIC.length).equals(OPENSSH_AUTH_MAGIC)) {
    throw new Error('Invalid openssh-key-v1 magic header')
  }
  const cipherName = reader.readString('utf8')
  const kdfName = reader.readString('utf8')
  reader.readString()
  if (cipherName !== 'none' || kdfName !== 'none') {
    throw new Error('Encrypted OpenSSH private keys are not supported')
  }
  if (reader.readUint32() !== 1) throw new Error('Expected single key in OpenSSH private key')
  const outerPub = parseEd25519PublicKeyBlob(reader.readString())
  const privReader = new SshWireReader(reader.readString())
  const check1 = privReader.readUint32()
  const check2 = privReader.readUint32()
  if (check1 !== check2) throw new Error('OpenSSH private key checkint mismatch')
  const algorithm = privReader.readString('utf8')
  if (algorithm !== HOSTKEY_ED25519) throw new Error(`Unsupported private key algorithm: ${algorithm}`)
  const rawPublicKey = Buffer.from(privReader.readString())
  const secretPair = privReader.readString()
  if (secretPair.length !== 64 || !rawPublicKey.equals(outerPub.rawPublicKey) || !secretPair.subarray(32).equals(rawPublicKey)) {
    throw new Error('Corrupt Ed25519 key material in OpenSSH private key')
  }
  const comment = privReader.readString('utf8')
  const pad = privReader.readRest()
  for (let i = 0; i < pad.length; i++) {
    if (pad[i] !== i + 1) throw new Error('Invalid OpenSSH private key padding')
  }
  const rawSeed = Buffer.from(secretPair.subarray(0, 32))
  return {
    algorithm,
    rawPublicKey,
    rawSeed,
    publicKeyBlob: outerPub.publicKeyBlob,
    fingerprintSha256: outerPub.fingerprintSha256,
    comment,
    privateKeyObject: createEd25519PrivateKeyObject(rawSeed),
    publicKeyObject: createEd25519PublicKeyObject(rawPublicKey)
  }
}

export function encodeSshEd25519Signature (rawSignature) {
  return new SshWireWriter().writeString(HOSTKEY_ED25519).writeString(rawSignature).toBuffer()
}

export function signEd25519 (data, privateKey) {
  let keyObj = privateKey
  if (typeof privateKey === 'string') keyObj = parseOpenSshPrivateKey(privateKey).privateKeyObject
  else if (Buffer.isBuffer(privateKey)) keyObj = createEd25519PrivateKeyObject(privateKey)
  else if (privateKey?.privateKeyObject) keyObj = privateKey.privateKeyObject
  else if (Buffer.isBuffer(privateKey?.rawSeed)) keyObj = createEd25519PrivateKeyObject(privateKey.rawSeed)
  return sign(null, data, keyObj)
}

export function verifyEd25519 (data, signature, publicKey) {
  try {
    let rawSig = Buffer.isBuffer(signature) ? signature : Buffer.from(signature)
    if (rawSig.length !== 64) {
      const reader = new SshWireReader(rawSig)
      if (reader.readString('utf8') !== HOSTKEY_ED25519) return false
      rawSig = reader.readString()
      if (rawSig.length !== 64 || reader.remaining !== 0) return false
    }
    const rawPub = extractRawPublicKey(publicKey)
    const keyObj = rawPub ? createEd25519PublicKeyObject(rawPub) : (publicKey?.publicKeyObject ?? publicKey)
    return verify(null, data, keyObj, rawSig)
  } catch {
    return false
  }
}

function extractRawPublicKey (input) {
  if (!input) return null
  if (typeof input === 'string') return parseAuthorizedKey(input).rawPublicKey
  if (Buffer.isBuffer(input)) return input.length === 32 ? input : parseEd25519PublicKeyBlob(input).rawPublicKey
  return Buffer.isBuffer(input.rawPublicKey) ? input.rawPublicKey : null
}

export function timingSafeKeyMatch (a, b) {
  try {
    const rawA = extractRawPublicKey(a)
    const rawB = extractRawPublicKey(b)
    if (!rawA || !rawB || rawA.length !== 32 || rawB.length !== 32) return false
    return timingSafeEqual(rawA, rawB)
  } catch {
    return false
  }
}
