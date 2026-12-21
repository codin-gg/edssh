import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  timingSafeEqual,
  verify
} from 'node:crypto'
import { HOSTKEY_ED25519 } from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

export const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
export const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

export function computeFingerprintSha256 (publicKeyBlob) {
  const digest = createHash('sha256').update(publicKeyBlob).digest('base64')
  return 'SHA256:' + digest.replace(/=+$/, '')
}

export function encodeEd25519PublicKeyBlob (rawPublicKey) {
  if (!Buffer.isBuffer(rawPublicKey) || rawPublicKey.length !== 32) {
    throw new TypeError('Ed25519 raw public key must be a 32-byte Buffer')
  }
  return new SshWireWriter()
    .writeString(HOSTKEY_ED25519)
    .writeString(rawPublicKey)
    .toBuffer()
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
  return {
    algorithm,
    rawPublicKey,
    publicKeyBlob,
    fingerprintSha256: computeFingerprintSha256(publicKeyBlob)
  }
}

export function createEd25519PrivateKeyObject (rawSeed) {
  if (!Buffer.isBuffer(rawSeed) || rawSeed.length !== 32) {
    throw new TypeError('Ed25519 private seed must be a 32-byte Buffer')
  }
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, rawSeed]),
    format: 'der',
    type: 'pkcs8'
  })
}

export function createEd25519PublicKeyObject (rawPublicKey) {
  if (!Buffer.isBuffer(rawPublicKey) || rawPublicKey.length !== 32) {
    throw new TypeError('Ed25519 raw public key must be a 32-byte Buffer')
  }
  return createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, rawPublicKey]),
    format: 'der',
    type: 'spki'
  })
}

export function encodeSshEd25519Signature (rawSignature) {
  return new SshWireWriter()
    .writeString(HOSTKEY_ED25519)
    .writeString(rawSignature)
    .toBuffer()
}

export function signEd25519 (data, privateKey) {
  const keyObj = Buffer.isBuffer(privateKey)
    ? createEd25519PrivateKeyObject(privateKey)
    : (privateKey?.privateKeyObject ?? privateKey)
  return sign(null, data, keyObj)
}

export function verifyEd25519 (data, signature, publicKey) {
  try {
    let rawSig = Buffer.isBuffer(signature) ? signature : Buffer.from(signature)
    if (rawSig.length !== 64) {
      const reader = new SshWireReader(rawSig)
      const alg = reader.readString('utf8')
      if (alg !== HOSTKEY_ED25519) return false
      rawSig = reader.readString()
      if (rawSig.length !== 64 || reader.remaining !== 0) return false
    }
    const rawPub = extractRawPublicKey(publicKey)
    const keyObj = rawPub
      ? createEd25519PublicKeyObject(rawPub)
      : (publicKey?.publicKeyObject ?? publicKey)
    return verify(null, data, keyObj, rawSig)
  } catch {
    return false
  }
}

function extractRawPublicKey (input) {
  if (!input) return null
  if (typeof input === 'string') {
    const parts = input.trim().split(/\s+/)
    if (parts.length < 2) return null
    return parseEd25519PublicKeyBlob(Buffer.from(parts[1], 'base64')).rawPublicKey
  }
  if (Buffer.isBuffer(input)) {
    return input.length === 32 ? input : parseEd25519PublicKeyBlob(input).rawPublicKey
  }
  if (Buffer.isBuffer(input.rawPublicKey)) {
    return input.rawPublicKey
  }
  return null
}

export function timingSafeKeyMatch (a, b) {
  try {
    const rawA = extractRawPublicKey(a)
    const rawB = extractRawPublicKey(b)
    if (!rawA || !rawB || rawA.length !== 32 || rawB.length !== 32) {
      return false
    }
    return timingSafeEqual(rawA, rawB)
  } catch {
    return false
  }
}
