import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { HOSTKEY_ED25519, SSH_MSG_DISCONNECT, SSH_MSG_EXT_INFO } from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_PACKET_LENGTH = 262_144
const GCM_TAG_LENGTH = 16

export class PrivateEmitter {
  #emitter = new EventEmitter()
  on (ev, fn) { this.#emitter.on(ev, fn); return this }
  once (ev, fn) { this.#emitter.once(ev, fn); return this }
  off (ev, fn) { this.#emitter.off(ev, fn); return this }
  removeListener (ev, fn) { this.#emitter.removeListener(ev, fn); return this }
  removeAllListeners (ev) { ev === undefined ? this.#emitter.removeAllListeners() : this.#emitter.removeAllListeners(ev); return this }
  emit (ev, ...args) { return this.#emitter.emit(ev, ...args) }
  listenerCount (ev) { return this.#emitter.listenerCount(ev) }
}

export function encodeServerExtInfo () {
  return new SshWireWriter()
    .writeByte(SSH_MSG_EXT_INFO).writeUint32(1)
    .writeString('server-sig-algs').writeString(HOSTKEY_ED25519)
    .toBuffer()
}

export function encodeDisconnect (reason, description = '') {
  return new SshWireWriter()
    .writeByte(SSH_MSG_DISCONNECT).writeUint32(reason)
    .writeString(description).writeString('')
    .toBuffer()
}

export function decodeDisconnect (payload) {
  const r = new SshWireReader(payload, 1)
  const reason = r.readUint32()
  const description = r.remaining >= 4 ? r.readString('utf8') : ''
  return { reason, description }
}

export function tryDecodeSshBanner (rxBuf, role) {
  let cursor = rxBuf
  while (true) {
    const nl = cursor.indexOf(0x0a)
    if (nl === -1) {
      if (cursor.length > 1024) throw new Error('SSH banner line too long')
      return { version: null, rest: cursor }
    }
    const line = cursor.subarray(0, nl + 1).toString('latin1').replace(/\r?\n$/, '')
    cursor = cursor.subarray(nl + 1)
    if (line.startsWith('SSH-2.0-') || line.startsWith('SSH-1.99-')) {
      if (line.length > 253) throw new Error('SSH identification string exceeds 255 bytes')
      return { version: line, rest: cursor }
    }
    if (role === 'server') throw new Error('Invalid client SSH protocol identification banner')
  }
}

export function incrementGcmIv (iv) {
  const next = (iv.readBigUInt64BE(4) + 1n) & 0xffffffffffffffffn
  iv.writeBigUInt64BE(next, 4)
}

export function encodeSshPacket (payload, key = null, iv = null) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
  if (!key) {
    let padLen = (8 - ((5 + body.length) % 8)) % 8
    if (padLen < 4) padLen += 8
    const packetLen = 1 + body.length + padLen
    const frame = Buffer.allocUnsafe(4 + packetLen)
    frame.writeUInt32BE(packetLen, 0)
    frame[4] = padLen
    body.copy(frame, 5)
    randomBytes(padLen).copy(frame, 5 + body.length)
    return frame
  }

  let padLen = (16 - ((1 + body.length) % 16)) % 16
  if (padLen < 4) padLen += 16
  const packetLen = 1 + body.length + padLen
  const aad = Buffer.allocUnsafe(4)
  aad.writeUInt32BE(packetLen, 0)

  const plain = Buffer.allocUnsafe(packetLen)
  plain[0] = padLen
  body.copy(plain, 1)
  randomBytes(padLen).copy(plain, 1 + body.length)

  const cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(aad)
  const encrypted = cipher.update(plain)
  cipher.final()
  const tag = cipher.getAuthTag()
  incrementGcmIv(iv)
  return Buffer.concat([aad, encrypted, tag])
}

export function tryDecodeSshPacket (rxBuf, key = null, iv = null) {
  if (rxBuf.length < 4) return null
  const packetLen = rxBuf.readUInt32BE(0)

  if (!key) {
    if (packetLen < 5 || packetLen > MAX_PACKET_LENGTH || ((4 + packetLen) % 8) !== 0) {
      throw new Error(`Invalid unencrypted SSH packet length: ${packetLen}`)
    }
    if (rxBuf.length < 4 + packetLen) return null
    const padLen = rxBuf[4]
    if (padLen < 4 || padLen >= packetLen) throw new Error('Invalid SSH packet padding length')
    const payload = Buffer.from(rxBuf.subarray(5, 4 + packetLen - padLen))
    return { payload, rest: rxBuf.subarray(4 + packetLen) }
  }

  if (packetLen < 16 || packetLen > MAX_PACKET_LENGTH || (packetLen % 16) !== 0) {
    throw new Error(`Invalid AES-256-GCM SSH packet length: ${packetLen}`)
  }
  const totalFrameLen = 4 + packetLen + GCM_TAG_LENGTH
  if (rxBuf.length < totalFrameLen) return null

  const aad = rxBuf.subarray(0, 4)
  const ciphertext = rxBuf.subarray(4, 4 + packetLen)
  const tag = rxBuf.subarray(4 + packetLen, totalFrameLen)

  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAAD(aad)
  decipher.setAuthTag(tag)
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  incrementGcmIv(iv)

  const padLen = plain[0]
  if (padLen < 4 || padLen >= packetLen) throw new Error('Invalid decrypted SSH packet padding length')
  const payload = Buffer.from(plain.subarray(1, packetLen - padLen))
  return { payload, rest: rxBuf.subarray(totalFrameLen) }
}
