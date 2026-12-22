import { randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  CIPHER_AES256_GCM, COMPRESSION_NONE, EXT_INFO_C, EXT_INFO_S,
  HOSTKEY_ED25519, KEX_CURVE25519_SHA256, KEX_STRICT_C, KEX_STRICT_S,
  MAC_HMAC_SHA2_256, SSH_BANNER, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS
} from './constants.js'
import { parseOpenSshPrivateKey } from './keys.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_PACKET_LENGTH = 262_144

export class SshTransport extends EventEmitter {
  #socket
  #role
  #hostKey
  #verifyHostKey
  #rxBuf = Buffer.alloc(0)
  #bannerReceived = false
  #localVersion = SSH_BANNER
  #remoteVersion = null
  #sendSeq = 0
  #recvSeq = 0
  #strictKex = false
  #kexDone = false
  #remoteExtInfo = false
  #ignoreNextKexGuess = false
  #localKexInit = null
  #remoteKexInit = null
  #draining = false
  #closed = false
  #readyResolve = null
  #readyReject = null
  #readyPromise

  constructor (socket, options = {}) {
    super()
    if (options.role !== 'client' && options.role !== 'server') {
      throw new TypeError('SshTransport role must be "client" or "server"')
    }
    this.#socket = socket
    this.#role = options.role
    this.#hostKey = typeof options.hostKey === 'string'
      ? parseOpenSshPrivateKey(options.hostKey)
      : (options.hostKey ?? null)
    this.#verifyHostKey = options.verifyHostKey ?? null
    this.#readyPromise = new Promise((resolve, reject) => {
      this.#readyResolve = resolve
      this.#readyReject = reject
    })

    this.#socket.on('data', (chunk) => {
      this.#rxBuf = this.#rxBuf.length === 0 ? chunk : Buffer.concat([this.#rxBuf, chunk])
      this.#drain()
    })
    this.#socket.on('error', (err) => this.#fail(err))
    this.#socket.on('close', () => {
      if (!this.#closed) {
        this.#closed = true
        this.#readyReject(new Error('SSH connection closed during handshake'))
        this.emit('close')
      }
    })
  }

  get role () { return this.#role }
  get remoteVersion () { return this.#remoteVersion }
  get hostKey () { return this.#hostKey }
  get verifyHostKey () { return this.#verifyHostKey }
  get sendSeq () { return this.#sendSeq }
  get recvSeq () { return this.#recvSeq }

  get strictKex () { return this.#strictKex }

  handshake () {
    this.#socket.write(`${this.#localVersion}\r\n`)
    this.#sendKexInit()
    return this.#readyPromise
  }

  #sendKexInit () {
    const kexList = this.#role === 'client'
      ? [KEX_CURVE25519_SHA256, EXT_INFO_C, KEX_STRICT_C]
      : [KEX_CURVE25519_SHA256, EXT_INFO_S, KEX_STRICT_S]
    const payload = new SshWireWriter()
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
    this.#localKexInit = payload
    this.sendPacket(payload)
  }

  #handleKexInit (payload) {
    this.#remoteKexInit = Buffer.from(payload)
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

    if (!kexAlgs.includes(KEX_CURVE25519_SHA256)) {
      throw new Error('KEX negotiation failed: peer does not support curve25519-sha256')
    }
    if (!hostKeyAlgs.includes(HOSTKEY_ED25519)) {
      throw new Error('KEX negotiation failed: peer does not support ssh-ed25519')
    }
    if (!encC2S.includes(CIPHER_AES256_GCM) || !encS2C.includes(CIPHER_AES256_GCM)) {
      throw new Error('KEX negotiation failed: peer does not support aes256-gcm@openssh.com')
    }
    if (!compC2S.includes(COMPRESSION_NONE) || !compS2C.includes(COMPRESSION_NONE)) {
      throw new Error('KEX negotiation failed: peer does not support none compression')
    }
    this.#remoteExtInfo = kexAlgs.includes(this.#role === 'server' ? EXT_INFO_C : EXT_INFO_S)
    if (!this.#kexDone) {
      this.#strictKex = kexAlgs.includes(this.#role === 'server' ? KEX_STRICT_C : KEX_STRICT_S)
      if (this.#strictKex && this.#recvSeq !== 1) {
        throw new Error('Strict KEX violation: SSH_MSG_KEXINIT was not the first packet')
      }
    }
    if (firstFollows && (kexAlgs[0] !== KEX_CURVE25519_SHA256 || hostKeyAlgs[0] !== HOSTKEY_ED25519)) {
      this.#ignoreNextKexGuess = true
    }
  }

  #sendNewKeys () {
    this.sendPacket(Buffer.from([SSH_MSG_NEWKEYS]))
    if (this.#strictKex) this.#sendSeq = 0
  }

  #handleNewKeys () {
    if (this.#strictKex) this.#recvSeq = 0
    this.#kexDone = true
  }

  sendPacket (payload) {
    if (this.#closed) return
    const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
    let padLen = (8 - ((5 + body.length) % 8)) % 8
    if (padLen < 4) padLen += 8
    const packetLen = 1 + body.length + padLen
    const frame = Buffer.allocUnsafe(4 + packetLen)
    frame.writeUInt32BE(packetLen, 0)
    frame[4] = padLen
    body.copy(frame, 5)
    randomBytes(padLen).copy(frame, 5 + body.length)
    this.#sendSeq = (this.#sendSeq + 1) >>> 0
    this.#socket.write(frame)
  }

  #tryReadPacket () {
    if (this.#rxBuf.length < 4) return null
    const packetLen = this.#rxBuf.readUInt32BE(0)
    if (packetLen < 5 || packetLen > MAX_PACKET_LENGTH || ((4 + packetLen) % 8) !== 0) {
      throw new Error(`Invalid unencrypted SSH packet length: ${packetLen}`)
    }
    if (this.#rxBuf.length < 4 + packetLen) return null
    const padLen = this.#rxBuf[4]
    if (padLen < 4 || padLen >= packetLen) {
      throw new Error('Invalid SSH packet padding length')
    }
    const payload = Buffer.from(this.#rxBuf.subarray(5, 4 + packetLen - padLen))
    this.#rxBuf = this.#rxBuf.subarray(4 + packetLen)
    this.#recvSeq = (this.#recvSeq + 1) >>> 0
    return payload
  }

  #tryReadBanner () {
    while (true) {
      const nl = this.#rxBuf.indexOf(0x0a)
      if (nl === -1) {
        if (this.#rxBuf.length > 1024) throw new Error('SSH banner line too long')
        return false
      }
      const line = this.#rxBuf.subarray(0, nl + 1).toString('latin1').replace(/\r?\n$/, '')
      this.#rxBuf = this.#rxBuf.subarray(nl + 1)
      if (line.startsWith('SSH-2.0-') || line.startsWith('SSH-1.99-')) {
        if (line.length > 253) throw new Error('SSH identification string exceeds 255 bytes')
        this.#remoteVersion = line
        this.#bannerReceived = true
        return true
      }
      if (this.#role === 'server') {
        throw new Error('Invalid client SSH protocol identification banner')
      }
    }
  }

  async #drain () {
    if (this.#draining || this.#closed) return
    this.#draining = true
    try {
      while (!this.#closed) {
        if (!this.#bannerReceived) {
          if (!this.#tryReadBanner()) break
          this.emit('banner', this.#remoteVersion)
        }
        const payload = this.#tryReadPacket()
        if (!payload) break
        await this.#handlePacket(payload)
      }
    } catch (err) {
      this.#fail(err)
    } finally {
      this.#draining = false
    }
  }

  async #handlePacket (payload) {
    if (payload.length === 0) throw new Error('Empty SSH packet payload')
    if (this.#ignoreNextKexGuess) {
      this.#ignoreNextKexGuess = false
      return
    }
    if (payload[0] === SSH_MSG_KEXINIT) {
      this.#handleKexInit(payload)
      return
    }
    if (payload[0] === SSH_MSG_NEWKEYS) {
      if (payload.length !== 1) throw new Error('Invalid SSH_MSG_NEWKEYS payload')
      this.#handleNewKeys()
      return
    }
    if (!this.#kexDone && this.#strictKex) {
      throw new Error(`Strict KEX violation: unexpected message ${payload[0]} during KEX`)
    }
    this.emit('packet', payload)
  }

  #fail (err) {
    if (this.#closed) return
    this.#closed = true
    this.#readyReject(err)
    if (this.listenerCount('error') > 0) this.emit('error', err)
    this.#socket.destroy()
    this.emit('close')
  }

  close () {
    if (this.#closed) return
    this.#closed = true
    this.#readyReject(new Error('SSH transport closed'))
    this.#socket.end()
    this.emit('close')
  }
}
