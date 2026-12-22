import { randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  SSH_BANNER, SSH_MSG_KEX_ECDH_INIT,
  SSH_MSG_KEX_ECDH_REPLY, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS
} from './constants.js'
import {
  buildKexInitPayload, completeClientEcdh, completeServerEcdh,
  generateX25519KeyPair, parseAndValidateKexInit
} from './kex.js'
import { parseOpenSshPrivateKey } from './keys.js'
import { SshWireWriter } from './wire.js'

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
  #eph = null
  #pendingKeys = null
  #sessionId = null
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
      if (this.#closed) return
      this.#closed = true
      this.#readyReject(new Error('SSH connection closed during handshake'))
      this.emit('close')
    })
  }

  get role () { return this.#role }
  get sessionId () { return this.#sessionId }

  handshake () {
    this.#socket.write(`${this.#localVersion}\r\n`)
    this.#sendKexInit()
    return this.#readyPromise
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
      if (this.#role === 'server') throw new Error('Invalid client SSH protocol identification banner')
    }
  }

  #tryReadPacket () {
    if (this.#rxBuf.length < 4) return null
    const packetLen = this.#rxBuf.readUInt32BE(0)
    if (packetLen < 5 || packetLen > MAX_PACKET_LENGTH || ((4 + packetLen) % 8) !== 0) {
      throw new Error(`Invalid unencrypted SSH packet length: ${packetLen}`)
    }
    if (this.#rxBuf.length < 4 + packetLen) return null
    const padLen = this.#rxBuf[4]
    if (padLen < 4 || padLen >= packetLen) throw new Error('Invalid SSH packet padding length')
    const payload = Buffer.from(this.#rxBuf.subarray(5, 4 + packetLen - padLen))
    this.#rxBuf = this.#rxBuf.subarray(4 + packetLen)
    this.#recvSeq = (this.#recvSeq + 1) >>> 0
    return payload
  }

  #sendKexInit () {
    this.#localKexInit = buildKexInitPayload(this.#role)
    this.sendPacket(this.#localKexInit)
  }

  #handleKexInit (payload) {
    if (!this.#localKexInit) this.#sendKexInit()
    this.#remoteKexInit = Buffer.from(payload)
    const neg = parseAndValidateKexInit(payload, this.#role)
    this.#remoteExtInfo = neg.remoteExtInfo
    this.#ignoreNextKexGuess = neg.ignoreNextKexGuess
    if (!this.#kexDone) {
      this.#strictKex = neg.strictKex
      if (this.#strictKex && this.#recvSeq !== 1) {
        throw new Error('Strict KEX violation: SSH_MSG_KEXINIT was not the first packet')
      }
    }
    if (this.#role === 'client') {
      this.#eph = generateX25519KeyPair()
      this.sendPacket(new SshWireWriter().writeByte(SSH_MSG_KEX_ECDH_INIT).writeString(this.#eph.rawPublicKey).toBuffer())
    }
  }

  #handleEcdhInit (payload) {
    if (this.#role !== 'server' || !this.#remoteKexInit || !this.#hostKey) {
      throw new Error('Unexpected SSH_MSG_KEX_ECDH_INIT')
    }
    const res = completeServerEcdh({
      payload,
      clientVersion: this.#remoteVersion,
      serverVersion: this.#localVersion,
      clientKexInit: this.#remoteKexInit,
      serverKexInit: this.#localKexInit,
      hostKey: this.#hostKey,
      existingSessionId: this.#sessionId
    })
    this.#sessionId = res.sessionId
    this.#pendingKeys = res.keys
    this.sendPacket(res.replyPacket)
    this.#sendNewKeys()
  }

  async #handleEcdhReply (payload) {
    if (this.#role !== 'client' || !this.#eph || !this.#remoteKexInit) {
      throw new Error('Unexpected SSH_MSG_KEX_ECDH_REPLY')
    }
    const res = await completeClientEcdh({
      payload,
      clientVersion: this.#localVersion,
      serverVersion: this.#remoteVersion,
      clientKexInit: this.#localKexInit,
      serverKexInit: this.#remoteKexInit,
      clientEph: this.#eph,
      verifyHostKey: this.#verifyHostKey,
      existingSessionId: this.#sessionId
    })
    this.#sessionId = res.sessionId
    this.#pendingKeys = res.keys
    this.#eph = null
    this.#sendNewKeys()
  }

  #sendNewKeys () {
    this.sendPacket(Buffer.from([SSH_MSG_NEWKEYS]))
    if (this.#strictKex) this.#sendSeq = 0
  }

  #handleNewKeys () {
    if (!this.#pendingKeys) throw new Error('Unexpected SSH_MSG_NEWKEYS before key derivation')
    if (this.#strictKex) this.#recvSeq = 0
    this.#pendingKeys = null
    this.#localKexInit = null
    this.#remoteKexInit = null
    this.#kexDone = true
    this.#readyResolve(this)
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
    if (this.#ignoreNextKexGuess) { this.#ignoreNextKexGuess = false; return }
    const type = payload[0]
    if (type === SSH_MSG_KEXINIT) return this.#handleKexInit(payload)
    if (type === SSH_MSG_KEX_ECDH_INIT) return this.#handleEcdhInit(payload)
    if (type === SSH_MSG_KEX_ECDH_REPLY) return this.#handleEcdhReply(payload)
    if (type === SSH_MSG_NEWKEYS) {
      if (payload.length !== 1) throw new Error('Invalid SSH_MSG_NEWKEYS payload')
      return this.#handleNewKeys()
    }
    if (!this.#kexDone && this.#strictKex) {
      throw new Error(`Strict KEX violation: unexpected message ${type} during KEX`)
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
