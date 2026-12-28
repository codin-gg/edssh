import { EventEmitter } from 'node:events'
import {
  SSH_BANNER, SSH_DISCONNECT_BY_APPLICATION, SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
  SSH_MSG_DEBUG, SSH_MSG_DISCONNECT, SSH_MSG_EXT_INFO, SSH_MSG_IGNORE,
  SSH_MSG_KEX_ECDH_INIT, SSH_MSG_KEX_ECDH_REPLY, SSH_MSG_KEXINIT,
  SSH_MSG_NEWKEYS, SSH_MSG_UNIMPLEMENTED
} from './constants.js'
import {
  buildKexInitPayload, completeClientEcdh, completeServerEcdh,
  generateX25519KeyPair, parseAndValidateKexInit
} from './kex.js'
import { parseOpenSshPrivateKey } from './keys.js'
import {
  decodeDisconnect, encodeDisconnect, encodeServerExtInfo,
  encodeSshPacket, tryDecodeSshBanner, tryDecodeSshPacket
} from './packet-codec.js'
import { SshWireWriter } from './wire.js'

export class SshTransport extends EventEmitter {
  #socket
  #role
  #hostKey
  #verifyHostKey
  #handshakeTimeout
  #timer = null
  #rxBuf = Buffer.alloc(0)
  #remoteVersion = null
  #sendSeq = 0
  #recvSeq = 0
  #sessionId = null
  #cipher = { sendKey: null, sendIv: null, recvKey: null, recvIv: null }
  #kex = { done: false, strict: false, remoteExtInfo: false, ignoreGuess: false, localInit: null, remoteInit: null, eph: null, pendingKeys: null, sentNewKeys: false }
  #rekeyQueue = []
  #rekeyWaiter = null
  #draining = false
  #closed = false
  #ready = Promise.withResolvers()

  constructor (socket, options = {}) {
    super()
    if (options.role !== 'client' && options.role !== 'server') {
      throw new TypeError('SshTransport role must be "client" or "server"')
    }
    this.#socket = socket
    this.#role = options.role
    this.#hostKey = typeof options.hostKey === 'string' ? parseOpenSshPrivateKey(options.hostKey) : (options.hostKey ?? null)
    this.#verifyHostKey = options.verifyHostKey ?? null
    this.#handshakeTimeout = options.handshakeTimeout ?? 15_000
    this.#socket.on('data', (chunk) => {
      this.#rxBuf = this.#rxBuf.length === 0 ? chunk : Buffer.concat([this.#rxBuf, chunk])
      this.#drain()
    })
    this.#socket.on('error', (err) => this.#fail(err))
    this.#socket.on('close', () => {
      if (this.#closed) return
      this.#closed = true
      this.#clearTimer()
      this.#ready.reject(new Error('SSH connection closed during handshake'))
      this.#rejectRekey(new Error('SSH connection closed during rekey'))
      this.emit('close')
    })
  }

  get role () { return this.#role }
  get sessionId () { return this.#sessionId }
  get sendSeq () { return this.#sendSeq }
  get recvSeq () { return this.#recvSeq }
  get strictKex () { return this.#kex.strict }

  handshake () {
    this.#startTimer()
    this.#socket.write(`${SSH_BANNER}\r\n`)
    this.#sendKexInit()
    return this.#ready.promise
  }

  #startTimer () {
    this.#clearTimer()
    if (this.#handshakeTimeout > 0) {
      this.#timer = setTimeout(() => this.#fail(new Error('SSH handshake timeout')), this.#handshakeTimeout)
      this.#timer.unref?.()
    }
  }

  #clearTimer () {
    if (this.#timer) { clearTimeout(this.#timer); this.#timer = null }
  }

  rekey () {
    if (this.#closed || !this.#kex.done) return Promise.reject(new Error('SSH transport not ready for rekey'))
    if (this.#rekeyWaiter) return this.#rekeyWaiter.promise
    this.#rekeyWaiter = Promise.withResolvers()
    this.#startTimer()
    this.#sendKexInit()
    return this.#rekeyWaiter.promise
  }

  sendPacket (payload) {
    if (this.#closed) return
    const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
    const type = body[0]
    const isKexOrDisconnect = type === SSH_MSG_DISCONNECT || (type >= 20 && type <= 49)
    if (this.#kex.done && this.#kex.localInit && !this.#kex.sentNewKeys && !isKexOrDisconnect) {
      this.#rekeyQueue.push(body)
      return
    }
    this.#writePacket(body)
  }

  #writePacket (body) {
    const frame = encodeSshPacket(body, this.#cipher.sendKey, this.#cipher.sendIv)
    this.#sendSeq = (this.#sendSeq + 1) >>> 0
    this.#socket.write(frame)
  }

  #tryReadPacket () {
    const decoded = tryDecodeSshPacket(this.#rxBuf, this.#cipher.recvKey, this.#cipher.recvIv)
    if (!decoded) return null
    this.#rxBuf = decoded.rest
    this.#recvSeq = (this.#recvSeq + 1) >>> 0
    return decoded.payload
  }

  #sendKexInit () {
    this.#kex.sentNewKeys = false
    this.#kex.localInit = buildKexInitPayload(this.#role)
    this.#writePacket(this.#kex.localInit)
  }

  #handleKexInit (payload) {
    if (!this.#kex.localInit) this.#sendKexInit()
    this.#kex.remoteInit = Buffer.from(payload)
    const neg = parseAndValidateKexInit(payload, this.#role)
    this.#kex.remoteExtInfo = neg.remoteExtInfo
    this.#kex.ignoreGuess = neg.ignoreNextKexGuess
    if (!this.#kex.done) {
      this.#kex.strict = neg.strictKex
      if (this.#kex.strict && this.#recvSeq !== 1) {
        this.#throwKexError('Strict KEX violation: SSH_MSG_KEXINIT was not the first packet')
      }
    }
    if (this.#role === 'client') {
      this.#kex.eph = generateX25519KeyPair()
      this.sendPacket(new SshWireWriter().writeByte(SSH_MSG_KEX_ECDH_INIT).writeString(this.#kex.eph.rawPublicKey).toBuffer())
    }
  }

  #throwKexError (message) {
    const err = new Error(message)
    err.disconnectReason = SSH_DISCONNECT_KEY_EXCHANGE_FAILED
    throw err
  }

  #handleEcdhInit (payload) {
    if (this.#role !== 'server' || !this.#kex.remoteInit || !this.#hostKey) {
      throw new Error('Unexpected SSH_MSG_KEX_ECDH_INIT')
    }
    const res = completeServerEcdh({
      payload,
      clientVersion: this.#remoteVersion,
      serverVersion: SSH_BANNER,
      clientKexInit: this.#kex.remoteInit,
      serverKexInit: this.#kex.localInit,
      hostKey: this.#hostKey,
      existingSessionId: this.#sessionId
    })
    this.#sessionId = res.sessionId
    this.#kex.pendingKeys = res.keys
    this.sendPacket(res.replyPacket)
    this.#sendNewKeys()
  }

  async #handleEcdhReply (payload) {
    if (this.#role !== 'client' || !this.#kex.eph || !this.#kex.remoteInit) {
      throw new Error('Unexpected SSH_MSG_KEX_ECDH_REPLY')
    }
    const res = await completeClientEcdh({
      payload,
      clientVersion: SSH_BANNER,
      serverVersion: this.#remoteVersion,
      clientKexInit: this.#kex.localInit,
      serverKexInit: this.#kex.remoteInit,
      clientEph: this.#kex.eph,
      verifyHostKey: this.#verifyHostKey,
      existingSessionId: this.#sessionId
    })
    this.#sessionId = res.sessionId
    this.#kex.pendingKeys = res.keys
    this.#kex.eph = null
    this.#sendNewKeys()
  }

  #sendNewKeys () {
    this.#writePacket(Buffer.from([SSH_MSG_NEWKEYS]))
    const keys = this.#kex.pendingKeys
    this.#cipher.sendKey = this.#role === 'client' ? keys.encKeyC2S : keys.encKeyS2C
    this.#cipher.sendIv = this.#role === 'client' ? keys.ivC2S : keys.ivS2C
    this.#kex.sentNewKeys = true
    if (this.#kex.strict) this.#sendSeq = 0
    if (!this.#kex.done && this.#role === 'server' && this.#kex.remoteExtInfo) {
      this.#writePacket(encodeServerExtInfo())
    }
  }

  #handleNewKeys () {
    const keys = this.#kex.pendingKeys
    if (!keys) throw new Error('Unexpected SSH_MSG_NEWKEYS before key derivation')
    this.#cipher.recvKey = this.#role === 'client' ? keys.encKeyS2C : keys.encKeyC2S
    this.#cipher.recvIv = this.#role === 'client' ? keys.ivS2C : keys.ivC2S
    if (this.#kex.strict) this.#recvSeq = 0
    this.#kex.pendingKeys = null
    this.#kex.localInit = null
    this.#kex.remoteInit = null
    this.#kex.sentNewKeys = false
    this.#kex.done = true
    this.#clearTimer()
    this.#ready.resolve(this)
    if (this.#rekeyWaiter) {
      const waiter = this.#rekeyWaiter
      this.#rekeyWaiter = null
      waiter.resolve(this)
    }
    for (const queued of this.#rekeyQueue.splice(0)) this.#writePacket(queued)
  }

  async #drain () {
    if (this.#draining || this.#closed) return
    this.#draining = true
    try {
      while (!this.#closed) {
        if (!this.#remoteVersion) {
          const banner = tryDecodeSshBanner(this.#rxBuf, this.#role)
          this.#rxBuf = banner.rest
          if (!banner.version) break
          this.#remoteVersion = banner.version
          this.emit('banner', this.#remoteVersion)
        }
        const payload = this.#tryReadPacket()
        if (!payload) break
        const pending = this.#handlePacket(payload)
        if (pending) await pending
      }
    } catch (err) {
      this.#fail(err)
    } finally {
      this.#draining = false
    }
  }

  #handlePacket (payload) {
    if (payload.length === 0) throw new Error('Empty SSH packet payload')
    if (this.#kex.ignoreGuess) { this.#kex.ignoreGuess = false; return }
    const type = payload[0]
    if (type === SSH_MSG_DISCONNECT) {
      const info = decodeDisconnect(payload)
      this.emit('disconnect', info)
      this.#fail(new Error(`Peer disconnected (${info.reason}): ${info.description}`))
      return
    }
    if (type === SSH_MSG_KEXINIT) return this.#handleKexInit(payload)
    if (type === SSH_MSG_KEX_ECDH_INIT) return this.#handleEcdhInit(payload)
    if (type === SSH_MSG_KEX_ECDH_REPLY) return this.#handleEcdhReply(payload)
    if (type === SSH_MSG_NEWKEYS) {
      if (payload.length !== 1) throw new Error('Invalid SSH_MSG_NEWKEYS payload')
      return this.#handleNewKeys()
    }
    if ((!this.#kex.done || this.#kex.remoteInit) && this.#kex.strict) {
      this.#throwKexError(`Strict KEX violation: unexpected message ${type} during KEX`)
    }
    if (type === SSH_MSG_IGNORE || type === SSH_MSG_DEBUG || type === SSH_MSG_UNIMPLEMENTED || type === SSH_MSG_EXT_INFO) {
      return
    }
    this.emit('packet', payload)
  }

  sendDisconnect (reason = SSH_DISCONNECT_BY_APPLICATION, description = '') {
    if (this.#closed) return
    this.sendPacket(encodeDisconnect(reason, description))
    this.close()
  }

  #rejectRekey (err) {
    this.#rekeyQueue.length = 0
    if (this.#rekeyWaiter) { this.#rekeyWaiter.reject(err); this.#rekeyWaiter = null }
  }

  #fail (err) {
    if (this.#closed) return
    this.#clearTimer()
    this.#rxBuf = Buffer.alloc(0)
    this.#rejectRekey(err)
    if (err?.disconnectReason && this.#remoteVersion) {
      const frame = encodeSshPacket(encodeDisconnect(err.disconnectReason, err.message), this.#cipher.sendKey, this.#cipher.sendIv)
      this.#sendSeq = (this.#sendSeq + 1) >>> 0
      this.#closed = true
      this.#ready.reject(err)
      if (this.listenerCount('error') > 0) this.emit('error', err)
      this.#socket.end(frame)
      this.emit('close')
      return
    }
    this.#closed = true
    this.#ready.reject(err)
    if (this.listenerCount('error') > 0) this.emit('error', err)
    this.#socket.destroy()
    this.emit('close')
  }

  close () {
    if (this.#closed) return
    this.#closed = true
    this.#clearTimer()
    this.#rxBuf = Buffer.alloc(0)
    const err = new Error('SSH transport closed')
    this.#ready.reject(err)
    this.#rejectRekey(err)
    this.#socket.end()
    this.emit('close')
  }
}
