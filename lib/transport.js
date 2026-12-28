import {
  SSH_BANNER, SSH_DISCONNECT_BY_APPLICATION, SSH_MSG_DEBUG, SSH_MSG_DISCONNECT,
  SSH_MSG_EXT_INFO, SSH_MSG_IGNORE, SSH_MSG_KEX_ECDH_INIT,
  SSH_MSG_KEX_ECDH_REPLY, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS, SSH_MSG_UNIMPLEMENTED
} from './constants.js'
import {
  buildEcdhInitPacket, buildKexInitPayload, completeClientEcdh, completeServerEcdh,
  generateX25519KeyPair, parseAndValidateKexInit, throwKexError
} from './kex.js'
import { parseOpenSshPrivateKey } from './keys.js'
import {
  PrivateEmitter, decodeDisconnect, encodeDisconnect, encodeServerExtInfo,
  encodeSshPacket, tryDecodeSshBanner, tryDecodeSshPacket
} from './packet-codec.js'

export class SshTransport extends PrivateEmitter {
  #socket
  #role
  #opts
  #rxBuf = Buffer.alloc(0)
  #state = { remoteVersion: null, sendSeq: 0, recvSeq: 0, sessionId: null, timer: null, draining: false, closed: false }
  #cipher = { sendKey: null, sendIv: null, recvKey: null, recvIv: null }
  #kex = { done: false, strict: false, remoteExtInfo: false, ignoreGuess: false, localInit: null, remoteInit: null, eph: null, pendingKeys: null, sentNewKeys: false }
  #rekeyQueue = []
  #rekeyWaiter = null
  #ready = Promise.withResolvers()

  constructor (socket, options = {}) {
    super()
    if (options.role !== 'client' && options.role !== 'server') throw new TypeError('SshTransport role must be "client" or "server"')
    this.#socket = socket
    this.#role = options.role
    this.#opts = {
      hostKey: typeof options.hostKey === 'string' ? parseOpenSshPrivateKey(options.hostKey) : (options.hostKey ?? null),
      verifyHostKey: options.verifyHostKey ?? null,
      handshakeTimeout: options.handshakeTimeout ?? 15_000
    }
    this.#socket.on('data', (chunk) => {
      this.#rxBuf = this.#rxBuf.length === 0 ? chunk : Buffer.concat([this.#rxBuf, chunk])
      this.#drain()
    })
    this.#socket.on('error', (err) => this.#fail(err))
    this.#socket.on('close', () => this.#teardown(new Error('SSH connection closed'), false))
  }

  get role () { return this.#role }
  get sessionId () { return this.#state.sessionId }
  get sendSeq () { return this.#state.sendSeq }
  get recvSeq () { return this.#state.recvSeq }
  get strictKex () { return this.#kex.strict }

  handshake () {
    this.#startTimer()
    this.#socket.write(`${SSH_BANNER}\r\n`)
    this.#sendKexInit()
    return this.#ready.promise
  }

  rekey () {
    if (this.#state.closed || !this.#kex.done) return Promise.reject(new Error('SSH transport not ready for rekey'))
    if (!this.#rekeyWaiter) {
      this.#rekeyWaiter = Promise.withResolvers()
      this.#startTimer()
      this.#sendKexInit()
    }
    return this.#rekeyWaiter.promise
  }

  #startTimer () {
    this.#clearTimer()
    if (this.#opts.handshakeTimeout > 0) this.#state.timer = setTimeout(() => this.#fail(new Error('SSH handshake timeout')), this.#opts.handshakeTimeout).unref()
  }

  #clearTimer () { if (this.#state.timer) { clearTimeout(this.#state.timer); this.#state.timer = null } }

  sendPacket (payload) {
    if (this.#state.closed) return
    const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
    const type = body[0]
    if (this.#kex.done && this.#kex.localInit && !this.#kex.sentNewKeys && type !== SSH_MSG_DISCONNECT && (type < 20 || type > 49)) {
      this.#rekeyQueue.push(body)
      return
    }
    this.#writePacket(body)
  }

  #writePacket (body) {
    const frame = encodeSshPacket(body, this.#cipher.sendKey, this.#cipher.sendIv)
    this.#state.sendSeq = (this.#state.sendSeq + 1) >>> 0
    this.#socket.write(frame)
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
      if (this.#kex.strict && this.#state.recvSeq !== 1) throwKexError('Strict KEX violation: SSH_MSG_KEXINIT must be first')
    }
    if (this.#role === 'client') {
      this.#kex.eph = generateX25519KeyPair()
      this.#writePacket(buildEcdhInitPacket(this.#kex.eph.rawPublicKey))
    }
  }

  #handleEcdhInit (payload) {
    if (this.#role !== 'server' || !this.#kex.remoteInit || !this.#opts.hostKey) throwKexError('Unexpected SSH_MSG_KEX_ECDH_INIT')
    const res = completeServerEcdh({
      payload, clientVersion: this.#state.remoteVersion, serverVersion: SSH_BANNER, clientKexInit: this.#kex.remoteInit, serverKexInit: this.#kex.localInit, hostKey: this.#opts.hostKey, existingSessionId: this.#state.sessionId
    })
    this.#state.sessionId = res.sessionId
    this.#kex.pendingKeys = res.keys
    this.#writePacket(res.replyPacket)
    this.#sendNewKeys()
  }

  async #handleEcdhReply (payload) {
    if (this.#role !== 'client' || !this.#kex.eph || !this.#kex.remoteInit) throwKexError('Unexpected SSH_MSG_KEX_ECDH_REPLY')
    const res = await completeClientEcdh({
      payload, clientVersion: SSH_BANNER, serverVersion: this.#state.remoteVersion, clientKexInit: this.#kex.localInit, serverKexInit: this.#kex.remoteInit, clientEph: this.#kex.eph, verifyHostKey: this.#opts.verifyHostKey, existingSessionId: this.#state.sessionId
    })
    this.#state.sessionId = res.sessionId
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
    if (this.#kex.strict) this.#state.sendSeq = 0
    if (!this.#kex.done && this.#role === 'server' && this.#kex.remoteExtInfo) this.#writePacket(encodeServerExtInfo())
  }

  #handleNewKeys () {
    const keys = this.#kex.pendingKeys
    if (!keys) throwKexError('Unexpected SSH_MSG_NEWKEYS')
    this.#cipher.recvKey = this.#role === 'client' ? keys.encKeyS2C : keys.encKeyC2S
    this.#cipher.recvIv = this.#role === 'client' ? keys.ivS2C : keys.ivC2S
    if (this.#kex.strict) this.#state.recvSeq = 0
    Object.assign(this.#kex, { pendingKeys: null, localInit: null, remoteInit: null, sentNewKeys: false, done: true })
    this.#clearTimer()
    this.#ready.resolve(this)
    if (this.#rekeyWaiter) { const w = this.#rekeyWaiter; this.#rekeyWaiter = null; w.resolve(this) }
    for (const queued of this.#rekeyQueue.splice(0)) this.#writePacket(queued)
  }

  async #drain () {
    if (this.#state.draining || this.#state.closed) return
    this.#state.draining = true
    try {
      while (!this.#state.closed) {
        if (!this.#state.remoteVersion) {
          const banner = tryDecodeSshBanner(this.#rxBuf, this.#role)
          this.#rxBuf = banner.rest
          if (!banner.version) break
          this.#state.remoteVersion = banner.version
          this.emit('banner', banner.version)
        }
        const decoded = tryDecodeSshPacket(this.#rxBuf, this.#cipher.recvKey, this.#cipher.recvIv)
        if (!decoded) break
        this.#rxBuf = decoded.rest
        this.#state.recvSeq = (this.#state.recvSeq + 1) >>> 0
        const pending = this.#handlePacket(decoded.payload)
        if (pending) await pending
      }
    } catch (err) {
      this.#fail(err)
    } finally {
      this.#state.draining = false
    }
  }

  #handlePacket (payload) {
    if (payload.length === 0) throw new Error('Empty SSH packet payload')
    if (this.#kex.ignoreGuess) { this.#kex.ignoreGuess = false; return }
    const type = payload[0]
    if (type === SSH_MSG_DISCONNECT) {
      const info = decodeDisconnect(payload)
      this.emit('disconnect', info)
      return this.#fail(new Error(`Peer disconnected (${info.reason}): ${info.description}`))
    }
    if (type === SSH_MSG_KEXINIT) return this.#handleKexInit(payload)
    if (type === SSH_MSG_KEX_ECDH_INIT) return this.#handleEcdhInit(payload)
    if (type === SSH_MSG_KEX_ECDH_REPLY) return this.#handleEcdhReply(payload)
    if (type === SSH_MSG_NEWKEYS) {
      if (payload.length !== 1) throwKexError('Invalid SSH_MSG_NEWKEYS payload')
      return this.#handleNewKeys()
    }
    if ((!this.#kex.done || this.#kex.remoteInit) && this.#kex.strict) throwKexError(`Strict KEX violation: unexpected message ${type}`)
    if (type === SSH_MSG_IGNORE || type === SSH_MSG_DEBUG || type === SSH_MSG_UNIMPLEMENTED || type === SSH_MSG_EXT_INFO) return
    this.emit('packet', payload)
  }

  sendDisconnect (reason = SSH_DISCONNECT_BY_APPLICATION, description = '') {
    if (!this.#state.closed) { this.#writePacket(encodeDisconnect(reason, description)); this.close() }
  }

  #teardown (err, endGracefully, finalFrame = null) {
    if (this.#state.closed) return
    this.#state.closed = true
    this.#clearTimer()
    this.#rxBuf = Buffer.alloc(0)
    this.#rekeyQueue.length = 0
    this.#ready.reject(err)
    if (this.#rekeyWaiter) { this.#rekeyWaiter.reject(err); this.#rekeyWaiter = null }
    if (endGracefully) this.#socket.end()
    else if (finalFrame) this.#socket.end(finalFrame)
    this.emit('close')
  }

  #fail (err) {
    if (this.#state.closed) return
    const discFrame = (err?.disconnectReason && this.#state.remoteVersion)
      ? encodeSshPacket(encodeDisconnect(err.disconnectReason, err.message), this.#cipher.sendKey, this.#cipher.sendIv)
      : null
    if (this.listenerCount('error') > 0) this.emit('error', err)
    if (!discFrame) this.#socket.destroy()
    this.#teardown(err, false, discFrame)
  }

  close () { this.#teardown(new Error('SSH transport closed'), true) }
}
