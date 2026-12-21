import { randomBytes } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { SSH_BANNER } from './constants.js'
import { parseOpenSshPrivateKey } from './keys.js'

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

  handshake () {
    this.#socket.write(`${this.#localVersion}\r\n`)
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
