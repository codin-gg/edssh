import { EventEmitter } from 'node:events'
import { SSH_BANNER } from './constants.js'
import { parseOpenSshPrivateKey } from './keys.js'

export class SshTransport extends EventEmitter {
  #socket
  #role
  #hostKey
  #verifyHostKey
  #rxBuf = Buffer.alloc(0)
  #bannerReceived = false
  #localVersion = SSH_BANNER
  #remoteVersion = null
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

  handshake () {
    this.#socket.write(`${this.#localVersion}\r\n`)
    return this.#readyPromise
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
      if (!this.#bannerReceived && this.#tryReadBanner()) {
        this.emit('banner', this.#remoteVersion)
      }
    } catch (err) {
      this.#fail(err)
    } finally {
      this.#draining = false
    }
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
