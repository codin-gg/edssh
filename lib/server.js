import { EventEmitter } from 'node:events'
import { createServer } from 'node:net'
import { parseOpenSshPrivateKey } from './keys.js'
import { SshTransport } from './transport.js'

export class SshServer extends EventEmitter {
  #hostKey
  #authenticatePublicKey
  #authenticatePassword
  #onExec
  #sftpRoot
  #netServer = null
  #sockets = new Set()
  #closed = false

  constructor (options = {}) {
    super()
    if (!options.hostKey) {
      throw new TypeError('SshServer requires a hostKey option')
    }
    this.#hostKey = typeof options.hostKey === 'string'
      ? parseOpenSshPrivateKey(options.hostKey)
      : options.hostKey
    this.#authenticatePublicKey = options.authenticatePublicKey ?? null
    this.#authenticatePassword = options.authenticatePassword ?? null
    this.#onExec = options.onExec ?? null
    this.#sftpRoot = options.sftpRoot ?? null
  }

  get authHandlers () {
    return {
      authenticatePublicKey: this.#authenticatePublicKey,
      authenticatePassword: this.#authenticatePassword,
      onExec: this.#onExec,
      sftpRoot: this.#sftpRoot
    }
  }

  async listen (port = 0, host = '127.0.0.1') {
    if (this.#netServer) throw new Error('SshServer is already listening')
    this.#netServer = createServer((socket) => this.#handleSocket(socket))
    await new Promise((resolve, reject) => {
      this.#netServer.once('error', reject)
      this.#netServer.listen(port, host, () => {
        this.#netServer.removeListener('error', reject)
        resolve()
      })
    })
    this.#netServer.on('error', (err) => this.emit('error', err))
    const addr = this.#netServer.address()
    return typeof addr === 'object' && addr ? addr.port : port
  }

  #handleSocket (socket) {
    if (this.#closed) {
      socket.destroy()
      return
    }
    this.#sockets.add(socket)
    socket.setNoDelay(true)
    socket.on('close', () => this.#sockets.delete(socket))

    const transport = new SshTransport(socket, {
      role: 'server',
      hostKey: this.#hostKey
    })
    transport.on('error', (err) => {
      if (this.listenerCount('sessionError') > 0) this.emit('sessionError', err)
    })
    transport.handshake().catch(() => {
      socket.destroy()
    })
  }

  async close () {
    if (this.#closed) return
    this.#closed = true
    for (const socket of this.#sockets) {
      socket.destroy()
    }
    this.#sockets.clear()
    if (this.#netServer) {
      const srv = this.#netServer
      this.#netServer = null
      await new Promise((resolve) => srv.close(() => resolve()))
    }
  }

  async [Symbol.asyncDispose] () {
    await this.close()
  }
}

export function createSshServer (options) {
  return new SshServer(options)
}
