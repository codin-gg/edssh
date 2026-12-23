import { EventEmitter } from 'node:events'
import { createConnection } from 'node:net'
import { parseOpenSshPrivateKey } from './keys.js'
import { SshTransport } from './transport.js'

export class SshClient extends EventEmitter {
  #host
  #port
  #username
  #privateKey
  #password
  #verifyHostKey
  #socket = null
  #transport = null
  #closed = false

  constructor (options = {}) {
    super()
    if (!options.username) throw new TypeError('SshClient requires a username')
    this.#host = options.host ?? '127.0.0.1'
    this.#port = options.port ?? 22
    this.#username = options.username
    this.#privateKey = typeof options.privateKey === 'string'
      ? parseOpenSshPrivateKey(options.privateKey)
      : (options.privateKey ?? null)
    this.#password = options.password ?? null
    this.#verifyHostKey = options.verifyHostKey ?? null
  }

  get username () { return this.#username }
  get credentials () { return { privateKey: this.#privateKey, password: this.#password } }

  async connect () {
    if (this.#transport) throw new Error('SshClient is already connected')
    const socket = createConnection({ host: this.#host, port: this.#port })
    socket.setNoDelay(true)
    await new Promise((resolve, reject) => {
      socket.once('connect', () => {
        socket.removeListener('error', reject)
        resolve()
      })
      socket.once('error', reject)
    })

    this.#socket = socket
    this.#transport = new SshTransport(socket, {
      role: 'client',
      verifyHostKey: this.#verifyHostKey
    })
    this.#transport.on('error', (err) => {
      if (this.listenerCount('error') > 0) this.emit('error', err)
    })

    try {
      await this.#transport.handshake()
      return this
    } catch (err) {
      await this.close()
      throw err
    }
  }

  async close () {
    if (this.#closed) return
    this.#closed = true
    if (this.#transport) {
      this.#transport.close()
      this.#transport = null
    }
    if (this.#socket) {
      this.#socket.destroy()
      this.#socket = null
    }
  }

  async [Symbol.asyncDispose] () {
    await this.close()
  }
}
