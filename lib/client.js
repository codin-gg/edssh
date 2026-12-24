import { EventEmitter } from 'node:events'
import { createConnection } from 'node:net'
import {
  HOSTKEY_ED25519, SSH_MSG_SERVICE_ACCEPT, SSH_MSG_SERVICE_REQUEST,
  SSH_MSG_USERAUTH_BANNER, SSH_MSG_USERAUTH_FAILURE, SSH_MSG_USERAUTH_PK_OK,
  SSH_MSG_USERAUTH_REQUEST, SSH_MSG_USERAUTH_SUCCESS
} from './constants.js'
import { encodeSshEd25519Signature, parseOpenSshPrivateKey, signEd25519 } from './keys.js'
import { buildPublicKeySignData } from './server.js'
import { SshTransport } from './transport.js'
import { SshWireReader, SshWireWriter } from './wire.js'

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
      await this.#authenticate()
      return this
    } catch (err) {
      await this.close()
      throw err
    }
  }

  #nextAuthPacket () {
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        this.#transport?.removeListener('packet', onPacket)
        this.#transport?.removeListener('close', onClose)
        this.#transport?.removeListener('error', onError)
      }
      const onClose = () => { cleanup(); reject(new Error('SSH connection closed during authentication')) }
      const onError = (err) => { cleanup(); reject(err) }
      const onPacket = (payload) => {
        if (payload[0] === SSH_MSG_USERAUTH_BANNER) {
          const r = new SshWireReader(payload, 1)
          this.emit('authBanner', r.readString('utf8'))
          return
        }
        cleanup()
        resolve(payload)
      }
      this.#transport.on('packet', onPacket)
      this.#transport.once('close', onClose)
      this.#transport.once('error', onError)
    })
  }

  async #sendAndWaitAuth (payload) {
    const wait = this.#nextAuthPacket()
    this.#transport.sendPacket(payload)
    return wait
  }

  async #authenticate () {
    const accept = await this.#sendAndWaitAuth(new SshWireWriter()
      .writeByte(SSH_MSG_SERVICE_REQUEST)
      .writeString('ssh-userauth')
      .toBuffer())
    if (accept[0] !== SSH_MSG_SERVICE_ACCEPT || new SshWireReader(accept, 1).readString('utf8') !== 'ssh-userauth') {
      throw new Error('Server rejected ssh-userauth service request')
    }

    const probeNone = await this.#sendAndWaitAuth(new SshWireWriter()
      .writeByte(SSH_MSG_USERAUTH_REQUEST)
      .writeString(this.#username)
      .writeString('ssh-connection')
      .writeString('none')
      .toBuffer())
    if (probeNone[0] === SSH_MSG_USERAUTH_SUCCESS) return
    if (probeNone[0] !== SSH_MSG_USERAUTH_FAILURE) {
      throw new Error(`Unexpected userauth response: ${probeNone[0]}`)
    }
    const methods = new SshWireReader(probeNone, 1).readNameList()

    if (this.#privateKey && methods.includes('publickey')) {
      const pkProbe = await this.#sendAndWaitAuth(new SshWireWriter()
        .writeByte(SSH_MSG_USERAUTH_REQUEST)
        .writeString(this.#username)
        .writeString('ssh-connection')
        .writeString('publickey')
        .writeBoolean(false)
        .writeString(HOSTKEY_ED25519)
        .writeString(this.#privateKey.publicKeyBlob)
        .toBuffer())
      if (pkProbe[0] === SSH_MSG_USERAUTH_PK_OK) {
        const signData = buildPublicKeySignData(this.#transport.sessionId, this.#username, this.#privateKey.publicKeyBlob)
        const sigBlob = encodeSshEd25519Signature(signEd25519(signData, this.#privateKey))
        const pkSigned = await this.#sendAndWaitAuth(new SshWireWriter()
          .writeByte(SSH_MSG_USERAUTH_REQUEST)
          .writeString(this.#username)
          .writeString('ssh-connection')
          .writeString('publickey')
          .writeBoolean(true)
          .writeString(HOSTKEY_ED25519)
          .writeString(this.#privateKey.publicKeyBlob)
          .writeString(sigBlob)
          .toBuffer())
        if (pkSigned[0] === SSH_MSG_USERAUTH_SUCCESS) return
      }
    }

    if (this.#password !== null && methods.includes('password')) {
      const pwResp = await this.#sendAndWaitAuth(new SshWireWriter()
        .writeByte(SSH_MSG_USERAUTH_REQUEST)
        .writeString(this.#username)
        .writeString('ssh-connection')
        .writeString('password')
        .writeBoolean(false)
        .writeString(this.#password)
        .toBuffer())
      if (pwResp[0] === SSH_MSG_USERAUTH_SUCCESS) return
    }

    throw new Error('SSH authentication failed: rejected by server')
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
