import { createConnection } from 'node:net'
import { SshConnection } from './connection.js'
import {
  HOSTKEY_ED25519, SSH_EXTENDED_DATA_STDERR, SSH_MSG_SERVICE_ACCEPT, SSH_MSG_SERVICE_REQUEST,
  SSH_MSG_USERAUTH_BANNER, SSH_MSG_USERAUTH_FAILURE, SSH_MSG_USERAUTH_PK_OK,
  SSH_MSG_USERAUTH_REQUEST, SSH_MSG_USERAUTH_SUCCESS
} from './constants.js'
import { encodeSshEd25519Signature, parseOpenSshPrivateKey, signEd25519 } from './keys.js'
import { PrivateEmitter } from './packet-codec.js'
import { buildPublicKeySignData } from './server.js'
import { SftpClient } from './sftp-client.js'
import { SshTransport } from './transport.js'
import { SshWireReader, SshWireWriter } from './wire.js'

export class SshClient extends PrivateEmitter {
  #host
  #port
  #username
  #privateKey
  #password
  #verifyHostKey
  #handshakeTimeout
  #socket = null
  #transport = null
  #connection = null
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
    this.#handshakeTimeout = options.handshakeTimeout ?? 15_000
  }

  get transport () { return this.#transport }

  async connect () {
    if (this.#transport || this.#socket) throw new Error('SshClient is already connected')
    const socket = createConnection({ host: this.#host, port: this.#port })
    this.#socket = socket
    socket.setNoDelay(true)
    await new Promise((resolve, reject) => {
      const timer = this.#handshakeTimeout > 0
        ? setTimeout(() => { cleanup(); socket.destroy(); reject(new Error('SSH TCP connect timeout')) }, this.#handshakeTimeout)
        : null
      timer?.unref?.()
      const cleanup = () => {
        if (timer) clearTimeout(timer)
        socket.removeListener('connect', onConnect)
        socket.removeListener('error', onError)
        socket.removeListener('close', onClose)
      }
      const onConnect = () => { cleanup(); resolve() }
      const onError = (err) => { cleanup(); reject(err) }
      const onClose = () => { cleanup(); reject(new Error('SSH socket closed during connect')) }
      socket.once('connect', onConnect)
      socket.once('error', onError)
      socket.once('close', onClose)
    })

    this.#transport = new SshTransport(socket, {
      role: 'client',
      verifyHostKey: this.#verifyHostKey,
      handshakeTimeout: this.#handshakeTimeout
    })
    this.#transport.on('error', (err) => {
      if (this.listenerCount('error') > 0) this.emit('error', err)
    })

    try {
      await this.#transport.handshake()
      await this.#authenticate()
      this.#connection = new SshConnection(this.#transport)
      this.#transport.on('packet', (payload) => this.#connection?.handlePacket(payload))
      return this
    } catch (err) {
      await this.close()
      throw err
    }
  }

  async rekey () {
    if (!this.#transport || this.#closed) throw new Error('SshClient is not connected')
    await this.#transport.rekey()
  }

  async exec (command) {
    if (!this.#connection || this.#closed) throw new Error('SshClient is not connected')
    const ch = await this.#connection.openSession()
    const stdoutChunks = []
    const stderrChunks = []
    const done = Promise.withResolvers()
    ch.hooks.onData = (chunk) => stdoutChunks.push(chunk)
    ch.hooks.onExtendedData = (type, chunk) => {
      if (type === SSH_EXTENDED_DATA_STDERR) stderrChunks.push(chunk)
    }
    ch.hooks.onClose = (exitStatus, abortErr) => {
      if (abortErr) { done.reject(abortErr); return }
      done.resolve({
        code: exitStatus ?? 0,
        stdout: Buffer.concat(stdoutChunks),
        stderr: Buffer.concat(stderrChunks)
      })
    }
    try {
      const extra = new SshWireWriter().writeString(command).toBuffer()
      await this.#connection.requestChannel(ch.localId, 'exec', extra, true)
    } catch (err) {
      this.#connection.closeChannel(ch.localId)
      throw err
    }
    return done.promise
  }

  async openSftp () {
    if (!this.#connection || this.#closed) throw new Error('SshClient is not connected')
    const ch = await this.#connection.openSession()
    const sftp = new SftpClient(this.#connection, ch)
    try {
      const extra = new SshWireWriter().writeString('sftp').toBuffer()
      await this.#connection.requestChannel(ch.localId, 'subsystem', extra, true)
      return await sftp.init()
    } catch (err) {
      await sftp.close()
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
