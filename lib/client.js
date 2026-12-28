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
    this.#privateKey = typeof options.privateKey === 'string' ? parseOpenSshPrivateKey(options.privateKey) : (options.privateKey ?? null)
    this.#password = options.password ?? null
    this.#verifyHostKey = options.verifyHostKey ?? null
    this.#handshakeTimeout = options.handshakeTimeout ?? 15_000
  }

  get transport () { return this.#transport }

  async connect () {
    if (this.#socket) throw new Error('SshClient is already connected')
    const socket = createConnection({ host: this.#host, port: this.#port })
    this.#socket = socket
    socket.setNoDelay(true)
    await new Promise((resolve, reject) => {
      let timer = null
      const settle = (err) => {
        if (timer) clearTimeout(timer)
        socket.removeListener('connect', onConnect)
        socket.removeListener('error', settle)
        socket.removeListener('close', onClose)
        if (err) { socket.destroy(); reject(err) } else resolve()
      }
      const onConnect = () => settle(null)
      const onClose = () => settle(new Error('SSH socket closed during connect'))
      if (this.#handshakeTimeout > 0) {
        timer = setTimeout(() => settle(new Error('SSH TCP connect timeout')), this.#handshakeTimeout).unref()
      }
      socket.once('connect', onConnect)
      socket.once('error', settle)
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
      this.#transport.on('packet', (payload) => this.#connection.handlePacket(payload))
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
    ch.hooks.onExtendedData = (type, chunk) => { if (type === SSH_EXTENDED_DATA_STDERR) stderrChunks.push(chunk) }
    ch.hooks.onClose = (exitStatus, abortErr) => {
      if (abortErr) done.reject(abortErr)
      else done.resolve({ code: exitStatus ?? 0, stdout: Buffer.concat(stdoutChunks), stderr: Buffer.concat(stderrChunks) })
    }
    try {
      await this.#connection.requestChannel(ch.localId, 'exec', new SshWireWriter().writeString(command).toBuffer(), true)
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
      await this.#connection.requestChannel(ch.localId, 'subsystem', new SshWireWriter().writeString('sftp').toBuffer(), true)
      return await sftp.init()
    } catch (err) {
      await sftp.close()
      throw err
    }
  }

  #sendAndWaitAuth (payload) {
    return new Promise((resolve, reject) => {
      const t = this.#transport
      const settle = (err, pkt) => {
        t.removeListener('packet', onPacket)
        t.removeListener('close', onClose)
        t.removeListener('error', onError)
        err ? reject(err) : resolve(pkt)
      }
      const onClose = () => settle(new Error('SSH connection closed during authentication'))
      const onError = (err) => settle(err)
      const onPacket = (pkt) => {
        if (pkt[0] === SSH_MSG_USERAUTH_BANNER) {
          this.emit('authBanner', new SshWireReader(pkt, 1).readString('utf8'))
          return
        }
        settle(null, pkt)
      }
      t.on('packet', onPacket)
      t.once('close', onClose)
      t.once('error', onError)
      t.sendPacket(payload)
    })
  }

  #authReq (method, buildExtra) {
    const w = new SshWireWriter().writeByte(SSH_MSG_USERAUTH_REQUEST).writeString(this.#username).writeString('ssh-connection').writeString(method)
    if (buildExtra) buildExtra(w)
    return this.#sendAndWaitAuth(w.toBuffer())
  }

  async #authenticate () {
    const accept = await this.#sendAndWaitAuth(new SshWireWriter().writeByte(SSH_MSG_SERVICE_REQUEST).writeString('ssh-userauth').toBuffer())
    if (accept[0] !== SSH_MSG_SERVICE_ACCEPT || new SshWireReader(accept, 1).readString('utf8') !== 'ssh-userauth') {
      throw new Error('Server rejected ssh-userauth service request')
    }
    const probe = await this.#authReq('none')
    if (probe[0] === SSH_MSG_USERAUTH_SUCCESS) return
    if (probe[0] !== SSH_MSG_USERAUTH_FAILURE) throw new Error(`Unexpected userauth response: ${probe[0]}`)
    const methods = new SshWireReader(probe, 1).readNameList()

    if (this.#privateKey && methods.includes('publickey')) {
      const pkBlob = this.#privateKey.publicKeyBlob
      const pkOk = await this.#authReq('publickey', (w) => w.writeBoolean(false).writeString(HOSTKEY_ED25519).writeString(pkBlob))
      if (pkOk[0] === SSH_MSG_USERAUTH_PK_OK) {
        const sig = encodeSshEd25519Signature(signEd25519(buildPublicKeySignData(this.#transport.sessionId, this.#username, pkBlob), this.#privateKey))
        const res = await this.#authReq('publickey', (w) => w.writeBoolean(true).writeString(HOSTKEY_ED25519).writeString(pkBlob).writeString(sig))
        if (res[0] === SSH_MSG_USERAUTH_SUCCESS) return
      }
    }
    if (this.#password !== null && methods.includes('password')) {
      const res = await this.#authReq('password', (w) => w.writeBoolean(false).writeString(this.#password))
      if (res[0] === SSH_MSG_USERAUTH_SUCCESS) return
    }
    throw new Error('SSH authentication failed: rejected by server')
  }

  async close () {
    if (this.#closed) return
    this.#closed = true
    this.#transport?.close()
    this.#transport = null
    this.#socket?.destroy()
    this.#socket = null
  }

  async [Symbol.asyncDispose] () {
    await this.close()
  }
}
