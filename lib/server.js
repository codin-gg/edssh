import { createServer } from 'node:net'
import { SshConnection } from './connection.js'
import {
  HOSTKEY_ED25519, SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
  SSH_DISCONNECT_PROTOCOL_ERROR, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE,
  SSH_MSG_SERVICE_ACCEPT, SSH_MSG_SERVICE_REQUEST, SSH_MSG_USERAUTH_FAILURE,
  SSH_MSG_USERAUTH_PK_OK, SSH_MSG_USERAUTH_REQUEST, SSH_MSG_USERAUTH_SUCCESS
} from './constants.js'
import { parseEd25519PublicKeyBlob, parseOpenSshPrivateKey, verifyEd25519 } from './keys.js'
import { PrivateEmitter } from './packet-codec.js'
import { SftpServer } from './sftp-server.js'
import { SshTransport } from './transport.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_AUTH_ATTEMPTS = 20

export function buildPublicKeySignData (sessionId, username, publicKeyBlob) {
  return new SshWireWriter()
    .writeString(sessionId)
    .writeByte(SSH_MSG_USERAUTH_REQUEST)
    .writeString(username)
    .writeString('ssh-connection')
    .writeString('publickey')
    .writeBoolean(true)
    .writeString(HOSTKEY_ED25519)
    .writeString(publicKeyBlob)
    .toBuffer()
}

export class SshServer extends PrivateEmitter {
  #hostKey
  #authenticatePublicKey
  #authenticatePassword
  #onExec
  #sftpRoot
  #maxOpenHandles
  #handshakeTimeout
  #netServer = null
  #sockets = new Set()
  #closed = false

  constructor (options = {}) {
    super()
    if (!options.hostKey) throw new TypeError('SshServer requires a hostKey option')
    this.#hostKey = typeof options.hostKey === 'string' ? parseOpenSshPrivateKey(options.hostKey) : options.hostKey
    this.#authenticatePublicKey = options.authenticatePublicKey ?? null
    this.#authenticatePassword = options.authenticatePassword ?? null
    this.#onExec = options.onExec ?? null
    this.#sftpRoot = options.sftpRoot ?? null
    this.#maxOpenHandles = options.maxOpenHandles ?? 256
    this.#handshakeTimeout = options.handshakeTimeout ?? 15_000
  }

  #availableAuthMethods () {
    const methods = []
    if (this.#authenticatePublicKey) methods.push('publickey')
    if (this.#authenticatePassword) methods.push('password')
    return methods
  }

  async listen (port = 0, host = '127.0.0.1') {
    if (this.#netServer) throw new Error('SshServer is already listening')
    this.#netServer = createServer((socket) => this.#handleSocket(socket))
    await new Promise((resolve, reject) => {
      this.#netServer.once('error', reject)
      this.#netServer.listen(port, host, () => { this.#netServer.removeListener('error', reject); resolve() })
    })
    this.#netServer.on('error', (err) => this.emit('error', err))
    const addr = this.#netServer.address()
    return typeof addr === 'object' && addr ? addr.port : port
  }

  #handleSocket (socket) {
    if (this.#closed) { socket.destroy(); return }
    this.#sockets.add(socket)
    socket.setNoDelay(true)
    socket.on('close', () => this.#sockets.delete(socket))
    const transport = new SshTransport(socket, { role: 'server', hostKey: this.#hostKey, handshakeTimeout: this.#handshakeTimeout })
    const session = { transport, connection: null, userauthAccepted: false, authenticated: false, username: null, attempts: 0 }
    let queue = Promise.resolve()
    transport.on('packet', (payload) => {
      queue = queue.then(() => this.#handleSessionPacket(session, payload)).catch(() => transport.sendDisconnect(SSH_DISCONNECT_PROTOCOL_ERROR, 'Session protocol error'))
    })
    transport.on('error', (err) => { if (this.listenerCount('sessionError') > 0) this.emit('sessionError', err) })
    transport.handshake().catch(() => socket.destroy())
  }

  async #handleSessionPacket (session, payload) {
    if (session.authenticated) {
      session.connection.handlePacket(payload)
      return
    }
    const type = payload[0]
    if (type === SSH_MSG_SERVICE_REQUEST) {
      const service = new SshWireReader(payload, 1).readString('utf8')
      if (service !== 'ssh-userauth') {
        session.transport.sendDisconnect(SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, 'Unsupported service')
        return
      }
      session.userauthAccepted = true
      session.transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_SERVICE_ACCEPT).writeString('ssh-userauth').toBuffer())
      return
    }
    if (type === SSH_MSG_USERAUTH_REQUEST && session.userauthAccepted) {
      await this.#handleUserauth(session, payload)
      return
    }
    session.transport.sendDisconnect(SSH_DISCONNECT_PROTOCOL_ERROR, 'Unexpected pre-auth packet')
  }

  async #handleUserauth (session, payload) {
    session.attempts += 1
    if (session.attempts > MAX_AUTH_ATTEMPTS) {
      session.transport.sendDisconnect(SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE, 'Too many authentication attempts')
      return
    }
    const r = new SshWireReader(payload, 1)
    const username = r.readString('utf8')
    const service = r.readString('utf8')
    const method = r.readString('utf8')
    if (service !== 'ssh-connection') {
      session.transport.sendDisconnect(SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, 'Unsupported auth target service')
      return
    }
    session.username = username
    if (method === 'publickey') return this.#handlePublicKeyAuth(session, username, r)
    if (method === 'password') return this.#handlePasswordAuth(session, username, r)
    this.#sendAuthFailure(session.transport)
  }

  async #handlePublicKeyAuth (session, username, r) {
    const hasSignature = r.readBoolean()
    const algorithm = r.readString('utf8')
    const publicKeyBlob = Buffer.from(r.readString())
    if (algorithm !== HOSTKEY_ED25519 || !this.#authenticatePublicKey) {
      this.#sendAuthFailure(session.transport)
      return
    }
    let parsedKey
    try { parsedKey = parseEd25519PublicKeyBlob(publicKeyBlob) } catch {
      this.#sendAuthFailure(session.transport)
      return
    }
    const publicKey = `${HOSTKEY_ED25519} ${publicKeyBlob.toString('base64')}`
    const allowed = await this.#authenticatePublicKey({
      username,
      publicKey,
      publicKeyBlob,
      rawPublicKey: parsedKey.rawPublicKey,
      algorithm: parsedKey.algorithm,
      fingerprintSha256: parsedKey.fingerprintSha256
    })
    if (!allowed) { this.#sendAuthFailure(session.transport); return }
    if (!hasSignature) {
      session.transport.sendPacket(new SshWireWriter()
        .writeByte(SSH_MSG_USERAUTH_PK_OK)
        .writeString(HOSTKEY_ED25519)
        .writeString(publicKeyBlob)
        .toBuffer())
      return
    }
    const signatureBlob = Buffer.from(r.readString())
    const signData = buildPublicKeySignData(session.transport.sessionId, username, publicKeyBlob)
    if (!verifyEd25519(signData, signatureBlob, parsedKey)) {
      this.#sendAuthFailure(session.transport)
      return
    }
    this.#completeAuth(session)
  }

  async #handlePasswordAuth (session, username, r) {
    const changeReq = r.readBoolean()
    const password = r.readString('utf8')
    if (changeReq || !this.#authenticatePassword) {
      this.#sendAuthFailure(session.transport)
      return
    }
    const allowed = await this.#authenticatePassword({ username, password })
    if (!allowed) {
      this.#sendAuthFailure(session.transport)
      return
    }
    this.#completeAuth(session)
  }

  #completeAuth (session) {
    session.authenticated = true
    session.connection = new SshConnection(session.transport, {
      onExec: this.#onExec,
      onSubsystem: (ch, name, conn) => this.#attachSubsystem(ch, name, conn)
    })
    session.transport.sendPacket(Buffer.from([SSH_MSG_USERAUTH_SUCCESS]))
  }

  #attachSubsystem (ch, name, conn) {
    if (!this.#sftpRoot || name !== 'sftp') return false
    const sftp = new SftpServer({
      sftpRoot: this.#sftpRoot,
      maxOpenHandles: this.#maxOpenHandles,
      send: (frame) => conn.sendData(ch.localId, frame, 0),
      onProtocolError: () => conn.closeChannel(ch.localId)
    })
    ch.hooks.onData = (chunk) => sftp.feed(chunk)
    ch.hooks.onEof = async () => {
      await sftp.close()
      await Promise.all([...ch.pendingWrites])
      conn.sendEof(ch.localId)
      conn.closeChannel(ch.localId)
    }
    ch.hooks.onClose = () => { sftp.close().catch(() => {}) }
    return true
  }

  #sendAuthFailure (transport) {
    transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_USERAUTH_FAILURE)
      .writeNameList(this.#availableAuthMethods())
      .writeBoolean(false)
      .toBuffer())
  }

  async close () {
    if (this.#closed) return
    this.#closed = true
    for (const socket of this.#sockets) socket.destroy()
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
