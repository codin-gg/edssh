import {
  SFTP_VERSION, SSH_FX_OK, SSH_FXP_INIT,
  SSH_FXP_STATUS, SSH_FXP_VERSION
} from './constants.js'
import { createSftpError } from './sftp-attrs.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_SFTP_PACKET = 262_144

export class SftpClient {
  #connection
  #channelId
  #rxBuf = Buffer.alloc(0)
  #pending = new Map()
  #nextId = 1
  #versionWaiter = null
  #closed = false

  constructor (connection, channel) {
    this.#connection = connection
    this.#channelId = channel.localId
    channel.hooks.onData = (chunk) => this.#feed(chunk)
    channel.hooks.onClose = () => this.#handleClose()
  }

  async init () {
    this.#versionWaiter = Promise.withResolvers()
    this.#sendPacket(new SshWireWriter().writeByte(SSH_FXP_INIT).writeUint32(SFTP_VERSION).toBuffer())
    const version = await this.#versionWaiter.promise
    if (version !== SFTP_VERSION) {
      throw new Error(`Unsupported SFTP server version: ${version}`)
    }
    return this
  }

  #sendPacket (body) {
    if (this.#closed) throw new Error('SFTP client is closed')
    const frame = Buffer.allocUnsafe(4 + body.length)
    frame.writeUInt32BE(body.length, 0)
    body.copy(frame, 4)
    return this.#connection.sendData(this.#channelId, frame, 0)
  }

  async #request (type, buildPayload) {
    if (this.#closed) throw new Error('SFTP client is closed')
    const id = this.#nextId++
    const waiter = Promise.withResolvers()
    this.#pending.set(id, waiter)
    const w = new SshWireWriter().writeByte(type).writeUint32(id)
    buildPayload(w)
    try {
      await this.#sendPacket(w.toBuffer())
    } catch (err) {
      this.#pending.delete(id)
      throw err
    }
    return waiter.promise
  }

  #expectOk (pkt) {
    const r = new SshWireReader(pkt, 5)
    if (pkt[0] !== SSH_FXP_STATUS) throw new Error(`Expected SSH_FXP_STATUS, got ${pkt[0]}`)
    const code = r.readUint32()
    const msg = r.remaining >= 4 ? r.readString('utf8') : 'SFTP error'
    if (code !== SSH_FX_OK) throw createSftpError(code, `SFTP error (${code}): ${msg}`)
  }

  get requestHelper () { return { request: (t, b) => this.#request(t, b), expectOk: (p) => this.#expectOk(p) } }

  #feed (chunk) {
    this.#rxBuf = this.#rxBuf.length === 0 ? chunk : Buffer.concat([this.#rxBuf, chunk])
    while (this.#rxBuf.length >= 4) {
      const pktLen = this.#rxBuf.readUInt32BE(0)
      if (pktLen < 1 || pktLen > MAX_SFTP_PACKET) {
        this.#failAll(new Error(`Invalid SFTP response length: ${pktLen}`))
        this.close()
        return
      }
      if (this.#rxBuf.length < 4 + pktLen) break
      const pkt = Buffer.from(this.#rxBuf.subarray(4, 4 + pktLen))
      this.#rxBuf = this.#rxBuf.subarray(4 + pktLen)
      this.#handlePacket(pkt)
    }
  }

  #handlePacket (pkt) {
    const type = pkt[0]
    const r = new SshWireReader(pkt, 1)
    if (type === SSH_FXP_VERSION) {
      const ver = r.readUint32()
      this.#versionWaiter?.resolve(ver)
      this.#versionWaiter = null
      return
    }
    const id = r.readUint32()
    const waiter = this.#pending.get(id)
    if (!waiter) return
    this.#pending.delete(id)
    waiter.resolve(pkt)
  }

  #handleClose () {
    this.#closed = true
    this.#failAll(new Error('SFTP channel closed'))
  }

  #failAll (err) {
    if (this.#versionWaiter) {
      this.#versionWaiter.reject(err)
      this.#versionWaiter = null
    }
    for (const waiter of this.#pending.values()) waiter.reject(err)
    this.#pending.clear()
  }

  async close () {
    if (this.#closed) return
    this.#closed = true
    this.#failAll(new Error('SFTP client closed'))
    this.#connection.sendEof(this.#channelId)
    this.#connection.closeChannel(this.#channelId)
  }

  async [Symbol.asyncDispose] () {
    await this.close()
  }
}
