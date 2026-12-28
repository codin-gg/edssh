import {
  SFTP_VERSION, SSH_FX_EOF, SSH_FX_OK, SSH_FXF_CREAT, SSH_FXF_READ,
  SSH_FXF_TRUNC, SSH_FXF_WRITE, SSH_FXP_ATTRS, SSH_FXP_CLOSE, SSH_FXP_DATA,
  SSH_FXP_FSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_LSTAT, SSH_FXP_MKDIR,
  SSH_FXP_NAME, SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READ, SSH_FXP_READDIR,
  SSH_FXP_REALPATH, SSH_FXP_REMOVE, SSH_FXP_RENAME, SSH_FXP_RMDIR,
  SSH_FXP_STAT, SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE
} from './constants.js'
import { createSftpError, readSftpAttrs, writeSftpAttrs } from './sftp-attrs.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_SFTP_PACKET = 262_144
const SFTP_IO_CHUNK = 32_768
const SFTP_PIPELINE = 16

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
    if (version !== SFTP_VERSION) throw new Error(`Unsupported SFTP server version: ${version}`)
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

  #readHandle (pkt) {
    if (pkt[0] === SSH_FXP_STATUS) this.#expectOk(pkt)
    if (pkt[0] !== SSH_FXP_HANDLE) throw new Error(`Expected SSH_FXP_HANDLE, got ${pkt[0]}`)
    return Buffer.from(new SshWireReader(pkt, 5).readString())
  }

  #readAttrsPacket (pkt) {
    if (pkt[0] === SSH_FXP_STATUS) this.#expectOk(pkt)
    if (pkt[0] !== SSH_FXP_ATTRS) throw new Error(`Expected SSH_FXP_ATTRS, got ${pkt[0]}`)
    return readSftpAttrs(new SshWireReader(pkt, 5))
  }

  #readNamesPacket (pkt) {
    if (pkt[0] === SSH_FXP_STATUS) this.#expectOk(pkt)
    if (pkt[0] !== SSH_FXP_NAME) throw new Error(`Expected SSH_FXP_NAME, got ${pkt[0]}`)
    const r = new SshWireReader(pkt, 5)
    const count = r.readUint32()
    const entries = []
    for (let i = 0; i < count; i++) {
      entries.push({ filename: r.readString('utf8'), longname: r.readString('utf8'), attrs: readSftpAttrs(r) })
    }
    return entries
  }

  async #openHandle (remotePath, pflags, attrs = {}) {
    return this.#readHandle(await this.#request(SSH_FXP_OPEN, (w) => {
      w.writeString(remotePath).writeUint32(pflags)
      writeSftpAttrs(w, attrs)
    }))
  }

  async #closeHandle (handle) {
    this.#expectOk(await this.#request(SSH_FXP_CLOSE, (w) => w.writeString(handle)))
  }

  async readFile (remotePath) {
    const handle = await this.#openHandle(remotePath, SSH_FXF_READ)
    try {
      const { size } = this.#readAttrsPacket(await this.#request(SSH_FXP_FSTAT, (w) => w.writeString(handle)))
      const count = Math.ceil(size / SFTP_IO_CHUNK)
      const slots = new Array(count)
      const inflight = new Set()
      for (let i = 0; i < count; i++) {
        const pos = BigInt(i * SFTP_IO_CHUNK)
        const task = this.#request(SSH_FXP_READ, (w) => w.writeString(handle).writeUint64(pos).writeUint32(SFTP_IO_CHUNK)).then((pkt) => {
          if (pkt[0] === SSH_FXP_STATUS) {
            if (new SshWireReader(pkt, 5).readUint32() === SSH_FX_EOF) { slots[i] = Buffer.alloc(0); return }
            this.#expectOk(pkt)
          }
          if (pkt[0] !== SSH_FXP_DATA) throw new Error(`Unexpected SFTP read response: ${pkt[0]}`)
          slots[i] = Buffer.from(new SshWireReader(pkt, 5).readString())
        })
        inflight.add(task)
        task.finally(() => inflight.delete(task))
        if (inflight.size >= SFTP_PIPELINE) await Promise.race(inflight)
      }
      await Promise.all(inflight)
      const chunks = []
      let offset = 0
      for (let i = 0; i < count; i++) {
        chunks.push(slots[i])
        offset += slots[i].length
        if (slots[i].length < SFTP_IO_CHUNK) break
      }
      while (true) {
        const pos = BigInt(offset)
        const pkt = await this.#request(SSH_FXP_READ, (w) => w.writeString(handle).writeUint64(pos).writeUint32(SFTP_IO_CHUNK))
        if (pkt[0] === SSH_FXP_STATUS) {
          if (new SshWireReader(pkt, 5).readUint32() === SSH_FX_EOF) break
          this.#expectOk(pkt)
        }
        if (pkt[0] !== SSH_FXP_DATA) throw new Error(`Unexpected SFTP read response: ${pkt[0]}`)
        const chunk = Buffer.from(new SshWireReader(pkt, 5).readString())
        chunks.push(chunk)
        offset += chunk.length
      }
      return Buffer.concat(chunks)
    } finally {
      await this.#closeHandle(handle).catch(() => {})
    }
  }

  async writeFile (remotePath, data, options = {}) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data)
    const handle = await this.#openHandle(remotePath, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC, { permissions: options.mode ?? 0o644 })
    const inflight = new Set()
    let offset = 0
    try {
      while (offset < buf.length) {
        const slice = buf.subarray(offset, offset + SFTP_IO_CHUNK)
        const pos = BigInt(offset)
        offset += slice.length
        const task = this.#request(SSH_FXP_WRITE, (w) => w.writeString(handle).writeUint64(pos).writeString(slice)).then((pkt) => this.#expectOk(pkt))
        inflight.add(task)
        task.finally(() => inflight.delete(task))
        if (inflight.size >= SFTP_PIPELINE) await Promise.race(inflight)
      }
      await Promise.all(inflight)
    } finally {
      await Promise.allSettled(inflight)
      await this.#closeHandle(handle).catch(() => {})
    }
  }

  async stat (remotePath) { return this.#readAttrsPacket(await this.#request(SSH_FXP_STAT, (w) => w.writeString(remotePath))) }
  async lstat (remotePath) { return this.#readAttrsPacket(await this.#request(SSH_FXP_LSTAT, (w) => w.writeString(remotePath))) }
  async mkdir (remotePath, attrs = { permissions: 0o755 }) { this.#expectOk(await this.#request(SSH_FXP_MKDIR, (w) => writeSftpAttrs(w.writeString(remotePath), attrs))) }
  async rmdir (remotePath) { this.#expectOk(await this.#request(SSH_FXP_RMDIR, (w) => w.writeString(remotePath))) }
  async unlink (remotePath) { this.#expectOk(await this.#request(SSH_FXP_REMOVE, (w) => w.writeString(remotePath))) }
  async rename (oldPath, newPath) { this.#expectOk(await this.#request(SSH_FXP_RENAME, (w) => w.writeString(oldPath).writeString(newPath))) }

  async realpath (remotePath) {
    const list = this.#readNamesPacket(await this.#request(SSH_FXP_REALPATH, (w) => w.writeString(remotePath)))
    return list[0]?.filename ?? '/'
  }

  async readdir (remotePath) {
    const handle = this.#readHandle(await this.#request(SSH_FXP_OPENDIR, (w) => w.writeString(remotePath)))
    const entries = []
    try {
      while (true) {
        const pkt = await this.#request(SSH_FXP_READDIR, (w) => w.writeString(handle))
        if (pkt[0] === SSH_FXP_STATUS) {
          if (new SshWireReader(pkt, 5).readUint32() === SSH_FX_EOF) break
          this.#expectOk(pkt)
        }
        for (const item of this.#readNamesPacket(pkt)) {
          if (item.filename !== '.' && item.filename !== '..') entries.push(item)
        }
      }
      return entries
    } finally {
      await this.#closeHandle(handle).catch(() => {})
    }
  }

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
    const r = new SshWireReader(pkt, 1)
    if (pkt[0] === SSH_FXP_VERSION) {
      this.#versionWaiter?.resolve(r.readUint32())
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
    if (this.#versionWaiter) { this.#versionWaiter.reject(err); this.#versionWaiter = null }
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
