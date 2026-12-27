import { chmod, lstat, mkdir, open, readdir, rename, rmdir, stat, truncate, unlink, utimes } from 'node:fs/promises'
import { join } from 'node:path'
import {
  SFTP_VERSION, SSH_FILEXFER_ATTR_ACMODTIME, SSH_FILEXFER_ATTR_PERMISSIONS,
  SSH_FILEXFER_ATTR_SIZE, SSH_FX_BAD_MESSAGE, SSH_FX_EOF, SSH_FX_FAILURE,
  SSH_FX_OK, SSH_FX_OP_UNSUPPORTED, SSH_FXF_CREAT, SSH_FXP_ATTRS, SSH_FXP_CLOSE,
  SSH_FXP_DATA, SSH_FXP_FSETSTAT, SSH_FXP_FSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT,
  SSH_FXP_LSTAT, SSH_FXP_MKDIR, SSH_FXP_NAME, SSH_FXP_OPEN, SSH_FXP_OPENDIR,
  SSH_FXP_READ, SSH_FXP_READDIR, SSH_FXP_REALPATH, SSH_FXP_REMOVE,
  SSH_FXP_RENAME, SSH_FXP_RMDIR, SSH_FXP_SETSTAT, SSH_FXP_STAT,
  SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE
} from './constants.js'
import {
  createSftpError, formatLongname, mapErrorToSftpStatus, pflagsToNodeFlags,
  readSftpAttrs, resolveRealSftpPath, statsToSftpAttrs, writeSftpAttrs
} from './sftp-attrs.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const MAX_SFTP_PACKET = 262_144
const MAX_READ_CHUNK = 65_536
const DEFAULT_MAX_HANDLES = 256

export class SftpServer {
  #sftpRoot
  #maxOpenHandles
  #send
  #onProtocolError
  #rxBuf = Buffer.alloc(0)
  #handles = new Map()
  #nextHandleId = 1
  #initialized = false
  #closed = false
  #queue = Promise.resolve()

  constructor ({ sftpRoot, maxOpenHandles = DEFAULT_MAX_HANDLES, send, onProtocolError }) {
    this.#sftpRoot = sftpRoot
    this.#maxOpenHandles = maxOpenHandles
    this.#send = send
    this.#onProtocolError = onProtocolError ?? null
  }

  feed (chunk) {
    if (this.#closed) return
    this.#rxBuf = this.#rxBuf.length === 0 ? chunk : Buffer.concat([this.#rxBuf, chunk])
    while (this.#rxBuf.length >= 4) {
      const pktLen = this.#rxBuf.readUInt32BE(0)
      if (pktLen < 1 || pktLen > MAX_SFTP_PACKET) {
        this.#onProtocolError?.(new Error(`Invalid SFTP packet length: ${pktLen}`))
        this.#rxBuf = Buffer.alloc(0)
        return
      }
      if (this.#rxBuf.length < 4 + pktLen) break
      const pkt = Buffer.from(this.#rxBuf.subarray(4, 4 + pktLen))
      this.#rxBuf = this.#rxBuf.subarray(4 + pktLen)
      this.#queue = this.#queue.then(() => this.#dispatch(pkt)).catch(() => {})
    }
  }

  async close () {
    this.#closed = true
    this.#rxBuf = Buffer.alloc(0)
    await this.#queue
    const closing = []
    for (const entry of this.#handles.values()) {
      if (entry.kind === 'file') closing.push(entry.fh.close().catch(() => {}))
    }
    this.#handles.clear()
    await Promise.all(closing)
  }

  #ensureHandleCapacity () {
    if (this.#closed || this.#handles.size >= this.#maxOpenHandles) {
      throw createSftpError(SSH_FX_FAILURE, 'Maximum open SFTP handles exceeded')
    }
  }

  #allocHandle (entry) {
    this.#ensureHandleCapacity()
    const id = `h${this.#nextHandleId++}`
    this.#handles.set(id, entry)
    return id
  }

  #getFileHandle (handleKey) {
    const entry = this.#handles.get(handleKey)
    if (!entry || entry.kind !== 'file') throw createSftpError(SSH_FX_FAILURE, 'Invalid SFTP file handle')
    return entry
  }

  #sendPacket (body) {
    const frame = Buffer.allocUnsafe(4 + body.length)
    frame.writeUInt32BE(body.length, 0)
    body.copy(frame, 4)
    this.#send(frame)
  }

  #sendStatus (id, code, message = '') {
    this.#sendPacket(new SshWireWriter()
      .writeByte(SSH_FXP_STATUS).writeUint32(id).writeUint32(code)
      .writeString(message).writeString('en')
      .toBuffer())
  }

  #sendHandle (id, handleId) {
    this.#sendPacket(new SshWireWriter().writeByte(SSH_FXP_HANDLE).writeUint32(id).writeString(handleId).toBuffer())
  }

  #sendAttrs (id, st) {
    const w = new SshWireWriter().writeByte(SSH_FXP_ATTRS).writeUint32(id)
    writeSftpAttrs(w, statsToSftpAttrs(st))
    this.#sendPacket(w.toBuffer())
  }

  #sendName (id, entries) {
    const w = new SshWireWriter().writeByte(SSH_FXP_NAME).writeUint32(id).writeUint32(entries.length)
    for (const item of entries) {
      w.writeString(item.filename).writeString(item.longname)
      writeSftpAttrs(w, item.attrs)
    }
    this.#sendPacket(w.toBuffer())
  }

  #resolve (rawPath, allowMissing = false) {
    return resolveRealSftpPath(this.#sftpRoot, rawPath, allowMissing)
  }

  async #dispatch (pkt) {
    const type = pkt[0]
    const r = new SshWireReader(pkt, 1)
    if (type === SSH_FXP_INIT) {
      r.readUint32()
      this.#initialized = true
      this.#sendPacket(new SshWireWriter().writeByte(SSH_FXP_VERSION).writeUint32(SFTP_VERSION).toBuffer())
      return
    }
    if (r.remaining < 4) return
    const id = r.readUint32()
    if (!this.#initialized) {
      this.#sendStatus(id, SSH_FX_BAD_MESSAGE, 'SFTP session not initialized')
      return
    }
    try {
      await this.#handleRequest(type, id, r)
    } catch (err) {
      this.#sendStatus(id, mapErrorToSftpStatus(err), err.message)
    }
  }

  async #handleRequest (type, id, r) {
    if (type === SSH_FXP_REALPATH) {
      const { resolved, virtualPath } = await this.#resolve(r.readString('utf8'))
      const attrs = statsToSftpAttrs(await stat(resolved))
      return this.#sendName(id, [{ filename: virtualPath, longname: formatLongname(virtualPath, attrs), attrs }])
    }
    if (type === SSH_FXP_OPEN) {
      const rawPath = r.readString('utf8')
      const pflags = r.readUint32()
      const attrs = readSftpAttrs(r)
      this.#ensureHandleCapacity()
      const { resolved } = await this.#resolve(rawPath, (pflags & SSH_FXF_CREAT) !== 0)
      const mode = (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0 ? (attrs.permissions & 0o7777) : 0o644
      const fh = await open(resolved, pflagsToNodeFlags(pflags), mode)
      if (this.#closed || this.#handles.size >= this.#maxOpenHandles) {
        await fh.close().catch(() => {})
        throw createSftpError(SSH_FX_FAILURE, 'Maximum open SFTP handles exceeded')
      }
      return this.#sendHandle(id, this.#allocHandle({ kind: 'file', fh, path: resolved }))
    }
    if (type === SSH_FXP_READ) {
      const entry = this.#getFileHandle(r.readString('utf8'))
      const offset = Number(r.readUint64())
      const length = Math.min(r.readUint32(), MAX_READ_CHUNK)
      if (length === 0) return this.#sendPacket(new SshWireWriter().writeByte(SSH_FXP_DATA).writeUint32(id).writeString(Buffer.alloc(0)).toBuffer())
      const buf = Buffer.allocUnsafe(length)
      const { bytesRead } = await entry.fh.read(buf, 0, length, offset)
      if (bytesRead === 0) return this.#sendStatus(id, SSH_FX_EOF, 'End of file')
      return this.#sendPacket(new SshWireWriter().writeByte(SSH_FXP_DATA).writeUint32(id).writeString(buf.subarray(0, bytesRead)).toBuffer())
    }
    if (type === SSH_FXP_WRITE) {
      const entry = this.#getFileHandle(r.readString('utf8'))
      const offset = Number(r.readUint64())
      const data = r.readString()
      let written = 0
      while (written < data.length) {
        const res = await entry.fh.write(data, written, data.length - written, offset + written)
        written += res.bytesWritten
      }
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_CLOSE) {
      const key = r.readString('utf8')
      const entry = this.#handles.get(key)
      if (!entry) throw createSftpError(SSH_FX_FAILURE, 'Unknown SFTP handle')
      this.#handles.delete(key)
      if (entry.kind === 'file') await entry.fh.close()
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_STAT) return this.#sendAttrs(id, await stat((await this.#resolve(r.readString('utf8'))).resolved))
    if (type === SSH_FXP_LSTAT) return this.#sendAttrs(id, await lstat((await this.#resolve(r.readString('utf8'))).lexicalResolved))
    if (type === SSH_FXP_FSTAT) return this.#sendAttrs(id, await this.#getFileHandle(r.readString('utf8')).fh.stat())
    if (type === SSH_FXP_SETSTAT) {
      const { resolved } = await this.#resolve(r.readString('utf8'))
      const attrs = readSftpAttrs(r)
      if ((attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0) await chmod(resolved, attrs.permissions & 0o7777)
      if ((attrs.flags & SSH_FILEXFER_ATTR_SIZE) !== 0) await truncate(resolved, attrs.size)
      if ((attrs.flags & SSH_FILEXFER_ATTR_ACMODTIME) !== 0) await utimes(resolved, attrs.atime, attrs.mtime)
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_FSETSTAT) {
      const entry = this.#getFileHandle(r.readString('utf8'))
      const attrs = readSftpAttrs(r)
      if ((attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0) await entry.fh.chmod(attrs.permissions & 0o7777)
      if ((attrs.flags & SSH_FILEXFER_ATTR_SIZE) !== 0) await entry.fh.truncate(attrs.size)
      if ((attrs.flags & SSH_FILEXFER_ATTR_ACMODTIME) !== 0) await entry.fh.utimes(attrs.atime, attrs.mtime)
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_OPENDIR) {
      const rawDir = r.readString('utf8')
      this.#ensureHandleCapacity()
      const { resolved } = await this.#resolve(rawDir)
      const names = ['.', '..', ...(await readdir(resolved))]
      const entries = []
      for (const filename of names) {
        const target = filename === '.' || filename === '..' ? resolved : join(resolved, filename)
        const attrs = statsToSftpAttrs(await lstat(target))
        entries.push({ filename, longname: formatLongname(filename, attrs), attrs })
      }
      return this.#sendHandle(id, this.#allocHandle({ kind: 'dir', entries, cursor: 0 }))
    }
    if (type === SSH_FXP_READDIR) {
      const entry = this.#handles.get(r.readString('utf8'))
      if (!entry || entry.kind !== 'dir') throw createSftpError(SSH_FX_FAILURE, 'Invalid SFTP directory handle')
      if (entry.cursor >= entry.entries.length) return this.#sendStatus(id, SSH_FX_EOF, 'End of directory')
      const batch = entry.entries.slice(entry.cursor, entry.cursor + 64)
      entry.cursor += batch.length
      return this.#sendName(id, batch)
    }
    if (type === SSH_FXP_REMOVE) {
      await unlink((await this.#resolve(r.readString('utf8'))).lexicalResolved)
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_MKDIR) {
      const { resolved } = await this.#resolve(r.readString('utf8'), true)
      const attrs = readSftpAttrs(r)
      const mode = (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0 ? (attrs.permissions & 0o7777) : 0o755
      await mkdir(resolved, { mode })
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_RMDIR) {
      await rmdir((await this.#resolve(r.readString('utf8'))).resolved)
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    if (type === SSH_FXP_RENAME) {
      const oldResolved = (await this.#resolve(r.readString('utf8'))).lexicalResolved
      const newResolved = (await this.#resolve(r.readString('utf8'), true)).lexicalResolved
      await rename(oldResolved, newResolved)
      return this.#sendStatus(id, SSH_FX_OK, 'OK')
    }
    this.#sendStatus(id, SSH_FX_OP_UNSUPPORTED, 'Unsupported SFTP operation')
  }
}
