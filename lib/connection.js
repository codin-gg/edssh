import {
  SSH_MSG_CHANNEL_CLOSE, SSH_MSG_CHANNEL_DATA, SSH_MSG_CHANNEL_EOF,
  SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_MSG_CHANNEL_OPEN,
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION, SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_MSG_CHANNEL_WINDOW_ADJUST, SSH_MSG_GLOBAL_REQUEST,
  SSH_MSG_REQUEST_FAILURE, SSH_OPEN_UNKNOWN_CHANNEL_TYPE
} from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const INITIAL_WINDOW_SIZE = 1_048_576
const MAX_CHANNEL_PACKET = 32_768
const WINDOW_REPLENISH_THRESHOLD = 65_536

export class SshConnection {
  #transport
  #role
  #channels = new Map()
  #pendingOpens = new Map()
  #nextId = 0

  constructor (transport) {
    this.#transport = transport
    this.#role = transport.role
    this.#transport.on('close', () => this.#cleanupAll())
  }

  handlePacket (payload) {
    const type = payload[0]
    if (type === SSH_MSG_GLOBAL_REQUEST) return this.#handleGlobalRequest(payload)
    if (type === SSH_MSG_CHANNEL_OPEN) return this.#handleChannelOpen(payload)
    if (type === SSH_MSG_CHANNEL_OPEN_CONFIRMATION) return this.#handleOpenConfirmation(payload)
    if (type === SSH_MSG_CHANNEL_OPEN_FAILURE) return this.#handleOpenFailure(payload)
    if (type === SSH_MSG_CHANNEL_WINDOW_ADJUST) return this.#handleWindowAdjust(payload)
    if (type === SSH_MSG_CHANNEL_DATA) return this.#handleChannelData(payload)
    if (type === SSH_MSG_CHANNEL_EXTENDED_DATA) return this.#handleExtendedData(payload)
    if (type === SSH_MSG_CHANNEL_EOF) return this.#handleChannelEof(payload)
    if (type === SSH_MSG_CHANNEL_CLOSE) return this.#handleChannelClose(payload)
  }

  #createChannelRecord (localId, remoteId, remoteWindow, remoteMaxPacket) {
    const ch = {
      localId,
      remoteId,
      localWindow: INITIAL_WINDOW_SIZE,
      consumedBytes: 0,
      remoteWindow,
      remoteMaxPacket: Math.min(remoteMaxPacket || MAX_CHANNEL_PACKET, 65_536),
      outQueue: [],
      pendingWrites: new Set(),
      pendingReplies: [],
      flags: { eofSent: false, closeSent: false, closed: false },
      exitStatus: null,
      hooks: { onData: null, onExtendedData: null, onEof: null, onClose: null }
    }
    this.#channels.set(localId, ch)
    return ch
  }

  openSession () {
    const localId = this.#nextId++
    const waiter = Promise.withResolvers()
    this.#pendingOpens.set(localId, waiter)
    this.#transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_OPEN).writeString('session')
      .writeUint32(localId).writeUint32(INITIAL_WINDOW_SIZE).writeUint32(MAX_CHANNEL_PACKET)
      .toBuffer())
    return waiter.promise
  }

  sendData (localId, data, extendedType = 0) {
    const ch = this.#channels.get(localId)
    if (!ch || ch.flags.closeSent) return Promise.resolve()
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data))
    if (buf.length === 0) return Promise.resolve()
    const waiter = Promise.withResolvers()
    ch.pendingWrites.add(waiter.promise)
    waiter.promise.finally(() => ch.pendingWrites.delete(waiter.promise))
    ch.outQueue.push({ extendedType, data: buf, resolve: waiter.resolve })
    this.#flushChannel(ch)
    return waiter.promise
  }

  sendEof (localId) {
    const ch = this.#channels.get(localId)
    if (!ch || ch.flags.eofSent || ch.flags.closeSent) return
    ch.flags.eofSent = true
    this.#transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_CHANNEL_EOF).writeUint32(ch.remoteId).toBuffer())
  }

  closeChannel (localId) {
    const ch = this.#channels.get(localId)
    if (!ch || ch.flags.closeSent) return
    ch.flags.closeSent = true
    this.#transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_CHANNEL_CLOSE).writeUint32(ch.remoteId).toBuffer())
    if (ch.flags.closed) this.#finalizeClose(ch)
  }

  #finalizeClose (ch) {
    this.#channels.delete(ch.localId)
    for (const item of ch.outQueue.splice(0)) item.resolve()
    for (const waiter of ch.pendingReplies.splice(0)) waiter.reject(new Error('SSH channel closed'))
    ch.hooks.onClose?.(ch.exitStatus)
  }

  #cleanupAll () {
    for (const waiter of this.#pendingOpens.values()) waiter.reject(new Error('SSH connection closed'))
    this.#pendingOpens.clear()
    for (const ch of [...this.#channels.values()]) {
      ch.flags.closed = true
      ch.flags.closeSent = true
      this.#finalizeClose(ch)
    }
  }

  #flushChannel (ch) {
    while (ch.outQueue.length > 0 && ch.remoteWindow > 0 && !ch.flags.closeSent) {
      const head = ch.outQueue[0]
      const len = Math.min(head.data.length, ch.remoteWindow, ch.remoteMaxPacket)
      const slice = head.data.subarray(0, len)
      ch.remoteWindow -= len
      const w = new SshWireWriter()
      if (head.extendedType === 0) w.writeByte(SSH_MSG_CHANNEL_DATA).writeUint32(ch.remoteId).writeString(slice)
      else w.writeByte(SSH_MSG_CHANNEL_EXTENDED_DATA).writeUint32(ch.remoteId).writeUint32(head.extendedType).writeString(slice)
      this.#transport.sendPacket(w.toBuffer())
      if (len === head.data.length) { ch.outQueue.shift(); head.resolve() } else { head.data = head.data.subarray(len) }
    }
  }

  #consumeWindow (ch, byteLen) {
    ch.localWindow -= byteLen
    ch.consumedBytes += byteLen
    if (ch.consumedBytes >= WINDOW_REPLENISH_THRESHOLD && !ch.flags.closeSent) {
      const add = ch.consumedBytes
      ch.localWindow += add
      ch.consumedBytes = 0
      this.#transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_CHANNEL_WINDOW_ADJUST).writeUint32(ch.remoteId).writeUint32(add).toBuffer())
    }
  }

  #handleGlobalRequest (payload) {
    const r = new SshWireReader(payload, 1)
    r.readString('utf8')
    if (r.readBoolean()) this.#transport.sendPacket(Buffer.from([SSH_MSG_REQUEST_FAILURE]))
  }

  #handleWindowAdjust (payload) {
    const r = new SshWireReader(payload, 1)
    const ch = this.#channels.get(r.readUint32())
    if (!ch) return
    ch.remoteWindow += r.readUint32()
    this.#flushChannel(ch)
  }

  #handleChannelData (payload) {
    const r = new SshWireReader(payload, 1)
    const ch = this.#channels.get(r.readUint32())
    if (!ch) return
    const data = Buffer.from(r.readString())
    this.#consumeWindow(ch, data.length)
    ch.hooks.onData?.(data)
  }

  #handleExtendedData (payload) {
    const r = new SshWireReader(payload, 1)
    const ch = this.#channels.get(r.readUint32())
    if (!ch) return
    const dataType = r.readUint32()
    const data = Buffer.from(r.readString())
    this.#consumeWindow(ch, data.length)
    ch.hooks.onExtendedData?.(dataType, data)
  }

  #handleChannelEof (payload) {
    const ch = this.#channels.get(new SshWireReader(payload, 1).readUint32())
    if (ch) ch.hooks.onEof?.()
  }

  #handleChannelClose (payload) {
    const ch = this.#channels.get(new SshWireReader(payload, 1).readUint32())
    if (!ch) return
    ch.flags.closed = true
    if (!ch.flags.closeSent) {
      ch.flags.closeSent = true
      this.#transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_CHANNEL_CLOSE).writeUint32(ch.remoteId).toBuffer())
    }
    this.#finalizeClose(ch)
  }

  #handleChannelOpen (payload) {
    const r = new SshWireReader(payload, 1)
    const channelType = r.readString('utf8')
    const senderChannel = r.readUint32()
    const initialWindow = r.readUint32()
    const maxPacket = r.readUint32()

    if (this.#role !== 'server' || channelType !== 'session') {
      this.#transport.sendPacket(new SshWireWriter()
        .writeByte(SSH_MSG_CHANNEL_OPEN_FAILURE).writeUint32(senderChannel)
        .writeUint32(SSH_OPEN_UNKNOWN_CHANNEL_TYPE).writeString('Unsupported channel type').writeString('')
        .toBuffer())
      return
    }
    const localId = this.#nextId++
    const ch = this.#createChannelRecord(localId, senderChannel, initialWindow, maxPacket)
    this.#transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_OPEN_CONFIRMATION).writeUint32(senderChannel)
      .writeUint32(localId).writeUint32(INITIAL_WINDOW_SIZE).writeUint32(MAX_CHANNEL_PACKET)
      .toBuffer())
    return ch
  }

  #handleOpenConfirmation (payload) {
    const r = new SshWireReader(payload, 1)
    const recipientChannel = r.readUint32()
    const senderChannel = r.readUint32()
    const initialWindow = r.readUint32()
    const maxPacket = r.readUint32()
    const pending = this.#pendingOpens.get(recipientChannel)
    if (!pending) return
    this.#pendingOpens.delete(recipientChannel)
    pending.resolve(this.#createChannelRecord(recipientChannel, senderChannel, initialWindow, maxPacket))
  }

  #handleOpenFailure (payload) {
    const r = new SshWireReader(payload, 1)
    const recipientChannel = r.readUint32()
    const reasonCode = r.readUint32()
    const description = r.readString('utf8')
    const pending = this.#pendingOpens.get(recipientChannel)
    if (!pending) return
    this.#pendingOpens.delete(recipientChannel)
    pending.reject(new Error(`SSH channel open failed (${reasonCode}): ${description}`))
  }
}
