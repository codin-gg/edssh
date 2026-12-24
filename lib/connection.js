import {
  SSH_MSG_CHANNEL_DATA,
  SSH_MSG_CHANNEL_EXTENDED_DATA,
  SSH_MSG_CHANNEL_OPEN,
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
  SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_MSG_CHANNEL_WINDOW_ADJUST,
  SSH_OPEN_UNKNOWN_CHANNEL_TYPE
} from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const INITIAL_WINDOW_SIZE = 1_048_576
const MAX_CHANNEL_PACKET = 32_768
const WINDOW_REPLENISH_THRESHOLD = 65_536

export class SshConnection {
  #transport
  #role
  #onExec
  #onSubsystem
  #channels = new Map()
  #pendingOpens = new Map()
  #nextId = 0

  constructor (transport, options = {}) {
    this.#transport = transport
    this.#role = transport.role
    this.#onExec = options.onExec ?? null
    this.#onSubsystem = options.onSubsystem ?? null
  }

  get handlers () {
    return { role: this.#role, onExec: this.#onExec, onSubsystem: this.#onSubsystem }
  }

  handlePacket (payload) {
    const type = payload[0]
    if (type === SSH_MSG_CHANNEL_OPEN) return this.#handleChannelOpen(payload)
    if (type === SSH_MSG_CHANNEL_OPEN_CONFIRMATION) return this.#handleOpenConfirmation(payload)
    if (type === SSH_MSG_CHANNEL_OPEN_FAILURE) return this.#handleOpenFailure(payload)
    if (type === SSH_MSG_CHANNEL_WINDOW_ADJUST) return this.#handleWindowAdjust(payload)
    if (type === SSH_MSG_CHANNEL_DATA) return this.#handleChannelData(payload)
    if (type === SSH_MSG_CHANNEL_EXTENDED_DATA) return this.#handleExtendedData(payload)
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
      pendingReplies: [],
      eofSent: false,
      closeSent: false,
      closed: false,
      exitStatus: null,
      onData: null,
      onExtendedData: null,
      onEof: null,
      onClose: null
    }
    this.#channels.set(localId, ch)
    return ch
  }

  openSession () {
    const localId = this.#nextId++
    const waiter = Promise.withResolvers()
    this.#pendingOpens.set(localId, waiter)
    this.#transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_OPEN)
      .writeString('session')
      .writeUint32(localId)
      .writeUint32(INITIAL_WINDOW_SIZE)
      .writeUint32(MAX_CHANNEL_PACKET)
      .toBuffer())
    return waiter.promise
  }

  sendData (localId, data, extendedType = 0) {
    const ch = this.#channels.get(localId)
    if (!ch || ch.closeSent) return Promise.resolve()
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data))
    if (buf.length === 0) return Promise.resolve()
    const waiter = Promise.withResolvers()
    ch.outQueue.push({ extendedType, data: buf, resolve: waiter.resolve })
    this.#flushChannel(ch)
    return waiter.promise
  }

  #flushChannel (ch) {
    while (ch.outQueue.length > 0 && ch.remoteWindow > 0 && !ch.closeSent) {
      const head = ch.outQueue[0]
      const len = Math.min(head.data.length, ch.remoteWindow, ch.remoteMaxPacket)
      const slice = head.data.subarray(0, len)
      ch.remoteWindow -= len
      const w = new SshWireWriter()
      if (head.extendedType === 0) {
        w.writeByte(SSH_MSG_CHANNEL_DATA).writeUint32(ch.remoteId).writeString(slice)
      } else {
        w.writeByte(SSH_MSG_CHANNEL_EXTENDED_DATA).writeUint32(ch.remoteId).writeUint32(head.extendedType).writeString(slice)
      }
      this.#transport.sendPacket(w.toBuffer())
      if (len === head.data.length) {
        ch.outQueue.shift()
        head.resolve()
      } else {
        head.data = head.data.subarray(len)
      }
    }
  }

  #consumeWindow (ch, byteLen) {
    ch.localWindow -= byteLen
    ch.consumedBytes += byteLen
    if (ch.consumedBytes >= WINDOW_REPLENISH_THRESHOLD && !ch.closeSent) {
      const add = ch.consumedBytes
      ch.localWindow += add
      ch.consumedBytes = 0
      this.#transport.sendPacket(new SshWireWriter()
        .writeByte(SSH_MSG_CHANNEL_WINDOW_ADJUST)
        .writeUint32(ch.remoteId)
        .writeUint32(add)
        .toBuffer())
    }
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
    ch.onData?.(data)
  }

  #handleExtendedData (payload) {
    const r = new SshWireReader(payload, 1)
    const ch = this.#channels.get(r.readUint32())
    if (!ch) return
    const dataType = r.readUint32()
    const data = Buffer.from(r.readString())
    this.#consumeWindow(ch, data.length)
    ch.onExtendedData?.(dataType, data)
  }

  #handleChannelOpen (payload) {
    const r = new SshWireReader(payload, 1)
    const channelType = r.readString('utf8')
    const senderChannel = r.readUint32()
    const initialWindow = r.readUint32()
    const maxPacket = r.readUint32()

    if (this.#role !== 'server' || channelType !== 'session') {
      this.#transport.sendPacket(new SshWireWriter()
        .writeByte(SSH_MSG_CHANNEL_OPEN_FAILURE)
        .writeUint32(senderChannel)
        .writeUint32(SSH_OPEN_UNKNOWN_CHANNEL_TYPE)
        .writeString('Unsupported channel type')
        .writeString('')
        .toBuffer())
      return
    }
    const localId = this.#nextId++
    const ch = this.#createChannelRecord(localId, senderChannel, initialWindow, maxPacket)
    this.#transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
      .writeUint32(senderChannel)
      .writeUint32(localId)
      .writeUint32(INITIAL_WINDOW_SIZE)
      .writeUint32(MAX_CHANNEL_PACKET)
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
