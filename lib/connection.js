import {
  SSH_MSG_CHANNEL_OPEN,
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
  SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_OPEN_UNKNOWN_CHANNEL_TYPE
} from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

const INITIAL_WINDOW_SIZE = 1_048_576
const MAX_CHANNEL_PACKET = 32_768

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
    const ch = this.#createChannelRecord(recipientChannel, senderChannel, initialWindow, maxPacket)
    pending.resolve(ch)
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
