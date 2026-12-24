import {
  SSH_EXTENDED_DATA_STDERR,
  SSH_MSG_CHANNEL_FAILURE,
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
  SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_MSG_CHANNEL_REQUEST,
  SSH_MSG_CHANNEL_SUCCESS,
  SSH_MSG_REQUEST_FAILURE,
  SSH_OPEN_UNKNOWN_CHANNEL_TYPE
} from './constants.js'
import { SshWireReader, SshWireWriter } from './wire.js'

export function handleChannelOpenPacket ({ payload, transport, role, allocateChannel, windowSize, maxPacket }) {
  const r = new SshWireReader(payload, 1)
  const channelType = r.readString('utf8')
  const senderChannel = r.readUint32()
  const initialWindow = r.readUint32()
  const peerMaxPacket = r.readUint32()
  if (role !== 'server' || channelType !== 'session') {
    transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_OPEN_FAILURE).writeUint32(senderChannel)
      .writeUint32(SSH_OPEN_UNKNOWN_CHANNEL_TYPE).writeString('Unsupported channel type').writeString('')
      .toBuffer())
    return null
  }
  const ch = allocateChannel(senderChannel, initialWindow, peerMaxPacket)
  transport.sendPacket(new SshWireWriter()
    .writeByte(SSH_MSG_CHANNEL_OPEN_CONFIRMATION).writeUint32(senderChannel)
    .writeUint32(ch.localId).writeUint32(windowSize).writeUint32(maxPacket)
    .toBuffer())
  return ch
}

export function handleOpenConfirmationPacket (payload, pendingOpens, createChannel) {
  const r = new SshWireReader(payload, 1)
  const recipientChannel = r.readUint32()
  const senderChannel = r.readUint32()
  const initialWindow = r.readUint32()
  const maxPacket = r.readUint32()
  const pending = pendingOpens.get(recipientChannel)
  if (!pending) return
  pendingOpens.delete(recipientChannel)
  pending.resolve(createChannel(recipientChannel, senderChannel, initialWindow, maxPacket))
}

export function handleOpenFailurePacket (payload, pendingOpens) {
  const r = new SshWireReader(payload, 1)
  const recipientChannel = r.readUint32()
  const reasonCode = r.readUint32()
  const description = r.readString('utf8')
  const pending = pendingOpens.get(recipientChannel)
  if (!pending) return
  pendingOpens.delete(recipientChannel)
  pending.reject(new Error(`SSH channel open failed (${reasonCode}): ${description}`))
}

export function handleGlobalRequestPacket (transport, payload) {
  const r = new SshWireReader(payload, 1)
  r.readString('utf8')
  if (r.readBoolean()) transport.sendPacket(Buffer.from([SSH_MSG_REQUEST_FAILURE]))
}

export function sendChannelRequest (transport, ch, reqType, extraBytes = null, wantReply = true) {
  const w = new SshWireWriter()
    .writeByte(SSH_MSG_CHANNEL_REQUEST)
    .writeUint32(ch.remoteId)
    .writeString(reqType)
    .writeBoolean(wantReply)
  if (extraBytes) w.writeRaw(extraBytes)
  if (!wantReply) {
    transport.sendPacket(w.toBuffer())
    return Promise.resolve(true)
  }
  const waiter = Promise.withResolvers()
  ch.pendingReplies.push(waiter)
  transport.sendPacket(w.toBuffer())
  return waiter.promise
}

export function sendChannelReply (transport, remoteId, ok) {
  transport.sendPacket(new SshWireWriter()
    .writeByte(ok ? SSH_MSG_CHANNEL_SUCCESS : SSH_MSG_CHANNEL_FAILURE)
    .writeUint32(remoteId)
    .toBuffer())
}

export function handleChannelRequestPacket ({ payload, conn, transport, channels, role, onExec, onSubsystem }) {
  const r = new SshWireReader(payload, 1)
  const ch = channels.get(r.readUint32())
  if (!ch) return
  const reqType = r.readString('utf8')
  const wantReply = r.readBoolean()

  if (reqType === 'exit-status') {
    ch.exitStatus = r.readUint32()
    if (wantReply) sendChannelReply(transport, ch.remoteId, true)
    return
  }

  if (role !== 'server') {
    if (wantReply) sendChannelReply(transport, ch.remoteId, false)
    return
  }

  if (reqType === 'env') {
    const key = r.readString('utf8')
    const val = r.readString('utf8')
    ch.env[key] = val
    if (wantReply) sendChannelReply(transport, ch.remoteId, true)
    return
  }

  if (reqType === 'pty-req' || reqType === 'window-change') {
    if (wantReply) sendChannelReply(transport, ch.remoteId, true)
    return
  }

  if (reqType === 'exec') {
    const command = r.readString('utf8')
    if (!onExec) {
      if (wantReply) sendChannelReply(transport, ch.remoteId, false)
      return
    }
    if (wantReply) sendChannelReply(transport, ch.remoteId, true)
    runExecHandler({ ch, command, conn, transport, onExec })
    return
  }

  if (reqType === 'subsystem') {
    const name = r.readString('utf8')
    const ok = Boolean(onSubsystem && onSubsystem(ch, name, conn))
    if (wantReply) sendChannelReply(transport, ch.remoteId, ok)
    return
  }

  if (wantReply) sendChannelReply(transport, ch.remoteId, false)
}

async function runExecHandler ({ ch, command, conn, transport, onExec }) {
  const stdout = { write: (chunk) => conn.sendData(ch.localId, chunk, 0) }
  const stderr = { write: (chunk) => conn.sendData(ch.localId, chunk, SSH_EXTENDED_DATA_STDERR) }
  let exitCode = 0
  try {
    const res = await onExec({ command, stdout, stderr, env: ch.env })
    if (typeof res === 'number') exitCode = res >>> 0
  } catch {
    exitCode = 1
  }
  await Promise.all([...ch.pendingWrites])
  if (!ch.flags.closeSent) {
    transport.sendPacket(new SshWireWriter()
      .writeByte(SSH_MSG_CHANNEL_REQUEST)
      .writeUint32(ch.remoteId)
      .writeString('exit-status')
      .writeBoolean(false)
      .writeUint32(exitCode)
      .toBuffer())
    conn.sendEof(ch.localId)
    conn.closeChannel(ch.localId)
  }
}
