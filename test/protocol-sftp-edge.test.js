import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createConnection } from 'node:net'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  SftpServer,
  SshWireReader,
  SshWireWriter,
  generateEd25519HostKey,
  SFTP_VERSION,
  SSH_FILEXFER_ATTR_ACMODTIME,
  SSH_FILEXFER_ATTR_EXTENDED,
  SSH_FILEXFER_ATTR_PERMISSIONS,
  SSH_FILEXFER_ATTR_SIZE,
  SSH_FILEXFER_ATTR_UIDGID,
  SSH_FX_BAD_MESSAGE,
  SSH_FX_NO_SUCH_FILE,
  SSH_FX_OP_UNSUPPORTED,
  SSH_FX_PERMISSION_DENIED,
  SSH_FXF_APPEND,
  SSH_FXF_CREAT,
  SSH_FXF_EXCL,
  SSH_FXF_READ,
  SSH_FXF_WRITE,
  SSH_FXP_CLOSE,
  SSH_FXP_FSETSTAT,
  SSH_FXP_FSTAT,
  SSH_FXP_INIT,
  SSH_FXP_OPEN,
  SSH_FXP_SETSTAT,
  SSH_FXP_SYMLINK,
  SSH_MSG_CHANNEL_OPEN,
  SSH_MSG_CHANNEL_OPEN_FAILURE,
  SSH_MSG_CHANNEL_REQUEST,
  SSH_MSG_GLOBAL_REQUEST
} from '../index.js'
import {
  handleChannelOpenPacket,
  handleChannelRequestPacket,
  handleGlobalRequestPacket,
  handleOpenFailurePacket,
  sendChannelRequest
} from '../lib/channel-requests.js'
import { mapErrorToSftpStatus, pflagsToNodeFlags, readSftpAttrs, writeSftpAttrs } from '../lib/sftp-attrs.js'

describe('edssh: Password Auth, Channel Multiplexer & Jailed SFTP v3 Edge Cases', () => {
  it('supports password auth, hostKey rejection, thrown onExec errors, and missing handler rejections', async () => {
    assert.throws(() => createSshServer({}), TypeError)
    assert.throws(() => new SshClient({}), TypeError)

    const hostKey = generateEd25519HostKey('pw-server')
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      authenticatePassword: async ({ username, password }) => {
        if (password === 'crash') throw new Error('auth hook crash')
        return username === 'ivo' && password === 's3cr3t'
      },
      onExec: async ({ command }) => {
        if (command === 'boom') throw new Error('boom')
        return 0
      }
    })
    const port = await server.listen(0, '127.0.0.1')
    await assert.rejects(() => server.listen(0, '127.0.0.1'), /already listening/)

    // Invalid client banner triggers server sessionError cleanly
    const sessionErr = Promise.withResolvers()
    server.once('sessionError', (err) => sessionErr.resolve(err))
    const rawSock = createConnection({ host: '127.0.0.1', port }, () => rawSock.end('NOT-SSH\r\n'))
    assert.match((await sessionErr.promise).message, /Invalid client SSH/)

    // Host key verification rejection
    const untrusted = new SshClient({
      host: '127.0.0.1',
      port,
      username: 'ivo',
      password: 's3cr3t',
      verifyHostKey: () => false
    })
    await assert.rejects(() => untrusted.connect(), /Host key verification/)

    // Wrong password rejection & thrown auth hook disconnect during auth
    const badPw = new SshClient({ host: '127.0.0.1', port, username: 'ivo', password: 'wrong' })
    await assert.rejects(() => badPw.connect(), /auth/i)
    const crashPw = new SshClient({ host: '127.0.0.1', port, username: 'ivo', password: 'crash' })
    crashPw.on('error', () => {})
    await assert.rejects(() => crashPw.connect(), /disconnected|closed/i)

    // Valid password auth + thrown onExec -> exit code 1 + missing sftpRoot rejection
    await using client = new SshClient({ host: '127.0.0.1', port, username: 'ivo', password: 's3cr3t' })
    await client.connect()
    const res = await client.exec('boom')
    assert.equal(res.code, 1)
    await assert.rejects(() => client.openSftp(), /rejected/)
  })

  it('enforces sftpRoot path traversal jail and exercises lstat, realpath, FSTAT, SETSTAT, and FSETSTAT', async () => {
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-jail-'))
    const hostKey = generateEd25519HostKey('jail-server')
    const userKey = generateEd25519HostKey('jail-user')

    try {
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: () => true
      })
      const port = await server.listen(0, '127.0.0.1')

      await using client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await client.connect()
      await assert.rejects(() => client.exec('nope'), /rejected/)

      await using sftp = await client.openSftp()
      assert.equal(await sftp.realpath('.'), '/')
      await sftp.mkdir('sub')
      assert.equal(await sftp.realpath('sub'), '/sub')

      const dirSt = await sftp.lstat('sub')
      assert.equal(dirSt.isDirectory(), true)
      assert.equal(dirSt.isFile(), false)
      assert.equal(dirSt.isSymbolicLink(), false)

      await sftp.writeFile('sub/note.txt', 'hello')
      const fileSt = await sftp.lstat('sub/note.txt')
      assert.equal(fileSt.isFile(), true)

      // Path traversal & missing file errors
      await assert.rejects(
        () => sftp.writeFile('../escape.txt', 'x'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.readFile('/../../etc/passwd'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.stat('bad\0path'),
        (err) => err.sftpCode === SSH_FX_BAD_MESSAGE
      )
      await assert.rejects(
        () => sftp.stat('missing.txt'),
        (err) => err.sftpCode === SSH_FX_NO_SUCH_FILE
      )

      // Direct SftpServer protocol coverage (pre-init, bad length, FSTAT, SETSTAT, FSETSTAT, OP_UNSUPPORTED)
      const replies = []
      let protoErr = null
      const direct = new SftpServer({ sftpRoot, send: (frame) => replies.push(frame), onProtocolError: (e) => { protoErr = e } })
      const wrap = (w) => { const b = w.toBuffer(); return new SshWireWriter().writeUint32(b.length).writeRaw(b).toBuffer() }
      direct.feed(Buffer.from([0, 0, 0, 0]))
      assert.ok(protoErr)
      direct.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_SYMLINK).writeUint32(1)))
      direct.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_INIT).writeUint32(SFTP_VERSION)))
      direct.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_OPEN).writeUint32(2).writeString('sub/note.txt').writeUint32(SSH_FXF_READ | SSH_FXF_WRITE).writeUint32(0)))
      await direct.close()
      assert.ok(replies.length >= 2)

      // Re-init for FSTAT / SETSTAT / FSETSTAT / OP_UNSUPPORTED / unknown handle CLOSE
      const out2 = []
      const direct2 = new SftpServer({ sftpRoot, send: (f) => out2.push(f) })
      direct2.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_INIT).writeUint32(SFTP_VERSION)))
      direct2.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_OPEN).writeUint32(10).writeString('sub/note.txt').writeUint32(SSH_FXF_READ | SSH_FXF_WRITE).writeUint32(0)))
      direct2.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_FSTAT).writeUint32(11).writeString('h1')))
      const fullAttrs = { size: 3, uid: 0, gid: 0, permissions: 0o600, atime: 1000, mtime: 2000 }
      direct2.feed(wrap(writeSftpAttrs(new SshWireWriter().writeByte(SSH_FXP_FSETSTAT).writeUint32(12).writeString('h1'), { size: 3, permissions: 0o644, atime: 1000, mtime: 2000 })))
      direct2.feed(wrap(writeSftpAttrs(new SshWireWriter().writeByte(SSH_FXP_SETSTAT).writeUint32(13).writeString('sub/note.txt'), fullAttrs)))
      direct2.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_SYMLINK).writeUint32(14)))
      direct2.feed(wrap(new SshWireWriter().writeByte(SSH_FXP_CLOSE).writeUint32(15).writeString('unknown')))
      await direct2.close()
      const lastReader = new SshWireReader(out2[out2.length - 2], 9)
      assert.equal(lastReader.readUint32(), SSH_FX_OP_UNSUPPORTED)
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })

  it('covers channel request helpers, extended SFTP attrs, and error code mappings', async () => {
    const sent = []
    const mockTransport = { sendPacket: (p) => sent.push(p) }
    handleGlobalRequestPacket(mockTransport, new SshWireWriter().writeByte(SSH_MSG_GLOBAL_REQUEST).writeString('keepalive@openssh.com').writeBoolean(true).toBuffer())
    assert.equal(sent.length, 1)

    handleChannelOpenPacket({
      payload: new SshWireWriter().writeByte(SSH_MSG_CHANNEL_OPEN).writeString('direct-tcpip').writeUint32(7).writeUint32(1024).writeUint32(1024).toBuffer(),
      transport: mockTransport,
      role: 'server',
      allocateChannel: () => null,
      windowSize: 1024,
      maxPacket: 1024
    })
    assert.equal(sent[1][0], SSH_MSG_CHANNEL_OPEN_FAILURE)

    const pendingOpens = new Map()
    const failWaiter = Promise.withResolvers()
    pendingOpens.set(3, failWaiter)
    handleOpenFailurePacket(new SshWireWriter().writeByte(SSH_MSG_CHANNEL_OPEN_FAILURE).writeUint32(3).writeUint32(1).writeString('denied').toBuffer(), pendingOpens)
    await assert.rejects(() => failWaiter.promise, /denied/)

    const ch = { localId: 0, remoteId: 9, env: {}, pendingReplies: [], pendingWrites: new Set(), flags: { closeSent: false } }
    const channels = new Map([[0, ch]])
    await sendChannelRequest(mockTransport, ch, 'signal', new SshWireWriter().writeString('TERM').toBuffer(), false)
    for (const req of [
      new SshWireWriter().writeByte(SSH_MSG_CHANNEL_REQUEST).writeUint32(0).writeString('env').writeBoolean(true).writeString('LANG').writeString('C').toBuffer(),
      new SshWireWriter().writeByte(SSH_MSG_CHANNEL_REQUEST).writeUint32(0).writeString('pty-req').writeBoolean(true).toBuffer(),
      new SshWireWriter().writeByte(SSH_MSG_CHANNEL_REQUEST).writeUint32(0).writeString('unknown-req').writeBoolean(true).toBuffer()
    ]) {
      handleChannelRequestPacket({ payload: req, conn: null, transport: mockTransport, channels, role: 'server', onExec: null, onSubsystem: null })
    }
    assert.equal(ch.env.LANG, 'C')
    handleChannelRequestPacket({
      payload: new SshWireWriter().writeByte(SSH_MSG_CHANNEL_REQUEST).writeUint32(0).writeString('unknown').writeBoolean(true).toBuffer(),
      conn: null,
      transport: mockTransport,
      channels,
      role: 'client'
    })

    const extAttrBuf = new SshWireWriter()
      .writeUint32((SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_UIDGID | SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME | SSH_FILEXFER_ATTR_EXTENDED) >>> 0)
      .writeUint64(12n).writeUint32(501).writeUint32(20).writeUint32(0o120777).writeUint32(1).writeUint32(2)
      .writeUint32(1).writeString('ext@example.com').writeString('val')
      .toBuffer()
    const parsedAttrs = readSftpAttrs(new SshWireReader(extAttrBuf))
    assert.equal(parsedAttrs.isSymbolicLink(), true)
    assert.ok(pflagsToNodeFlags(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_APPEND | SSH_FXF_CREAT | SSH_FXF_EXCL) !== 0)
    assert.equal(mapErrorToSftpStatus({ code: 'EACCES' }), SSH_FX_PERMISSION_DENIED)
    assert.equal(mapErrorToSftpStatus({ code: 'UNKNOWN' }), 4)
  })
})
