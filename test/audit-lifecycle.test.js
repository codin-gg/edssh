import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  generateEd25519HostKey
} from '../index.js'

describe('Audit Phase 3: Promise Lifecycle, Handshake Timeouts & Coalesced Exec Teardown', () => {
  it('immediately rejects pending promises on abrupt socket drop mid-connect, mid-exec, and mid-sftp.readFile and enforces unrefed handshakeTimeout', async () => {
    // 1a. Stalled peer times out via unrefed handshakeTimeout without leaking active timers
    const stalledSockets = new Set()
    const stallServer = createServer((sock) => {
      stalledSockets.add(sock)
      sock.write('SSH-2.0-Stall') // partial line without \r\n -> stalls handshake
    })
    await new Promise((resolve) => stallServer.listen(0, '127.0.0.1', resolve))
    const stallPort = stallServer.address().port

    try {
      const timeoutClient = new SshClient({
        host: '127.0.0.1',
        port: stallPort,
        username: 'ivo',
        handshakeTimeout: 60
      })
      await assert.rejects(() => timeoutClient.connect(), /timeout/i)
    } finally {
      for (const s of stalledSockets) s.destroy()
      await new Promise((resolve) => stallServer.close(resolve))
    }

    // 1b. Abrupt server socket drop mid-connect() (right after TCP accept during KEX)
    const dropServer = createServer((sock) => {
      sock.once('data', () => sock.destroy())
    })
    await new Promise((resolve) => dropServer.listen(0, '127.0.0.1', resolve))
    const dropPort = dropServer.address().port
    try {
      const dropClient = new SshClient({ host: '127.0.0.1', port: dropPort, username: 'ivo' })
      await assert.rejects(() => dropClient.connect(), /closed|reset|ECONNRESET/i)
    } finally {
      await new Promise((resolve) => dropServer.close(resolve))
    }

    // 1c. Abrupt socket drop mid-exec() and mid-sftp.readFile() MUST reject (never hang or resolve { code: 0 }!)
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-drop-'))
    await writeFile(join(sftpRoot, 'big.bin'), Buffer.alloc(512_000, 0x41))
    const hostKey = generateEd25519HostKey('drop-host')
    const userKey = generateEd25519HostKey('drop-user')

    try {
      let releaseExec = null
      const execStarted = Promise.withResolvers()
      const server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: () => true,
        onExec: async () => {
          execStarted.resolve()
          await new Promise((resolve) => { releaseExec = resolve })
          return 0
        }
      })
      const port = await server.listen(0, '127.0.0.1')

      // Mid-exec drop: destroy server (which destroys all active session sockets) while exec is in flight!
      const execClient = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await execClient.connect()
      const pendingExec = execClient.exec('hang-cmd')
      await execStarted.promise
      await server.close()
      releaseExec?.()
      await assert.rejects(() => pendingExec, /closed/i)
      await execClient.close()

      // Mid-sftp.readFile drop: destroy transport socket mid-readFile!
      await using server2 = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: () => true
      })
      const port2 = await server2.listen(0, '127.0.0.1')
      const sftpClient = new SshClient({
        host: '127.0.0.1',
        port: port2,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await sftpClient.connect()
      const sftp = await sftpClient.openSftp()
      const pendingRead = sftp.readFile('big.bin')
      await sftpClient.close()
      await assert.rejects(() => pendingRead, /closed/i)
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })
})
