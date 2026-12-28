import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { chmod, mkdtemp, open, rm, symlink, writeFile, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  SshWireReader,
  SshWireWriter,
  generateEd25519HostKey,
  SSH_FX_FAILURE,
  SSH_FX_PERMISSION_DENIED,
  SSH_FXF_CREAT,
  SSH_FXF_READ,
  SSH_FXF_WRITE,
  SSH_FXP_HANDLE,
  SSH_FXP_OPEN,
  SSH_FXP_STATUS
} from '../index.js'

describe('Audit Phase 2: SFTP Sandbox Symlink Escape, FD Leak Audit & 3 MB Multi-Window Streaming', () => {
  it('blocks symlink and dangling-symlink escapes out of sftpRoot across readFile, writeFile, stat, and unlink', async () => {
    const base = await mkdtemp(join(tmpdir(), 'edssh-symlink-audit-'))
    const sftpRoot = join(base, 'jail')
    const outsideDir = join(base, 'outside')
    const outsideSecret = join(outsideDir, 'secret.txt')
    const outsideDangling = join(outsideDir, 'created-via-dangling.txt')

    try {
      const { mkdir } = await import('node:fs/promises')
      await mkdir(sftpRoot)
      await mkdir(outsideDir)
      await writeFile(outsideSecret, 'TOP-SECRET-OUTSIDE-JAIL')

      // Place symlinks inside sftpRoot pointing outside sftpRoot
      await symlink(outsideSecret, join(sftpRoot, 'escape-file.txt'))
      await symlink(outsideDangling, join(sftpRoot, 'escape-dangling.txt'))
      await symlink(outsideDir, join(sftpRoot, 'escape-dir'))

      const hostKey = generateEd25519HostKey('sftp-jail-audit')
      const userKey = generateEd25519HostKey('sftp-user-audit')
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
      await using sftp = await client.openSftp()

      await assert.rejects(
        () => sftp.readFile('escape-file.txt'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.writeFile('escape-file.txt', 'OVERWRITTEN'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.writeFile('escape-dangling.txt', 'CREATED-OUTSIDE'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.stat('escape-file.txt'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.unlink('escape-file.txt'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )
      await assert.rejects(
        () => sftp.readFile('escape-dir/secret.txt'),
        (err) => err.sftpCode === SSH_FX_PERMISSION_DENIED
      )

      // External file must remain 100% untouched
      assert.equal(await readFile(outsideSecret, 'utf8'), 'TOP-SECRET-OUTSIDE-JAIL')
    } finally {
      await rm(base, { recursive: true, force: true })
    }
  })

  it('reclaims all OS FileHandles on abrupt socket destroy and enforces maxOpenHandles with SSH_FX_FAILURE', async () => {
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-fd-audit-'))
    const probeFile = join(sftpRoot, 'probe.txt')
    await writeFile(probeFile, 'probe')

    async function sampleTenFds () {
      const handles = []
      for (let i = 0; i < 10; i++) handles.push(await open(probeFile, 'r'))
      const maxFd = Math.max(...handles.map((h) => h.fd))
      await Promise.all(handles.map((h) => h.close()))
      return maxFd
    }

    try {
      const hostKey = generateEd25519HostKey('fd-server')
      const userKey = generateEd25519HostKey('fd-user')
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        maxOpenHandles: 10,
        authenticatePublicKey: () => true
      })
      const port = await server.listen(0, '127.0.0.1')

      const client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await client.connect()

      // Open raw SFTP channel so we can send SSH_FXP_OPEN without SSH_FXP_CLOSE
      const sftp = await client.openSftp()
      assert.ok(sftp)

      // Open a second raw SFTP session channel on the same client or use raw packets via SftpServer/channel
      // Let's open a second client dedicated to raw unclosed SSH_FXP_OPEN + maxOpenHandles test!
      await sftp.close()
      await client.close()

      const rawClient = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await rawClient.connect()
      const baselineMaxFd = await sampleTenFds()

      // Use openSftp channel directly by sending raw SFTP OPEN packets over a fresh session channel
      const conn = new (await import('../lib/connection.js')).SshConnection(rawClient.transport)
      rawClient.transport.removeAllListeners('packet')
      rawClient.transport.on('packet', (p) => conn.handlePacket(p))
      const ch = await conn.openSession()

      let rx = Buffer.alloc(0)
      const replies = new Map()
      const waiters = new Map()
      ch.hooks.onData = (chunk) => {
        rx = Buffer.concat([rx, chunk])
        while (rx.length >= 4) {
          const len = rx.readUInt32BE(0)
          if (rx.length < 4 + len) break
          const pkt = Buffer.from(rx.subarray(4, 4 + len))
          rx = rx.subarray(4 + len)
          const id = pkt.readUInt32BE(1)
          if (waiters.has(id)) { waiters.get(id).resolve(pkt); waiters.delete(id) } else replies.set(id, pkt)
        }
      }
      const sendRawSftp = async (body, waitId) => {
        const frame = Buffer.allocUnsafe(4 + body.length)
        frame.writeUInt32BE(body.length, 0)
        body.copy(frame, 4)
        const p = Promise.withResolvers()
        waiters.set(waitId, p)
        await conn.sendData(ch.localId, frame, 0)
        return p.promise
      }

      await conn.requestChannel(ch.localId, 'subsystem', new SshWireWriter().writeString('sftp').toBuffer(), true)
      // SFTP INIT (type 1, version 3) -> reply has version=3 at offset 1 (waitId = 3)
      await sendRawSftp(new SshWireWriter().writeByte(1).writeUint32(3).toBuffer(), 3)

      // Open 10 files WITHOUT closing them
      for (let i = 1; i <= 10; i++) {
        const pkt = await sendRawSftp(
          new SshWireWriter()
            .writeByte(SSH_FXP_OPEN)
            .writeUint32(100 + i)
            .writeString(`unclosed-${i}.txt`)
            .writeUint32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT)
            .writeUint32(0)
            .toBuffer(),
          100 + i
        )
        assert.equal(pkt[0], SSH_FXP_HANDLE)
      }

      // 11th open MUST fail with SSH_FX_FAILURE due to maxOpenHandles: 10
      const eleventh = await sendRawSftp(
        new SshWireWriter()
          .writeByte(SSH_FXP_OPEN)
          .writeUint32(200)
          .writeString('unclosed-11.txt')
          .writeUint32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT)
          .writeUint32(0)
          .toBuffer(),
        200
      )
      assert.equal(eleventh[0], SSH_FXP_STATUS)
      assert.equal(new SshWireReader(eleventh, 5).readUint32(), SSH_FX_FAILURE)

      // Confirm 10 OS FDs are genuinely open right now
      const duringOpenMaxFd = await sampleTenFds()
      assert.ok(duringOpenMaxFd >= baselineMaxFd + 10, `Expected >= ${baselineMaxFd + 10} FD watermark, got ${duringOpenMaxFd}`)

      // Abruptly destroy the client socket WITHOUT sending SSH_FXP_CLOSE!
      await rawClient.close()
      await new Promise((resolve) => setTimeout(resolve, 60))

      // Verify all 10 OS FDs were reclaimed!
      const afterDropMaxFd = await sampleTenFds()
      assert.ok(afterDropMaxFd <= baselineMaxFd + 1, `FD leak detected: baseline=${baselineMaxFd}, afterDrop=${afterDropMaxFd}`)
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })

  it('transfers a 3 MB payload (>2 MB OpenSSH default window) cleanly via both SftpClient and native /usr/bin/sftp -b', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'edssh-3mb-'))
    const sftpRoot = join(dir, 'root')
    const payload3Mb = randomBytes(3 * 1024 * 1024)

    try {
      const { mkdir } = await import('node:fs/promises')
      await mkdir(sftpRoot)
      const keyPath = join(dir, 'id_ed25519')
      assert.equal(spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q']).status, 0)
      await chmod(keyPath, 0o600)
      const opensshPrivPem = await readFile(keyPath, 'utf8')

      const hostKey = generateEd25519HostKey('3mb-server')
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: () => true
      })
      const port = await server.listen(0, '127.0.0.1')

      // 1. edssh SftpClient 3 MB upload + download
      await using client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: opensshPrivPem
      })
      await client.connect()
      await using sftp = await client.openSftp()
      await sftp.writeFile('client-3mb.bin', payload3Mb)
      const clientDownloaded = await sftp.readFile('client-3mb.bin')
      assert.equal(clientDownloaded.length, payload3Mb.length)
      assert.ok(clientDownloaded.equals(payload3Mb))

      // 2. Native /usr/bin/sftp -b 3 MB upload + download (>2 MB OpenSSH window!)
      const localUp = join(dir, 'openssh-up-3mb.bin')
      const localDown = join(dir, 'openssh-down-3mb.bin')
      const batch = join(dir, 'batch-3mb.txt')
      await writeFile(localUp, payload3Mb)
      await writeFile(batch, `put ${localUp} openssh-3mb.bin\nget openssh-3mb.bin ${localDown}\n`)

      const sftpRes = await new Promise((resolve, reject) => {
        const child = spawn('sftp', [
          '-P', String(port),
          '-i', keyPath,
          '-o', 'StrictHostKeyChecking=no',
          '-o', 'UserKnownHostsFile=/dev/null',
          '-o', 'IdentitiesOnly=yes',
          '-o', 'BatchMode=yes',
          '-b', batch,
          'ivo@127.0.0.1'
        ], { stdio: ['ignore', 'pipe', 'pipe'] })
        let stderr = ''
        child.stderr.setEncoding('utf8')
        child.stderr.on('data', (d) => { stderr += d })
        child.on('error', reject)
        child.on('close', (status) => resolve({ status, stderr }))
      })
      assert.equal(sftpRes.status, 0, sftpRes.stderr)
      assert.ok((await readFile(join(sftpRoot, 'openssh-3mb.bin'))).equals(payload3Mb))
      assert.ok((await readFile(localDown)).equals(payload3Mb))
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
