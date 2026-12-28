import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createConnection, createServer } from 'node:net'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  SshServer,
  SshTransport,
  SftpClient,
  SftpServer,
  SshWireReader,
  SshWireWriter,
  generateEd25519HostKey,
  timingSafeKeyMatch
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

  it('preserves stdout, stderr, and exit-status when DATA + exit-status + EOF + CLOSE arrive in one coalesced TCP chunk', async () => {
    const hostKey = generateEd25519HostKey('coalesce-host')
    const userKey = generateEd25519HostKey('coalesce-user')
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      authenticatePublicKey: () => true,
      onExec: async ({ stdout, stderr }) => {
        stdout.write('FAST-STDOUT\n')
        stderr.write('FAST-STDERR\n')
        return 42
      }
    })
    const realPort = await server.listen(0, '127.0.0.1')

    // TCP proxy that coalesces server->client post-auth exec response packets into a single TCP write
    let coalesceActive = false
    const buffered = []
    let flushTimer = null
    const proxySockets = new Set()
    const proxy = createServer((clientSock) => {
      proxySockets.add(clientSock)
      const upstream = createConnection({ host: '127.0.0.1', port: realPort })
      proxySockets.add(upstream)
      clientSock.pipe(upstream)
      upstream.on('data', (chunk) => {
        if (!coalesceActive) {
          clientSock.write(chunk)
          return
        }
        buffered.push(chunk)
        clearTimeout(flushTimer)
        flushTimer = setTimeout(() => {
          const singleSegment = Buffer.concat(buffered.splice(0))
          clientSock.write(singleSegment)
        }, 15)
        flushTimer.unref?.()
      })
    })
    await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve))
    const proxyPort = proxy.address().port

    try {
      await using client = new SshClient({
        host: '127.0.0.1',
        port: proxyPort,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await client.connect()
      coalesceActive = true
      const res = await client.exec('fast')
      assert.equal(res.code, 42)
      assert.equal(res.stdout.toString(), 'FAST-STDOUT\n')
      assert.equal(res.stderr.toString(), 'FAST-STDERR\n')
    } finally {
      clearTimeout(flushTimer)
      for (const s of proxySockets) s.destroy()
      await new Promise((resolve) => proxy.close(resolve))
    }
  })

  it('exposes zero _underscore own properties on any public class instance and runs README quick-start cleanly', async () => {
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-readme-'))
    const hostKey = generateEd25519HostKey('server@edssh')
    const userKey = generateEd25519HostKey('ivo@edssh')

    try {
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: ({ username, publicKey }) =>
          username === 'ivo' && timingSafeKeyMatch(publicKey, userKey.authorizedKey),
        onExec: async ({ command, stdout, stderr }) => {
          if (command === 'uname -s') {
            stdout.write('EdSSH-2026\n')
            return 0
          }
          stderr.write('unknown command\n')
          return 127
        }
      })
      const port = await server.listen(0, '127.0.0.1')

      await using client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh,
        verifyHostKey: (info) => info.fingerprintSha256 === hostKey.fingerprintSha256
      })
      await client.connect()

      const { code, stdout } = await client.exec('uname -s')
      assert.equal(code, 0)
      assert.equal(stdout.toString(), 'EdSSH-2026\n')

      await using sftp = await client.openSftp()
      await sftp.mkdir('configs')
      await sftp.writeFile('configs/app.json', '{"ok":true}\n')
      const data = await sftp.readFile('configs/app.json')
      assert.equal(data.toString(), '{"ok":true}\n')
      const entries = await sftp.readdir('configs')
      assert.deepEqual(entries.map((e) => e.filename), ['app.json'])

      // Audit every public class instance for zero _underscore own properties!
      const writer = new SshWireWriter()
      const reader = new SshWireReader(Buffer.alloc(0))
      const sftpSrv = new SftpServer({ sftpRoot, send: () => {} })
      for (const [label, inst] of [
        ['SshWireWriter', writer],
        ['SshWireReader', reader],
        ['SshTransport', client.transport],
        ['SshClient', client],
        ['SshServer', server],
        ['SftpClient', sftp],
        ['SftpServer', sftpSrv]
      ]) {
        assert.ok(server instanceof SshServer)
        assert.ok(sftp instanceof SftpClient)
        assert.ok(client.transport instanceof SshTransport)
        const underscoreProps = Object.getOwnPropertyNames(inst).filter((k) => k.startsWith('_'))
        assert.deepEqual(underscoreProps, [], `${label} leaked _underscore own properties: ${underscoreProps.join(', ')}`)
      }
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })
})
