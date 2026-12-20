import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  generateEd25519HostKey,
  timingSafeKeyMatch
} from '../index.js'

describe('edssh: SshServer <-> SshClient Exec & SFTP v3', () => {
  it('authenticates via ssh-ed25519 publickey, executes commands, and performs SFTP v3 file operations', async () => {
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-sftp-'))
    const hostKey = generateEd25519HostKey('server@edssh')
    const userKey = generateEd25519HostKey('ivo@edssh')

    try {
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: ({ username, publicKey }) => {
          return username === 'ivo' && timingSafeKeyMatch(publicKey, userKey.authorizedKey)
        },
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

      // Wrong key must reject authentication
      const intruderKey = generateEd25519HostKey('intruder')
      const badClient = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: intruderKey.privateKeyOpenSsh
      })
      await assert.rejects(() => badClient.connect(), /auth/i)

      // Authorized Ed25519 client connects and verifies host fingerprint
      await using client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh,
        verifyHostKey: (info) => info.fingerprintSha256 === hostKey.fingerprintSha256
      })
      await client.connect()

      // 1. Remote exec channel
      const resOk = await client.exec('uname -s')
      assert.equal(resOk.code, 0)
      assert.equal(resOk.stdout.toString(), 'EdSSH-2026\n')

      const resFail = await client.exec('badcmd')
      assert.equal(resFail.code, 127)
      assert.equal(resFail.stderr.toString(), 'unknown command\n')

      // 2. SFTP v3 subsystem operations
      await using sftp = await client.openSftp()
      await sftp.mkdir('configs')
      const payload = Buffer.alloc(90_000, 0x6d) // exceeds single 32KB packet to test multi-chunk windowing!
      await sftp.writeFile('configs/app.bin', payload)

      const stat = await sftp.stat('configs/app.bin')
      assert.equal(stat.size, 90_000)
      assert.deepEqual(await readFile(join(sftpRoot, 'configs/app.bin')), payload)

      const downloaded = await sftp.readFile('configs/app.bin')
      assert.deepEqual(downloaded, payload)

      const list = await sftp.readdir('configs')
      assert.deepEqual(list.map((e) => e.filename), ['app.bin'])

      await sftp.rename('configs/app.bin', 'configs/app.bak')
      await sftp.unlink('configs/app.bak')
      await sftp.rmdir('configs')
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })
})
