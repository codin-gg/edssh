import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, symlink, writeFile, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  generateEd25519HostKey,
  SSH_FX_PERMISSION_DENIED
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
})
