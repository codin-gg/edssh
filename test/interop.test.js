import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, readFile, chmod, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { createSshServer, generateEd25519HostKey, parseAuthorizedKey, timingSafeKeyMatch } from '../index.js'

function spawnAsync (cmd, args, { timeout = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], timeout })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', reject)
    child.on('close', (status) => resolve({ status, stdout, stderr }))
  })
}

const hasOpenSsh = spawnSync('ssh', ['-V'], { stdio: 'ignore' }).status === 0 &&
  spawnSync('ssh-keygen', ['--help'], { stdio: 'ignore' }).status !== null &&
  spawnSync('which', ['sftp'], { stdio: 'ignore' }).status === 0

describe('Native OpenSSH Binary Interop (/usr/bin/ssh, /usr/bin/sftp, ssh-keygen)', () => {
  it('accepts real OpenSSH `ssh` exec and `sftp -b` batch upload/download using ssh-keygen Ed25519 keys', { skip: !hasOpenSsh }, async () => {
    const dir = await mkdtemp(join(tmpdir(), 'edssh-openssh-'))
    try {
      // Generate real Ed25519 user key via OpenSSH `ssh-keygen`
      const keyPath = join(dir, 'id_ed25519')
      assert.equal(spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q']).status, 0)
      await chmod(keyPath, 0o600)
      const pubLine = (await readFile(keyPath + '.pub', 'utf8')).trim()
      const parsedPub = parseAuthorizedKey(pubLine)
      assert.equal(parsedPub.algorithm, 'ssh-ed25519')

      const sftpRoot = join(dir, 'root')
      assert.equal(spawnSync('mkdir', ['-p', sftpRoot]).status, 0)

      const hostKey = generateEd25519HostKey('edssh-local')
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: ({ username, publicKey }) =>
          username === 'ivo' && timingSafeKeyMatch(publicKey, pubLine),
        onExec: async ({ command, stdout }) => {
          stdout.write(`echo:${command}\n`)
          return 0
        }
      })

      const port = await server.listen(0, '127.0.0.1')

      // 1) Real `/usr/bin/ssh` connects to `edssh` server and runs remote command!
      const sshRes = await spawnAsync('ssh', [
        '-p', String(port),
        '-i', keyPath,
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'BatchMode=yes',
        'ivo@127.0.0.1',
        'hello-openssh'
      ], { encoding: 'utf8', timeout: 10_000 })

      assert.equal(sshRes.status, 0, sshRes.stderr)
      assert.equal(sshRes.stdout, 'echo:hello-openssh\n')

      // 2) Real `/usr/bin/sftp -b` uploads and downloads a file against `edssh` SFTP v3 server!
      const localUpload = join(dir, 'upload.txt')
      const localDownload = join(dir, 'downloaded.txt')
      const batchFile = join(dir, 'sftp.batch')
      await writeFile(localUpload, 'openssh-sftp-roundtrip-ok\n')
      await writeFile(batchFile, `put ${localUpload} remote.txt\nget remote.txt ${localDownload}\n`)

      const sftpRes = await spawnAsync('sftp', [
        '-P', String(port),
        '-i', keyPath,
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'BatchMode=yes',
        '-b', batchFile,
        'ivo@127.0.0.1'
      ], { encoding: 'utf8', timeout: 10_000 })

      assert.equal(sftpRes.status, 0, sftpRes.stderr)
      assert.equal(await readFile(join(sftpRoot, 'remote.txt'), 'utf8'), 'openssh-sftp-roundtrip-ok\n')
      assert.equal(await readFile(localDownload, 'utf8'), 'openssh-sftp-roundtrip-ok\n')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
