import { randomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  generateEd25519HostKey,
  timingSafeKeyMatch
} from '../index.js'

const HANDSHAKE_ITERATIONS = 50
const EXEC_ITERATIONS = 200
const SFTP_BYTES = 32 * 1024 * 1024

async function main () {
  const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-bench-'))
  const hostKey = generateEd25519HostKey('bench-server@edssh')
  const userKey = generateEd25519HostKey('bench-user@edssh')

  try {
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      sftpRoot,
      authenticatePublicKey: ({ username, publicKey }) =>
        username === 'bench' && timingSafeKeyMatch(publicKey, userKey.authorizedKey),
      onExec: async ({ stdout }) => {
        stdout.write('ok\n')
        return 0
      }
    })
    const port = await server.listen(0, '127.0.0.1')

    // Warmup
    {
      await using warm = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'bench',
        privateKey: userKey.privateKeyOpenSsh
      })
      await warm.connect()
      await warm.exec('ping')
    }

    // 1. Full X25519 + Ed25519 + AES-256-GCM SSH handshake + publickey auth latency
    const tHandshakeStart = performance.now()
    for (let i = 0; i < HANDSHAKE_ITERATIONS; i++) {
      await using c = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'bench',
        privateKey: userKey.privateKeyOpenSsh,
        verifyHostKey: (info) => info.fingerprintSha256 === hostKey.fingerprintSha256
      })
      await c.connect()
    }
    const tHandshakeElapsed = performance.now() - tHandshakeStart
    const msPerHandshake = tHandshakeElapsed / HANDSHAKE_ITERATIONS
    const handshakesPerSec = (HANDSHAKE_ITERATIONS / tHandshakeElapsed) * 1000

    // Persistent client for SFTP 32 MB transfer & sequential exec round-trips
    await using client = new SshClient({
      host: '127.0.0.1',
      port,
      username: 'bench',
      privateKey: userKey.privateKeyOpenSsh
    })
    await client.connect()

    // 2. Encrypted SFTP v3 streaming throughput (32 MB upload + 32 MB download)
    const payload = randomBytes(SFTP_BYTES)
    await using sftp = await client.openSftp()

    const tWriteStart = performance.now()
    await sftp.writeFile('payload-32mb.bin', payload)
    const writeSec = (performance.now() - tWriteStart) / 1000
    const writeMbPerSec = (SFTP_BYTES / (1024 * 1024)) / writeSec

    const tReadStart = performance.now()
    const downloaded = await sftp.readFile('payload-32mb.bin')
    const readSec = (performance.now() - tReadStart) / 1000
    const readMbPerSec = (SFTP_BYTES / (1024 * 1024)) / readSec
    if (!downloaded.equals(payload)) {
      throw new Error('32 MB SFTP round-trip integrity check failed')
    }
    const combinedMbPerSec = ((2 * SFTP_BYTES) / (1024 * 1024)) / (writeSec + readSec)

    // 3. Sequential client.exec() command round-trips/sec
    const tExecStart = performance.now()
    for (let i = 0; i < EXEC_ITERATIONS; i++) {
      const res = await client.exec('ping')
      if (res.code !== 0) throw new Error('Unexpected exec exit code')
    }
    const execSec = (performance.now() - tExecStart) / 1000
    const execPerSec = EXEC_ITERATIONS / execSec

    console.log('edssh Throughput & Cryptography Benchmark')
    console.log('=========================================')
    console.log(`1. SSH Handshake + Ed25519 Auth (${HANDSHAKE_ITERATIONS} runs): ${msPerHandshake.toFixed(2)} ms/handshake (${handshakesPerSec.toFixed(0)} handshakes/sec)`)
    console.log(`2. SFTP v3 AES-256-GCM 32 MB Upload:   ${writeMbPerSec.toFixed(1)} MB/sec (${(writeSec * 1000).toFixed(1)} ms)`)
    console.log(`   SFTP v3 AES-256-GCM 32 MB Download: ${readMbPerSec.toFixed(1)} MB/sec (${(readSec * 1000).toFixed(1)} ms)`)
    console.log(`   SFTP v3 Combined 64 MB Round-Trip:  ${combinedMbPerSec.toFixed(1)} MB/sec`)
    console.log(`3. Sequential client.exec() (${EXEC_ITERATIONS} runs):   ${execPerSec.toFixed(0)} round-trips/sec (${((execSec * 1000) / EXEC_ITERATIONS).toFixed(2)} ms/exec)`)
  } finally {
    await rm(sftpRoot, { recursive: true, force: true })
  }
}

await main()
