import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createConnection } from 'node:net'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSshServer,
  SshClient,
  SshWireWriter,
  generateEd25519HostKey,
  SSH_BANNER,
  SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
  SSH_MSG_DEBUG,
  SSH_MSG_DISCONNECT,
  SSH_MSG_EXT_INFO,
  SSH_MSG_IGNORE,
  SSH_MSG_UNIMPLEMENTED
} from '../index.js'
import { buildKexInitPayload } from '../lib/kex.js'
import { decodeDisconnect, encodeSshPacket, tryDecodeSshBanner, tryDecodeSshPacket } from '../lib/packet-codec.js'

async function collectRawServerPackets (port, sendFn) {
  const sock = createConnection({ host: '127.0.0.1', port })
  let rx = Buffer.alloc(0)
  let bannerDone = false
  const packets = []
  return new Promise((resolve, reject) => {
    sock.on('connect', () => sendFn(sock))
    sock.on('data', (chunk) => {
      rx = Buffer.concat([rx, chunk])
      if (!bannerDone) {
        const b = tryDecodeSshBanner(rx, 'client')
        if (!b.version) return
        bannerDone = true
        rx = b.rest
      }
      while (true) {
        const pkt = tryDecodeSshPacket(rx, null, null)
        if (!pkt) break
        rx = pkt.rest
        packets.push(pkt.payload)
      }
    })
    sock.on('error', () => resolve(packets))
    sock.on('close', () => resolve(packets))
    setTimeout(() => { sock.destroy(); reject(new Error('timeout')) }, 3000).unref()
  })
}

describe('Audit Phase 1: Terrapin (kex-strict), AEAD Tampering & Rekeying', () => {
  it('enforces Terrapin CVE-2023-48795 kex-strict by disconnecting with SSH_DISCONNECT_KEY_EXCHANGE_FAILED (3) before NEWKEYS', async () => {
    const hostKey = generateEd25519HostKey('terrapin-audit')
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      authenticatePublicKey: () => true
    })
    const port = await server.listen(0, '127.0.0.1')

    // 1. Pre-KEXINIT SSH_MSG_IGNORE (Terrapin prefix injection) -> must disconnect with reason 3
    const pktsBeforeKexInit = await collectRawServerPackets(port, (sock) => {
      sock.write(`${SSH_BANNER}\r\n`)
      sock.write(encodeSshPacket(new SshWireWriter().writeByte(SSH_MSG_IGNORE).writeString('chaff').toBuffer()))
      sock.write(encodeSshPacket(buildKexInitPayload('client')))
    })
    const disc0 = pktsBeforeKexInit.find((p) => p[0] === SSH_MSG_DISCONNECT)
    assert.ok(disc0, 'Server must send SSH_MSG_DISCONNECT on pre-KEXINIT noise packet')
    assert.equal(decodeDisconnect(disc0).reason, SSH_DISCONNECT_KEY_EXCHANGE_FAILED)

    // 2. Post-KEXINIT / pre-NEWKEYS noise packets (IGNORE=2, UNIMPLEMENTED=3, DEBUG=4) -> reason 3
    for (const noiseType of [SSH_MSG_IGNORE, SSH_MSG_UNIMPLEMENTED, SSH_MSG_DEBUG]) {
      const pkts = await collectRawServerPackets(port, (sock) => {
        sock.write(`${SSH_BANNER}\r\n`)
        sock.write(encodeSshPacket(buildKexInitPayload('client')))
        const w = new SshWireWriter().writeByte(noiseType).writeUint32(0)
        sock.write(encodeSshPacket(w.toBuffer()))
      })
      const disc = pkts.find((p) => p[0] === SSH_MSG_DISCONNECT)
      assert.ok(disc, `Server must send SSH_MSG_DISCONNECT on pre-NEWKEYS packet type ${noiseType}`)
      assert.equal(decodeDisconnect(disc).reason, SSH_DISCONNECT_KEY_EXCHANGE_FAILED)
    }
  })

  it('resets sequence numbers to 0 at NEWKEYS under kex-strict and absorbs post-NEWKEYS IGNORE/DEBUG/EXT_INFO chaff', async () => {
    const sftpRoot = await mkdtemp(join(tmpdir(), 'edssh-chaff-'))
    const hostKey = generateEd25519HostKey('chaff-server')
    const userKey = generateEd25519HostKey('chaff-user')

    try {
      await using server = createSshServer({
        hostKey: hostKey.privateKeyOpenSsh,
        sftpRoot,
        authenticatePublicKey: () => true,
        onExec: async ({ command, stdout }) => {
          stdout.write(`ok:${command}`)
          return 0
        }
      })
      const port = await server.listen(0, '127.0.0.1')

      await using client = new SshClient({
        host: '127.0.0.1',
        port,
        username: 'ivo',
        privateKey: userKey.privateKeyOpenSsh
      })
      await client.connect()

      // Inject OpenSSH 9.5+ style chaff packets during active exec & SFTP streams
      client.sendIgnore?.('keystroke-chaff')
      const transport = client.transport
      assert.ok(transport, 'client exposes transport or sequence state')
      // Sequence number reset occurred at NEWKEYS (post-auth seq is small: SERVICE_REQ + 3 USERAUTH = 4, not 7+)
      assert.equal(transport.sendSeq, 4)

      transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_IGNORE).writeString('chaff-1').toBuffer())
      transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_DEBUG).writeBoolean(false).writeString('dbg').writeString('').toBuffer())
      transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_EXT_INFO).writeUint32(0).toBuffer())

      const execRes = await client.exec('ping')
      assert.equal(execRes.stdout.toString(), 'ok:ping')

      await using sftp = await client.openSftp()
      transport.sendPacket(new SshWireWriter().writeByte(SSH_MSG_IGNORE).writeString('mid-sftp-chaff').toBuffer())
      await sftp.writeFile('chaff.txt', 'clean-payload')
      assert.equal((await sftp.readFile('chaff.txt')).toString(), 'clean-payload')
    } finally {
      await rm(sftpRoot, { recursive: true, force: true })
    }
  })
})
