import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createConnection } from 'node:net'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import {
  createSshServer,
  SshClient,
  SshTransport,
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

  it('catches 1-bit flips in AAD packet_length, ciphertext, and GCM tag and rejects >256 KiB headers on 4 bytes', async () => {
    const hostKey = generateEd25519HostKey('aead-audit')

    async function runLiveMutation (mutateNextEncryptedFrame) {
      const c2s = new PassThrough()
      const s2c = new PassThrough()
      let intercept = false
      const clientSock = {
        on: (ev, fn) => s2c.on(ev, fn),
        once: (ev, fn) => s2c.once(ev, fn),
        write: (d) => {
          const out = intercept ? mutateNextEncryptedFrame(Buffer.from(d)) : d
          queueMicrotask(() => c2s.write(out))
        },
        end: (d) => queueMicrotask(() => c2s.end(d)),
        destroy: () => { c2s.destroy(); s2c.destroy() }
      }
      const serverSock = {
        on: (ev, fn) => c2s.on(ev, fn),
        once: (ev, fn) => c2s.once(ev, fn),
        write: (d) => queueMicrotask(() => s2c.write(d)),
        end: (d) => queueMicrotask(() => s2c.end(d)),
        destroy: () => { s2c.destroy(); c2s.destroy() }
      }
      const clientT = new SshTransport(clientSock, { role: 'client' })
      const serverT = new SshTransport(serverSock, { role: 'server', hostKey: hostKey.privateKeyOpenSsh })
      await Promise.all([clientT.handshake(), serverT.handshake()])

      let leakedPlaintext = false
      const errWaiter = Promise.withResolvers()
      const closeWaiter = Promise.withResolvers()
      serverT.on('packet', () => { leakedPlaintext = true })
      serverT.once('error', (err) => errWaiter.resolve(err))
      serverT.once('close', () => closeWaiter.resolve())
      clientT.on('error', () => {})

      intercept = true
      // 36-byte payload -> 48-byte encrypted block (0x00000030) so ^= 0x10 yields 0x20 (still 16B-aligned AAD mismatch!)
      clientT.sendPacket(Buffer.alloc(36, 0x55))
      const err = await errWaiter.promise
      await closeWaiter.promise
      assert.ok(err instanceof Error)
      assert.equal(leakedPlaintext, false, 'Must never emit unauthenticated plaintext')
    }

    // 1a. Flip 1 aligned bit in 4-byte unencrypted AAD packet_length (0x30 -> 0x20: GCM auth tag / AAD failure)
    await runLiveMutation((frame) => { frame[3] ^= 0x10; return frame })
    // 1b. Flip 1 unaligned bit in 4-byte unencrypted AAD packet_length (0x30 -> 0x31: % 16 !== 0 rejected immediately)
    await runLiveMutation((frame) => { frame[3] ^= 0x01; return frame })
    // 2. Flip 1 bit in encrypted ciphertext payload
    await runLiveMutation((frame) => { frame[8] ^= 0x01; return frame })
    // 3. Flip 1 bit in 16-byte GCM authentication tag
    await runLiveMutation((frame) => { frame[frame.length - 1] ^= 0x01; return frame })
    // 4. Oversized post-auth >256 KiB header (only 4 bytes sent, rejected immediately without buffering!)
    await runLiveMutation(() => {
      const hdr = Buffer.alloc(4)
      hdr.writeUInt32BE(262_160, 0)
      return hdr
    })

    // 5. Oversized pre-auth >256 KiB header (only 4 bytes after banner, rejected immediately without buffering!)
    const preAuthStream = new PassThrough()
    const preServer = new SshTransport({
      on: (ev, fn) => preAuthStream.on(ev, fn),
      once: (ev, fn) => preAuthStream.once(ev, fn),
      write: () => {},
      end: () => {},
      destroy: () => preAuthStream.destroy()
    }, { role: 'server', hostKey: hostKey.privateKeyOpenSsh })
    const preErr = Promise.withResolvers()
    preServer.once('error', (e) => preErr.resolve(e))
    preServer.handshake().catch(() => {})
    const hugePreHdr = Buffer.alloc(4)
    hugePreHdr.writeUInt32BE(10_485_760, 0) // 10 MiB claimed length, only 4 bytes transmitted!
    preAuthStream.write(Buffer.concat([Buffer.from(`${SSH_BANNER}\r\n`), hugePreHdr]))
    assert.match((await preErr.promise).message, /Invalid unencrypted SSH packet length/)
  })

  it('supports mid-session KEXINIT rekeying while preserving original session_id and running exec afterward', async () => {
    const hostKey = generateEd25519HostKey('rekey-server')
    const userKey = generateEd25519HostKey('rekey-user')
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      authenticatePublicKey: () => true,
      onExec: async ({ command, stdout }) => {
        stdout.write(`ran:${command}`)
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
    const originalSessionId = Buffer.from(client.transport.sessionId)
    assert.equal(originalSessionId.length, 32)

    const before = await client.exec('pre-rekey')
    assert.equal(before.stdout.toString(), 'ran:pre-rekey')

    // Deduplicated concurrent rekey + outbound packet queued mid-rekey
    const rk1 = client.rekey()
    const rk2 = client.rekey()
    const queuedExec = client.exec('queued-during-rekey')
    await Promise.all([rk1, rk2])
    assert.equal((await queuedExec).stdout.toString(), 'ran:queued-during-rekey')
    assert.deepEqual(client.transport.sessionId, originalSessionId, 'session_id must remain invariant across rekeying')

    // Clean idle rekey verifies sequence number reset to 0
    const noopListener = () => {}
    client.on('authBanner', noopListener)
    client.off('authBanner', noopListener)
    await client.rekey()
    assert.equal(client.transport.sendSeq, 0, 'kex-strict resets sequence numbers on rekey NEWKEYS')
    assert.equal(client.transport.recvSeq, 0)

    const after = await client.exec('post-rekey')
    assert.equal(after.stdout.toString(), 'ran:post-rekey')
  })

  it('rejects malformed pre-auth service, target service, corrupt pubkey, bad signature, and >20 auth attempts', async () => {
    const hostKey = generateEd25519HostKey('auth-hardening')
    const userKey = generateEd25519HostKey('user-hardening')
    await using server = createSshServer({
      hostKey: hostKey.privateKeyOpenSsh,
      authenticatePublicKey: () => true
    })
    const port = await server.listen(0, '127.0.0.1')

    async function openRawTransport () {
      const sock = createConnection({ host: '127.0.0.1', port })
      await new Promise((resolve) => sock.once('connect', resolve))
      const t = new SshTransport(sock, { role: 'client' })
      t.on('error', () => {})
      await t.handshake()
      return t
    }

    // 1. Unexpected pre-auth packet (before SERVICE_REQUEST)
    const t1 = await openRawTransport()
    const d1 = Promise.withResolvers()
    t1.once('disconnect', (i) => d1.resolve(i))
    t1.sendPacket(Buffer.from([50]))
    assert.equal((await d1.promise).reason, 2)

    // 2. Unsupported service name in SERVICE_REQUEST
    const t2 = await openRawTransport()
    const d2 = Promise.withResolvers()
    t2.once('disconnect', (i) => d2.resolve(i))
    t2.sendPacket(new SshWireWriter().writeByte(5).writeString('ssh-bad').toBuffer())
    assert.equal((await d2.promise).reason, 7)

    // 3. Unsupported auth target service, corrupt pubkey blob, bad signature, then >20 attempts disconnect
    const t3 = await openRawTransport()
    const d3 = Promise.withResolvers()
    t3.once('disconnect', (i) => d3.resolve(i))
    t3.sendPacket(new SshWireWriter().writeByte(5).writeString('ssh-userauth').toBuffer())
    // Corrupt pubkey blob + bad signature + repeated none probes to exceed MAX_AUTH_ATTEMPTS (20)
    t3.sendPacket(new SshWireWriter().writeByte(50).writeString('ivo').writeString('ssh-connection').writeString('publickey').writeBoolean(false).writeString('ssh-ed25519').writeString(Buffer.alloc(5)).toBuffer())
    t3.sendPacket(new SshWireWriter().writeByte(50).writeString('ivo').writeString('ssh-connection').writeString('publickey').writeBoolean(true).writeString('ssh-ed25519').writeString(userKey.publicKeyBlob).writeString(Buffer.alloc(64)).toBuffer())
    for (let i = 0; i < 20; i++) {
      t3.sendPacket(new SshWireWriter().writeByte(50).writeString('ivo').writeString('ssh-connection').writeString('none').toBuffer())
    }
    assert.equal((await d3.promise).reason, 14)

    // 4. Bad target service in USERAUTH_REQUEST
    const t4 = await openRawTransport()
    const d4 = Promise.withResolvers()
    t4.once('disconnect', (i) => d4.resolve(i))
    t4.sendPacket(new SshWireWriter().writeByte(5).writeString('ssh-userauth').toBuffer())
    t4.sendPacket(new SshWireWriter().writeByte(50).writeString('ivo').writeString('bad-svc').writeString('none').toBuffer())
    assert.equal((await d4.promise).reason, 7)
  })
})
