import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PassThrough } from 'node:stream'
import {
  SshWireReader,
  SshWireWriter,
  SshTransport,
  SshClient,
  SftpClient,
  SftpServer,
  generateEd25519HostKey,
  parseAuthorizedKey,
  parseEd25519PublicKeyBlob,
  encodeEd25519PublicKeyBlob,
  parseOpenSshPrivateKey,
  signEd25519,
  verifyEd25519,
  timingSafeKeyMatch,
  SSH_MSG_DEBUG,
  SSH_MSG_IGNORE,
  SSH_MSG_UNIMPLEMENTED
} from '../index.js'
import {
  buildKexInitPayload,
  completeClientEcdh,
  completeServerEcdh,
  deriveKey,
  deriveX25519SharedSecretMpint,
  generateX25519KeyPair,
  parseAndValidateKexInit
} from '../lib/kex.js'
import {
  decodeDisconnect,
  encodeDisconnect,
  encodeSshPacket,
  PrivateEmitter,
  tryDecodeSshBanner,
  tryDecodeSshPacket
} from '../lib/packet-codec.js'
import { createEd25519PrivateKeyObject, createEd25519PublicKeyObject } from '../lib/keys.js'
import { SshConnection } from '../lib/connection.js'

describe('edssh: Wire, Keys, KEX, Packet Codec & Transport Edge Cases', () => {
  it('validates SshWireWriter and SshWireReader bounds, booleans, buffers, and mpint edge cases', () => {
    const w = new SshWireWriter()
    w.writeBoolean(true)
    w.writeBoolean(false)
    w.writeRaw(Buffer.alloc(0))
    w.writeString(new Uint8Array([1, 2, 3]))
    w.writeNameList([])
    w.writeMpint(Buffer.from([0, 0, 0]))
    w.writeMpint(Buffer.from([0, 0, 0x80, 0x01]))
    w.writeMpint(Buffer.from([0, 0x7f]))
    assert.throws(() => w.writeMpint(-1n), RangeError)

    const r = new SshWireReader(new Uint8Array(w.toBuffer()))
    assert.equal(r.offset, 0)
    assert.equal(r.readBoolean(), true)
    assert.equal(r.readBoolean(), false)
    assert.deepEqual([...r.readString()], [1, 2, 3])
    assert.deepEqual(r.readNameList(), [])
    assert.equal(r.readMpint(), 0n)
    assert.equal(r.readMpint(), 0x8001n)
    assert.equal(r.readMpint(), 0x7fn)
    assert.equal(r.remaining, 0)
    assert.throws(() => r.readByte(), RangeError)

    const negMpint = new SshWireWriter().writeString(Buffer.from([0x80])).toBuffer()
    assert.throws(() => new SshWireReader(negMpint).readMpint(), RangeError)

    const nonCanonical = new SshWireWriter().writeString(Buffer.from([0x00, 0x01])).toBuffer()
    assert.throws(() => new SshWireReader(nonCanonical).readMpint(), RangeError)
  })

  it('covers Ed25519 key validation errors, signing input variants, and timingSafeKeyMatch forms', () => {
    const kp = generateEd25519HostKey()
    assert.ok(!kp.authorizedKey.endsWith(' '))

    assert.throws(() => encodeEd25519PublicKeyBlob(Buffer.alloc(16)), TypeError)
    assert.throws(() => createEd25519PrivateKeyObject(Buffer.alloc(16)), TypeError)
    assert.throws(() => createEd25519PublicKeyObject(Buffer.alloc(16)), TypeError)
    assert.throws(() => parseAuthorizedKey(123), TypeError)
    assert.throws(() => parseAuthorizedKey('badline'), /Invalid OpenSSH/)
    assert.throws(() => parseAuthorizedKey('ssh-rsa AAAA'), /Unsupported/)
    assert.throws(() => parseOpenSshPrivateKey('not-a-pem'), /Invalid OpenSSH/)

    const wrongAlgBlob = new SshWireWriter().writeString('ssh-rsa').writeString(Buffer.alloc(32)).toBuffer()
    assert.throws(() => parseEd25519PublicKeyBlob(wrongAlgBlob), /Unsupported/)

    const badLenBlob = new SshWireWriter().writeString('ssh-ed25519').writeString(Buffer.alloc(16)).toBuffer()
    assert.throws(() => parseEd25519PublicKeyBlob(badLenBlob), /Invalid/)

    const msg = Buffer.from('edssh-sign-check')
    const sigFromPem = signEd25519(msg, kp.privateKeyOpenSsh)
    const sigFromSeed = signEd25519(msg, kp.rawSeed)
    const sigFromObj = signEd25519(msg, { rawSeed: kp.rawSeed })
    assert.deepEqual(sigFromPem, sigFromSeed)
    assert.deepEqual(sigFromSeed, sigFromObj)
    assert.equal(verifyEd25519(msg, sigFromPem, kp.rawPublicKey), true)
    assert.equal(verifyEd25519(msg, Buffer.from('short'), kp.rawPublicKey), false)
    assert.equal(verifyEd25519(msg, wrongAlgBlob, kp.rawPublicKey), false)

    assert.equal(timingSafeKeyMatch(kp.rawPublicKey, kp.publicKeyBlob), true)
    assert.equal(timingSafeKeyMatch(kp, kp.authorizedKey), true)
    assert.equal(timingSafeKeyMatch(null, kp.authorizedKey), false)
    assert.equal(timingSafeKeyMatch('invalid', kp.authorizedKey), false)

    // Corrupt openssh-key-v1 branches (magic, cipher, key count, checkint, inner alg, padding)
    const wrapPem = (buf) => `-----BEGIN OPENSSH PRIVATE KEY-----\n${buf.toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(Buffer.alloc(20))), /magic/)
    const magic = Buffer.from('openssh-key-v1\0', 'ascii')
    const encOuter = new SshWireWriter().writeRaw(magic).writeString('aes256-ctr').writeString('bcrypt').writeString('').toBuffer()
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(encOuter)), /Encrypted/)
    const multiKey = new SshWireWriter().writeRaw(magic).writeString('none').writeString('none').writeString('').writeUint32(2).toBuffer()
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(multiKey)), /Expected single key/)

    const makePrivOuter = (privInner) => new SshWireWriter()
      .writeRaw(magic).writeString('none').writeString('none').writeString('').writeUint32(1)
      .writeString(kp.publicKeyBlob).writeString(privInner).toBuffer()
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(makePrivOuter(new SshWireWriter().writeUint32(1).writeUint32(2).toBuffer()))), /checkint/)
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(makePrivOuter(new SshWireWriter().writeUint32(7).writeUint32(7).writeString('ssh-rsa').toBuffer()))), /Unsupported private key/)
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(makePrivOuter(new SshWireWriter().writeUint32(7).writeUint32(7).writeString('ssh-ed25519').writeString(Buffer.alloc(16)).writeString(Buffer.alloc(64)).toBuffer()))), /Corrupt Ed25519/)
    const badPadInner = new SshWireWriter()
      .writeUint32(7).writeUint32(7).writeString('ssh-ed25519').writeString(kp.rawPublicKey)
      .writeString(Buffer.concat([kp.rawSeed, kp.rawPublicKey])).writeString('').writeByte(99).toBuffer()
    assert.throws(() => parseOpenSshPrivateKey(wrapPem(makePrivOuter(badPadInner))), /padding/)

    const pubObj = createEd25519PublicKeyObject(kp.rawPublicKey)
    assert.equal(verifyEd25519(msg, sigFromPem, pubObj), true)
    const badFramedSig = new SshWireWriter().writeString('ssh-ed25519').writeString(Buffer.alloc(32)).toBuffer()
    assert.equal(verifyEd25519(msg, badFramedSig, pubObj), false)
  })

  it('covers KEX multi-block key expansion, banner rules, and AES-256-GCM tamper detection', async () => {
    const eph = generateX25519KeyPair()
    assert.throws(() => deriveX25519SharedSecretMpint(eph.privateKey, Buffer.alloc(16)), /Invalid X25519/)

    const expanded = deriveKey(Buffer.from([0, 0, 0, 1, 5]), Buffer.alloc(32, 1), 'C', Buffer.alloc(32, 2), 64)
    assert.equal(expanded.length, 64)

    const badKexInit = new SshWireWriter()
      .writeByte(20).writeRaw(Buffer.alloc(16))
      .writeNameList(['diffie-hellman-group14-sha256']).writeNameList(['ssh-ed25519'])
      .writeNameList(['aes256-gcm@openssh.com']).writeNameList(['aes256-gcm@openssh.com'])
      .writeNameList(['hmac-sha2-256']).writeNameList(['hmac-sha2-256'])
      .writeNameList(['none']).writeNameList(['none'])
      .writeNameList([]).writeNameList([]).writeBoolean(false).writeUint32(0)
      .toBuffer()
    assert.throws(() => parseAndValidateKexInit(badKexInit, 'server'), /incompatible/)
    const guessKexInit = new SshWireWriter()
      .writeByte(20).writeRaw(Buffer.alloc(16))
      .writeNameList(['mlkem768x25519-sha256', 'curve25519-sha256']).writeNameList(['ssh-ed25519'])
      .writeNameList(['aes256-gcm@openssh.com']).writeNameList(['aes256-gcm@openssh.com'])
      .writeNameList(['hmac-sha2-256']).writeNameList(['hmac-sha2-256'])
      .writeNameList(['none']).writeNameList(['none'])
      .writeNameList([]).writeNameList([]).writeBoolean(true).writeUint32(0)
      .toBuffer()
    assert.equal(parseAndValidateKexInit(guessKexInit, 'server').ignoreNextKexGuess, true)
    assert.throws(() => completeServerEcdh({ payload: Buffer.from([30, 0, 0, 0, 1, 9, 9]) }), /Trailing/)
    const hk = generateEd25519HostKey('kex')
    const badReply = new SshWireWriter().writeByte(31).writeString(hk.publicKeyBlob).writeString(eph.rawPublicKey).writeString(Buffer.alloc(10)).toBuffer()
    await assert.rejects(() => completeClientEcdh({
      payload: badReply, clientVersion: 'SSH-2.0-a', serverVersion: 'SSH-2.0-b', clientKexInit: guessKexInit, serverKexInit: guessKexInit, clientEph: eph
    }), /signature verification failed/)
    assert.ok(buildKexInitPayload('client').length > 32)

    // Client skips pre-banner lines; server rejects non-SSH banner
    const preBanner = Buffer.from('Welcome notice\r\nSSH-2.0-OpenSSH_10.3\r\n')
    assert.equal(tryDecodeSshBanner(preBanner, 'client').version, 'SSH-2.0-OpenSSH_10.3')
    assert.throws(() => tryDecodeSshBanner(preBanner, 'server'), /Invalid client SSH/)
    assert.throws(() => tryDecodeSshBanner(Buffer.alloc(1050, 0x41), 'client'), /too long/)

    const disc = decodeDisconnect(encodeDisconnect(11, 'bye'))
    assert.equal(disc.reason, 11)
    assert.equal(disc.description, 'bye')
    assert.equal(decodeDisconnect(Buffer.from([1, 0, 0, 0, 11])).description, '')
    assert.throws(() => tryDecodeSshBanner(Buffer.from(`SSH-2.0-${'X'.repeat(255)}\r\n`), 'client'), /exceeds 255/)

    // Partial frames, Uint8Array input, and invalid padding branches
    assert.equal(tryDecodeSshPacket(Buffer.alloc(2)), null)
    const plainFrame = encodeSshPacket(new Uint8Array([21]))
    assert.equal(tryDecodeSshPacket(plainFrame.subarray(0, 6)), null)
    const badPadPlain = Buffer.from(plainFrame)
    badPadPlain[4] = 1
    assert.throws(() => tryDecodeSshPacket(badPadPlain), /padding/)

    // AES-256-GCM round-trip, partial frame, & tag tamper rejection
    const key = Buffer.alloc(32, 0x42)
    const ivEnc = Buffer.alloc(12, 0x07)
    const ivDec = Buffer.from(ivEnc)
    const frame = encodeSshPacket(Buffer.from([50, 1, 2, 3]), key, ivEnc)
    assert.equal(tryDecodeSshPacket(frame.subarray(0, 10), key, Buffer.from(ivDec)), null)

    const em = new PrivateEmitter()
    em.on('x', () => {}).removeAllListeners('x').removeAllListeners()

    // SshConnection, SshClient & SftpClient guard branches
    const idleClient = new SshClient({ username: 'ivo' })
    await assert.rejects(() => idleClient.rekey(), /not connected/)
    await assert.rejects(() => idleClient.exec('id'), /not connected/)
    await assert.rejects(() => idleClient.openSftp(), /not connected/)
    await idleClient.close()
    await idleClient.close()

    const mockT = new PrivateEmitter()
    mockT.role = 'client'
    mockT.sendPacket = () => {}
    const conn = new SshConnection(mockT)
    const openP = conn.openSession()
    conn.handlePacket(new SshWireWriter().writeByte(91).writeUint32(0).writeUint32(7).writeUint32(65536).writeUint32(32768).toBuffer())
    const openedCh = await openP
    await conn.sendData(openedCh.localId, '')
    conn.handlePacket(new SshWireWriter().writeByte(95).writeUint32(0).writeUint32(1).writeString(Buffer.alloc(66000)).toBuffer())
    conn.handlePacket(new SshWireWriter().writeByte(93).writeUint32(0).writeUint32(1024).toBuffer())
    conn.sendEof(openedCh.localId)
    conn.sendEof(openedCh.localId)
    conn.closeChannel(openedCh.localId)
    conn.closeChannel(openedCh.localId)
    await assert.rejects(() => conn.requestChannel(99, 'exec'), /Invalid SSH channel/)
    await conn.sendData(99, 'noop')
    conn.sendEof(99)
    conn.closeChannel(99)
    for (const t of [91, 92, 93, 94, 95, 96, 97, 98, 99]) {
      conn.handlePacket(new SshWireWriter().writeByte(t).writeUint32(99).writeUint32(0).writeString('').writeUint32(0).toBuffer())
    }

    const fakeCh = { localId: 0, hooks: {} }
    const sftpC = new SftpClient({ sendData: () => Promise.resolve(), sendEof: () => {}, closeChannel: () => {} }, fakeCh)
    const initP = sftpC.init()
    fakeCh.hooks.onData(Buffer.from([0, 0]))
    fakeCh.hooks.onData(Buffer.from([0, 5, 2, 0, 0, 0, 3]))
    await initP
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 5, 101, 0, 0, 9, 9]))
    const statBadP = sftpC.stat('.')
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 5, 102, 0, 0, 0, 1]))
    await assert.rejects(() => statBadP, /Expected SSH_FXP_ATTRS/)
    const dirBadP = sftpC.readdir('.')
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 5, 105, 0, 0, 0, 2]))
    await assert.rejects(() => dirBadP, /Expected SSH_FXP_HANDLE/)
    const rpBadP = sftpC.realpath('.')
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 5, 102, 0, 0, 0, 3]))
    await assert.rejects(() => rpBadP, /Expected SSH_FXP_NAME/)
    const shortErrP = sftpC.rmdir('x')
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 9, 101, 0, 0, 0, 4, 0, 0, 0, 4]))
    await assert.rejects(() => shortErrP, /SFTP error/)
    fakeCh.hooks.onData(Buffer.from([0, 0, 0, 0]))
    await assert.rejects(() => sftpC.stat('.'), /closed/)

    const tinySftpSrv = new SftpServer({ sftpRoot: '.', send: () => {} })
    tinySftpSrv.feed(Buffer.from([0, 0, 0, 1, 99]))
    await tinySftpSrv.close()
    tinySftpSrv.feed(Buffer.from([0, 0, 0, 1, 99]))
    const tampered = Buffer.from(frame)
    tampered[tampered.length - 1] ^= 0xff
    assert.throws(() => tryDecodeSshPacket(tampered, key, Buffer.from(ivDec)))
    const ok = tryDecodeSshPacket(frame, key, ivDec)
    assert.deepEqual([...ok.payload], [50, 1, 2, 3])
  })

  it('handshakes SshTransport over duplex streams and handles IGNORE/DEBUG/DISCONNECT', async () => {
    assert.throws(() => new SshTransport(new PassThrough(), { role: 'invalid' }), TypeError)
    const c2s = new PassThrough()
    const s2c = new PassThrough()
    const clientSide = {
      on: (ev, fn) => s2c.on(ev, fn),
      once: (ev, fn) => s2c.once(ev, fn),
      write: (d) => queueMicrotask(() => c2s.write(d)),
      end: () => queueMicrotask(() => c2s.end()),
      destroy: () => { c2s.destroy(); s2c.destroy() }
    }
    const serverSide = {
      on: (ev, fn) => c2s.on(ev, fn),
      once: (ev, fn) => c2s.once(ev, fn),
      write: (d) => queueMicrotask(() => s2c.write(d)),
      end: () => queueMicrotask(() => s2c.end()),
      destroy: () => { s2c.destroy(); c2s.destroy() }
    }
    const hostKey = generateEd25519HostKey('duplex')
    const clientT = new SshTransport(clientSide, { role: 'client' })
    const serverT = new SshTransport(serverSide, { role: 'server', hostKey: hostKey.privateKeyOpenSsh })
    await Promise.all([clientT.handshake(), serverT.handshake()])

    clientT.sendPacket(Buffer.from([SSH_MSG_IGNORE, 0, 0, 0, 0]))
    clientT.sendPacket(Buffer.from([SSH_MSG_DEBUG, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
    clientT.sendPacket(Buffer.from([SSH_MSG_UNIMPLEMENTED, 0, 0, 0, 1]))

    const disconnected = Promise.withResolvers()
    serverT.on('disconnect', (info) => disconnected.resolve(info))
    serverT.on('error', () => {})
    clientT.sendDisconnect(11, 'done')
    const info = await disconnected.promise
    assert.equal(info.reason, 11)
    assert.equal(info.description, 'done')
  })
})
