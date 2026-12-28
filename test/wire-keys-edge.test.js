import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PassThrough } from 'node:stream'
import {
  SshWireReader,
  SshWireWriter,
  SshTransport,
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
  deriveKey,
  deriveX25519SharedSecretMpint,
  generateX25519KeyPair,
  parseAndValidateKexInit
} from '../lib/kex.js'
import {
  decodeDisconnect,
  encodeDisconnect,
  encodeSshPacket,
  tryDecodeSshBanner,
  tryDecodeSshPacket
} from '../lib/packet-codec.js'
import { createEd25519PrivateKeyObject, createEd25519PublicKeyObject } from '../lib/keys.js'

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

  it('covers KEX multi-block key expansion, banner rules, and AES-256-GCM tamper detection', () => {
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
    assert.ok(buildKexInitPayload('client').length > 32)

    // Client skips pre-banner lines; server rejects non-SSH banner
    const preBanner = Buffer.from('Welcome notice\r\nSSH-2.0-OpenSSH_10.3\r\n')
    assert.equal(tryDecodeSshBanner(preBanner, 'client').version, 'SSH-2.0-OpenSSH_10.3')
    assert.throws(() => tryDecodeSshBanner(preBanner, 'server'), /Invalid client SSH/)
    assert.throws(() => tryDecodeSshBanner(Buffer.alloc(1050, 0x41), 'client'), /too long/)

    const disc = decodeDisconnect(encodeDisconnect(11, 'bye'))
    assert.equal(disc.reason, 11)
    assert.equal(disc.description, 'bye')

    // AES-256-GCM round-trip & tag tamper rejection
    const key = Buffer.alloc(32, 0x42)
    const ivEnc = Buffer.alloc(12, 0x07)
    const ivDec = Buffer.from(ivEnc)
    const frame = encodeSshPacket(Buffer.from([50, 1, 2, 3]), key, ivEnc)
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
