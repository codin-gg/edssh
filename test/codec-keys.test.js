import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  generateEd25519HostKey,
  parseAuthorizedKey,
  parseOpenSshPrivateKey,
  SshWireReader,
  SshWireWriter
} from '../index.js'

describe('edssh: SSH Binary Wire Primitives & OpenSSH Ed25519 Keys', () => {
  it('encodes and decodes mpint (two’s complement sign-bit padding), string, uint32, uint64, and name-list', () => {
    const w = new SshWireWriter()
    w.writeByte(0x14)
    w.writeUint32(0xdeadbeef)
    w.writeUint64(0x0102030405060708n)
    w.writeString('curve25519-sha256')
    w.writeNameList(['ssh-ed25519', 'aes256-gcm@openssh.com'])
    w.writeMpint(0n)
    w.writeMpint(0x80n) // MSB set -> requires leading 0x00 byte [0x00, 0x80]
    w.writeMpint(0x09a378f9b2e332a7n)

    const buf = w.toBuffer()
    const r = new SshWireReader(buf)
    assert.equal(r.readByte(), 0x14)
    assert.equal(r.readUint32(), 0xdeadbeef)
    assert.equal(r.readUint64(), 0x0102030405060708n)
    assert.equal(r.readString('utf8'), 'curve25519-sha256')
    assert.deepEqual(r.readNameList(), ['ssh-ed25519', 'aes256-gcm@openssh.com'])
    assert.equal(r.readMpint(), 0n)
    assert.equal(r.readMpint(), 0x80n)
    assert.equal(r.readMpint(), 0x09a378f9b2e332a7n)
  })

  it('generates and round-trips OpenSSH ssh-ed25519 authorized_keys & openssh-key-v1 PEM formats', () => {
    const kp = generateEd25519HostKey('ivo@codin.gg')
    assert.ok(kp.authorizedKey.startsWith('ssh-ed25519 '))
    assert.ok(kp.privateKeyOpenSsh.includes('-----BEGIN OPENSSH PRIVATE KEY-----'))

    const pub = parseAuthorizedKey(kp.authorizedKey)
    assert.equal(pub.algorithm, 'ssh-ed25519')
    assert.equal(pub.rawPublicKey.length, 32)
    assert.equal(pub.comment, 'ivo@codin.gg')

    const priv = parseOpenSshPrivateKey(kp.privateKeyOpenSsh)
    assert.equal(priv.algorithm, 'ssh-ed25519')
    assert.deepEqual(priv.rawPublicKey, pub.rawPublicKey)
  })
})
