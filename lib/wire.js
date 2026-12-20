export class SshWireWriter {
  #chunks = []

  writeByte (value) {
    this.#chunks.push(Buffer.from([value & 0xff]))
    return this
  }

  writeBoolean (value) {
    return this.writeByte(value ? 1 : 0)
  }

  writeUint32 (value) {
    const buf = Buffer.allocUnsafe(4)
    buf.writeUInt32BE(value >>> 0, 0)
    this.#chunks.push(buf)
    return this
  }

  writeUint64 (value) {
    const buf = Buffer.allocUnsafe(8)
    buf.writeBigUInt64BE(BigInt(value), 0)
    this.#chunks.push(buf)
    return this
  }

  writeRaw (bytes) {
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)
    if (buf.length > 0) {
      this.#chunks.push(buf)
    }
    return this
  }

  writeString (value) {
    const buf = typeof value === 'string'
      ? Buffer.from(value, 'utf8')
      : (Buffer.isBuffer(value) ? value : Buffer.from(value))
    this.writeUint32(buf.length)
    return this.writeRaw(buf)
  }

  writeNameList (names) {
    return this.writeString(names.join(','))
  }

  toBuffer () {
    return Buffer.concat(this.#chunks)
  }
}
