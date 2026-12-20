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

  writeMpint (value) {
    let bytes
    if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
      let start = 0
      while (start < value.length && value[start] === 0) {
        start++
      }
      bytes = value.subarray(start)
    } else {
      const n = typeof value === 'bigint' ? value : BigInt(value)
      if (n < 0n) {
        throw new RangeError('Negative mpint values are not supported')
      }
      if (n === 0n) {
        return this.writeUint32(0)
      }
      let hex = n.toString(16)
      if (hex.length % 2 !== 0) {
        hex = '0' + hex
      }
      bytes = Buffer.from(hex, 'hex')
    }

    if (bytes.length === 0) {
      return this.writeUint32(0)
    }
    if ((bytes[0] & 0x80) !== 0) {
      this.writeUint32(bytes.length + 1)
      this.writeByte(0)
      return this.writeRaw(bytes)
    }
    this.writeUint32(bytes.length)
    return this.writeRaw(bytes)
  }

  toBuffer () {
    return Buffer.concat(this.#chunks)
  }
}
