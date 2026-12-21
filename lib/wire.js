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

export class SshWireReader {
  #buf
  #offset

  constructor (buf, offset = 0) {
    this.#buf = Buffer.isBuffer(buf)
      ? buf
      : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength)
    this.#offset = offset >>> 0
  }

  get offset () {
    return this.#offset
  }

  get remaining () {
    return this.#buf.length - this.#offset
  }

  #ensureAvailable (length) {
    if (length < 0 || this.#offset + length > this.#buf.length) {
      throw new RangeError('SSH wire buffer underflow')
    }
  }

  readByte () {
    this.#ensureAvailable(1)
    return this.#buf[this.#offset++]
  }

  readBoolean () {
    return this.readByte() !== 0
  }

  readUint32 () {
    this.#ensureAvailable(4)
    const value = this.#buf.readUInt32BE(this.#offset)
    this.#offset += 4
    return value
  }

  readUint64 () {
    this.#ensureAvailable(8)
    const value = this.#buf.readBigUInt64BE(this.#offset)
    this.#offset += 8
    return value
  }

  readRaw (length) {
    this.#ensureAvailable(length)
    const slice = this.#buf.subarray(this.#offset, this.#offset + length)
    this.#offset += length
    return slice
  }

  readRest () {
    return this.readRaw(this.remaining)
  }

  readString (encoding) {
    const length = this.readUint32()
    const bytes = this.readRaw(length)
    return encoding ? bytes.toString(encoding) : bytes
  }

  readNameList () {
    const raw = this.readString('ascii')
    return raw === '' ? [] : raw.split(',')
  }

  readMpint () {
    const bytes = this.readString()
    if (bytes.length === 0) {
      return 0n
    }
    if ((bytes[0] & 0x80) !== 0) {
      throw new RangeError('Negative mpint values are not supported')
    }
    if (bytes[0] === 0 && (bytes.length === 1 || (bytes[1] & 0x80) === 0)) {
      throw new RangeError('Non-canonical mpint leading zero byte')
    }
    return BigInt('0x' + bytes.toString('hex'))
  }
}
