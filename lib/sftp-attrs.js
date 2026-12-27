import { constants as fsConstants, lstat, readlink, realpath } from 'node:fs/promises'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import {
  SSH_FILEXFER_ATTR_ACMODTIME,
  SSH_FILEXFER_ATTR_EXTENDED,
  SSH_FILEXFER_ATTR_PERMISSIONS,
  SSH_FILEXFER_ATTR_SIZE,
  SSH_FILEXFER_ATTR_UIDGID,
  SSH_FX_BAD_MESSAGE,
  SSH_FX_FAILURE,
  SSH_FX_NO_SUCH_FILE,
  SSH_FX_PERMISSION_DENIED,
  SSH_FXF_APPEND,
  SSH_FXF_CREAT,
  SSH_FXF_EXCL,
  SSH_FXF_READ,
  SSH_FXF_TRUNC,
  SSH_FXF_WRITE
} from './constants.js'

export function createSftpError (code, message) {
  const err = new Error(message)
  err.sftpCode = code
  return err
}

export function mapErrorToSftpStatus (err) {
  if (typeof err?.sftpCode === 'number') return err.sftpCode
  if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return SSH_FX_NO_SUCH_FILE
  if (err?.code === 'EACCES' || err?.code === 'EPERM' || err?.code === 'EROFS') return SSH_FX_PERMISSION_DENIED
  return SSH_FX_FAILURE
}

export function resolveSftpPath (sftpRoot, requestedPath) {
  if (typeof requestedPath !== 'string' || requestedPath.includes('\0')) {
    throw createSftpError(SSH_FX_BAD_MESSAGE, 'Invalid SFTP path')
  }
  const root = resolve(sftpRoot)
  const rel = (requestedPath === '' || requestedPath === '.' || requestedPath === '/')
    ? '.'
    : requestedPath.replace(/^\/+/, '')
  const resolved = resolve(root, rel)
  if (resolved !== root && !resolved.startsWith(root + sep)) {
    throw createSftpError(SSH_FX_PERMISSION_DENIED, 'Path escapes jailed SFTP root')
  }
  const sub = relative(root, resolved).split(sep).filter(Boolean).join('/')
  return { resolved, virtualPath: '/' + sub }
}

export async function resolveRealSftpPath (sftpRoot, requestedPath, allowMissing = false) {
  const { resolved } = resolveSftpPath(sftpRoot, requestedPath)
  const realRoot = await realpath(sftpRoot)
  const isInside = (p) => p === realRoot || p.startsWith(realRoot + sep)
  const lexRoot = resolve(sftpRoot)
  const realParent = resolved === lexRoot ? realRoot : await realpath(dirname(resolved))
  if (!isInside(realParent)) {
    throw createSftpError(SSH_FX_PERMISSION_DENIED, 'Parent directory escapes jailed SFTP root')
  }
  const lexicalResolved = resolved === lexRoot ? realRoot : join(realParent, basename(resolved))
  try {
    const realTarget = await realpath(lexicalResolved)
    if (!isInside(realTarget)) {
      throw createSftpError(SSH_FX_PERMISSION_DENIED, 'Symlink target escapes jailed SFTP root')
    }
    const sub = relative(realRoot, realTarget).split(sep).filter(Boolean).join('/')
    return { resolved: realTarget, lexicalResolved, virtualPath: '/' + sub }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err
    const st = await lstat(lexicalResolved).catch(() => null)
    if (st) {
      const linkTarget = resolve(realParent, await readlink(lexicalResolved))
      if (!isInside(linkTarget)) {
        throw createSftpError(SSH_FX_PERMISSION_DENIED, 'Dangling symlink escapes jailed SFTP root')
      }
    }
    if (!allowMissing) throw err
    const sub = relative(realRoot, lexicalResolved).split(sep).filter(Boolean).join('/')
    return { resolved: lexicalResolved, lexicalResolved, virtualPath: '/' + sub }
  }
}

export function pflagsToNodeFlags (pflags) {
  const canRead = (pflags & SSH_FXF_READ) !== 0
  const canWrite = (pflags & SSH_FXF_WRITE) !== 0
  let flags = canRead && canWrite
    ? fsConstants.O_RDWR
    : (canWrite ? fsConstants.O_WRONLY : fsConstants.O_RDONLY)
  if ((pflags & SSH_FXF_APPEND) !== 0) flags |= fsConstants.O_APPEND
  if ((pflags & SSH_FXF_CREAT) !== 0) flags |= fsConstants.O_CREAT
  if ((pflags & SSH_FXF_TRUNC) !== 0) flags |= fsConstants.O_TRUNC
  if ((pflags & SSH_FXF_EXCL) !== 0) flags |= fsConstants.O_EXCL
  return flags
}

export function decorateAttrs (attrs) {
  const perm = attrs.permissions >>> 0
  return {
    ...attrs,
    mode: perm,
    isDirectory: () => (perm & 0o170000) === 0o040000,
    isFile: () => (perm & 0o170000) === 0o100000,
    isSymbolicLink: () => (perm & 0o170000) === 0o120000
  }
}

export function statsToSftpAttrs (st) {
  return decorateAttrs({
    flags: SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_UIDGID | SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME,
    size: Number(st.size),
    uid: st.uid >>> 0,
    gid: st.gid >>> 0,
    permissions: st.mode >>> 0,
    atime: Math.floor(st.atimeMs / 1000) >>> 0,
    mtime: Math.floor(st.mtimeMs / 1000) >>> 0
  })
}

export function writeSftpAttrs (writer, attrs = {}) {
  let flags = 0
  if (attrs.size !== undefined) flags |= SSH_FILEXFER_ATTR_SIZE
  if (attrs.uid !== undefined && attrs.gid !== undefined) flags |= SSH_FILEXFER_ATTR_UIDGID
  if (attrs.permissions !== undefined) flags |= SSH_FILEXFER_ATTR_PERMISSIONS
  if (attrs.atime !== undefined && attrs.mtime !== undefined) flags |= SSH_FILEXFER_ATTR_ACMODTIME
  writer.writeUint32(flags >>> 0)
  if ((flags & SSH_FILEXFER_ATTR_SIZE) !== 0) writer.writeUint64(BigInt(attrs.size))
  if ((flags & SSH_FILEXFER_ATTR_UIDGID) !== 0) writer.writeUint32(attrs.uid).writeUint32(attrs.gid)
  if ((flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0) writer.writeUint32(attrs.permissions)
  if ((flags & SSH_FILEXFER_ATTR_ACMODTIME) !== 0) writer.writeUint32(attrs.atime).writeUint32(attrs.mtime)
  return writer
}

export function readSftpAttrs (reader) {
  const flags = reader.readUint32()
  const size = (flags & SSH_FILEXFER_ATTR_SIZE) !== 0 ? Number(reader.readUint64()) : 0
  const uid = (flags & SSH_FILEXFER_ATTR_UIDGID) !== 0 ? reader.readUint32() : 0
  const gid = (flags & SSH_FILEXFER_ATTR_UIDGID) !== 0 ? reader.readUint32() : 0
  const permissions = (flags & SSH_FILEXFER_ATTR_PERMISSIONS) !== 0 ? reader.readUint32() : 0
  const atime = (flags & SSH_FILEXFER_ATTR_ACMODTIME) !== 0 ? reader.readUint32() : 0
  const mtime = (flags & SSH_FILEXFER_ATTR_ACMODTIME) !== 0 ? reader.readUint32() : 0
  if ((flags & SSH_FILEXFER_ATTR_EXTENDED) !== 0) {
    const count = reader.readUint32()
    for (let i = 0; i < count; i++) {
      reader.readString()
      reader.readString()
    }
  }
  return decorateAttrs({ flags, size, uid, gid, permissions, atime, mtime })
}

export function formatLongname (filename, attrs) {
  const typeChar = attrs.isDirectory() ? 'd' : (attrs.isSymbolicLink() ? 'l' : '-')
  const bits = 'rwxrwxrwx'
  let permStr = typeChar
  for (let i = 0; i < 9; i++) {
    permStr += (attrs.permissions & (1 << (8 - i))) !== 0 ? bits[i] : '-'
  }
  return `${permStr} 1 ${attrs.uid} ${attrs.gid} ${attrs.size} Jan  1 00:00 ${filename}`
}
