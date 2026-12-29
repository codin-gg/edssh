# edssh
[![ci](https://img.shields.io/github/actions/workflow/status/codin-gg/edssh/ci.yml?style=flat-square&label=ci)](https://github.com/codin-gg/edssh/actions/workflows/ci.yml)
[![cd](https://img.shields.io/github/actions/workflow/status/codin-gg/edssh/cd.yml?style=flat-square&label=cd)](https://github.com/codin-gg/edssh/actions/workflows/cd.yml)
[![dependencies](https://img.shields.io/badge/dependencies-0-blue.svg?style=flat-square&colorB=44CC11)](package.json)
[![linter](https://img.shields.io/badge/style-neostandard-brightgreen.svg?style=flat-square)](https://github.com/neostandard/neostandard)
[![coverage](https://img.shields.io/coverallsCoverage/github/codin-gg/edssh?branch=main&style=flat-square)](https://coveralls.io/github/codin-gg/edssh?branch=main)
[![node](https://img.shields.io/badge/node-24%2B-blue.svg?style=flat-square)](https://nodejs.org/docs/latest-v24.x/api)
[![version](https://img.shields.io/npm/v/edssh.svg?style=flat-square&colorB=007EC6)](https://www.npmjs.com/package/edssh)
[![license](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square&colorB=007EC6)](https://spdx.org/licenses/MIT)

Zero-dependency, modern-ciphers-only ES2026 **SSH-2.0** (`RFC 4251–4254`, `RFC 8731`, `RFC 8709`, `RFC 5647`) and **SFTP v3** client and server for Node.js (`>=24`).

```sh
npm install edssh
```

Built exclusively on Node.js built-ins (`node:crypto`, `node:net`, `node:fs/promises`, `node:path`, `node:events`, `node:stream`) with native ES2026 explicit resource management (`await using` / `[Symbol.asyncDispose]`) and `#private` class encapsulation.

## Cryptographic Suite

`edssh` implements only modern, timing-safe primitives—zero legacy 1990s ciphers or SHA-1/CBC bloat:

| Layer | Algorithm | Specification |
| --- | --- | --- |
| Key Exchange | `curve25519-sha256` + `kex-strict-*-v00@openssh.com` + `ext-info-*` | RFC 8731, RFC 8308, OpenSSH 9.6+/10.x Strict KEX |
| Host Key & User Auth | `ssh-ed25519` (`publickey` two-step `PK_OK` + optional `password`) | RFC 8709, RFC 4252 §7 |
| AEAD Encryption | `aes256-gcm@openssh.com` (4-byte unencrypted `packet_length` AAD, 12-byte IV counter, 16-byte tag) | RFC 5647 |
| Compression | `none` | RFC 4253 |
| File Transfer | `sftp` v3 (root-jailed `sftpRoot` server + multiplexed chunked client) | `draft-ietf-secsh-filexfer-02` |

## Quick Start

```js
import {
  createSshServer,
  SshClient,
  generateEd25519HostKey,
  timingSafeKeyMatch
} from 'edssh'

const hostKey = generateEd25519HostKey('server@edssh')
const userKey = generateEd25519HostKey('ivo@edssh')

await using server = createSshServer({
  hostKey: hostKey.privateKeyOpenSsh,
  sftpRoot: '/tmp/sandbox-root',
  authenticatePublicKey: ({ username, publicKey }) =>
    username === 'ivo' && timingSafeKeyMatch(publicKey, userKey.authorizedKey),
  onExec: async ({ command, stdout, stderr }) => {
    if (command === 'uname -s') {
      stdout.write('EdSSH-2026\n')
      return 0
    }
    stderr.write('unknown command\n')
    return 127
  }
})

const port = await server.listen(0, '127.0.0.1')

await using client = new SshClient({
  host: '127.0.0.1',
  port,
  username: 'ivo',
  privateKey: userKey.privateKeyOpenSsh,
  verifyHostKey: (info) => info.fingerprintSha256 === hostKey.fingerprintSha256
})
await client.connect()

// 1. Execute remote commands
const { code, stdout } = await client.exec('uname -s')
console.log(code, stdout.toString()) // 0 'EdSSH-2026\n'

// 2. Perform jailed SFTP v3 operations
await using sftp = await client.openSftp()
await sftp.mkdir('configs')
await sftp.writeFile('configs/app.json', '{"ok":true}\n')
const data = await sftp.readFile('configs/app.json')
const entries = await sftp.readdir('configs')
```

## Public API

### Key Management
- `generateEd25519HostKey(comment?)` — Generates an Ed25519 keypair in OpenSSH `authorized_keys` (`ssh-ed25519 <base64> [comment]`) and unencrypted `openssh-key-v1` PEM (`-----BEGIN OPENSSH PRIVATE KEY-----`) formats with `fingerprintSha256` (`SHA256:...`).
- `parseAuthorizedKey(line)` — Parses an `ssh-ed25519` `authorized_keys` entry.
- `parseOpenSshPrivateKey(pem)` — Parses an unencrypted `openssh-key-v1` Ed25519 private key PEM.
- `timingSafeKeyMatch(a, b)` — Constant-time Ed25519 public key comparison across strings, blobs, raw 32-byte buffers, or key objects.
- `signEd25519(data, privateKey)` / `verifyEd25519(data, signature, publicKey)` — Raw and SSH-framed Ed25519 signing and verification.

### Server & Client
- `createSshServer(options)` / `new SshServer(options)` — Options: `hostKey`, `authenticatePublicKey`, `authenticatePassword`, `onExec`, `sftpRoot`, `maxOpenHandles` (default `256`), `handshakeTimeout` (default `15_000` ms). Methods: `listen(port, host)`, `close()`, `[Symbol.asyncDispose]()`.
- `new SshClient(options)` — Options: `host`, `port`, `username`, `privateKey`, `password`, `verifyHostKey`, `handshakeTimeout` (default `15_000` ms). Methods: `connect()`, `rekey()`, `exec(command)`, `openSftp()`, `close()`, `[Symbol.asyncDispose]()`.
- `SftpClient` — Methods: `readFile(path)`, `writeFile(path, data, opts?)`, `stat(path)`, `lstat(path)`, `realpath(path)`, `readdir(path)`, `mkdir(path, attrs?)`, `rmdir(path)`, `unlink(path)`, `rename(oldPath, newPath)`, `close()`, `[Symbol.asyncDispose]()`.
- `SftpServer` — Confines all paths and symlink targets strictly inside `fs.realpath(sftpRoot)` (`SSH_FX_PERMISSION_DENIED`), enforces `maxOpenHandles`, and closes all open `FileHandle` descriptors on channel or socket teardown.

### Wire Codec
- `SshWireWriter` / `SshWireReader` — Bounds-checked RFC 4251 binary encoders and decoders (`Byte`, `Boolean`, `Uint32`, `Uint64`, `String`, `NameList`, two's-complement `Mpint`, `Raw`).

## Scripts

```sh
npm run lint      # neostandard / ESLint check
npm test          # Unit, E2E, security audit, and native /usr/bin/ssh + /usr/bin/sftp interop tests
npm run lcov      # Node.js test runner with 95%+ coverage gates and lcov.info output
node bench/run.js # Handshake latency, 32 MB AES-256-GCM SFTP throughput, and exec round-trips/sec
```

## License

MIT © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
