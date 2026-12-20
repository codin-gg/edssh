export const SSH_BANNER = 'SSH-2.0-edssh_1.0'

// Algorithm & extension constants
export const KEX_CURVE25519_SHA256 = 'curve25519-sha256'
export const EXT_INFO_C = 'ext-info-c'
export const EXT_INFO_S = 'ext-info-s'
export const KEX_STRICT_C = 'kex-strict-c-v00@openssh.com'
export const KEX_STRICT_S = 'kex-strict-s-v00@openssh.com'
export const HOSTKEY_ED25519 = 'ssh-ed25519'
export const CIPHER_AES256_GCM = 'aes256-gcm@openssh.com'
export const MAC_HMAC_SHA2_256 = 'hmac-sha2-256'
export const COMPRESSION_NONE = 'none'

// Transport Layer Messages (RFC 4253 / RFC 8308 / RFC 8731)
export const SSH_MSG_DISCONNECT = 1
export const SSH_MSG_IGNORE = 2
export const SSH_MSG_UNIMPLEMENTED = 3
export const SSH_MSG_DEBUG = 4
export const SSH_MSG_SERVICE_REQUEST = 5
export const SSH_MSG_SERVICE_ACCEPT = 6
export const SSH_MSG_EXT_INFO = 7
export const SSH_MSG_KEXINIT = 20
export const SSH_MSG_NEWKEYS = 21
export const SSH_MSG_KEX_ECDH_INIT = 30
export const SSH_MSG_KEX_ECDH_REPLY = 31

// Disconnect Reason Codes (RFC 4253 Section 11.1)
export const SSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT = 1
export const SSH_DISCONNECT_PROTOCOL_ERROR = 2
export const SSH_DISCONNECT_KEY_EXCHANGE_FAILED = 3
export const SSH_DISCONNECT_MAC_ERROR = 5
export const SSH_DISCONNECT_SERVICE_NOT_AVAILABLE = 7
export const SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED = 8
export const SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE = 9
export const SSH_DISCONNECT_CONNECTION_LOST = 10
export const SSH_DISCONNECT_BY_APPLICATION = 11
export const SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE = 14

// User Authentication Layer Messages (RFC 4252)
export const SSH_MSG_USERAUTH_REQUEST = 50
export const SSH_MSG_USERAUTH_FAILURE = 51
export const SSH_MSG_USERAUTH_SUCCESS = 52
export const SSH_MSG_USERAUTH_BANNER = 53
export const SSH_MSG_USERAUTH_PK_OK = 60

// Connection Protocol Messages (RFC 4254)
export const SSH_MSG_GLOBAL_REQUEST = 80
export const SSH_MSG_REQUEST_SUCCESS = 81
export const SSH_MSG_REQUEST_FAILURE = 82
export const SSH_MSG_CHANNEL_OPEN = 90
export const SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91
export const SSH_MSG_CHANNEL_OPEN_FAILURE = 92
export const SSH_MSG_CHANNEL_WINDOW_ADJUST = 93
export const SSH_MSG_CHANNEL_DATA = 94
export const SSH_MSG_CHANNEL_EXTENDED_DATA = 95
export const SSH_MSG_CHANNEL_EOF = 96
export const SSH_MSG_CHANNEL_CLOSE = 97
export const SSH_MSG_CHANNEL_REQUEST = 98
export const SSH_MSG_CHANNEL_SUCCESS = 99
export const SSH_MSG_CHANNEL_FAILURE = 100

// Channel Open Failure Reason Codes & Extended Data Types
export const SSH_OPEN_ADMINISTRATIVELY_PROHIBITED = 1
export const SSH_OPEN_CONNECT_FAILED = 2
export const SSH_OPEN_UNKNOWN_CHANNEL_TYPE = 3
export const SSH_OPEN_RESOURCE_SHORTAGE = 4
export const SSH_EXTENDED_DATA_STDERR = 1

// SFTP v3 Protocol Constants (draft-ietf-secsh-filexfer-02)
export const SFTP_VERSION = 3

export const SSH_FXP_INIT = 1
export const SSH_FXP_VERSION = 2
export const SSH_FXP_OPEN = 3
export const SSH_FXP_CLOSE = 4
export const SSH_FXP_READ = 5
export const SSH_FXP_WRITE = 6
export const SSH_FXP_LSTAT = 7
export const SSH_FXP_FSTAT = 8
export const SSH_FXP_SETSTAT = 9
export const SSH_FXP_FSETSTAT = 10
export const SSH_FXP_OPENDIR = 11
export const SSH_FXP_READDIR = 12
export const SSH_FXP_REMOVE = 13
export const SSH_FXP_MKDIR = 14
export const SSH_FXP_RMDIR = 15
export const SSH_FXP_REALPATH = 16
export const SSH_FXP_STAT = 17
export const SSH_FXP_RENAME = 18
export const SSH_FXP_READLINK = 19
export const SSH_FXP_SYMLINK = 20
export const SSH_FXP_STATUS = 101
export const SSH_FXP_HANDLE = 102
export const SSH_FXP_DATA = 103
export const SSH_FXP_NAME = 104
export const SSH_FXP_ATTRS = 105
export const SSH_FXP_EXTENDED = 200
export const SSH_FXP_EXTENDED_REPLY = 201

// SFTP v3 Status / Error Codes
export const SSH_FX_OK = 0
export const SSH_FX_EOF = 1
export const SSH_FX_NO_SUCH_FILE = 2
export const SSH_FX_PERMISSION_DENIED = 3
export const SSH_FX_FAILURE = 4
export const SSH_FX_BAD_MESSAGE = 5
export const SSH_FX_NO_CONNECTION = 6
export const SSH_FX_CONNECTION_LOST = 7
export const SSH_FX_OP_UNSUPPORTED = 8

// SFTP v3 Open Flags (pflags)
export const SSH_FXF_READ = 0x00000001
export const SSH_FXF_WRITE = 0x00000002
export const SSH_FXF_APPEND = 0x00000004
export const SSH_FXF_CREAT = 0x00000008
export const SSH_FXF_TRUNC = 0x00000010
export const SSH_FXF_EXCL = 0x00000020

// SFTP v3 File Attribute Flags
export const SSH_FILEXFER_ATTR_SIZE = 0x00000001
export const SSH_FILEXFER_ATTR_UIDGID = 0x00000002
export const SSH_FILEXFER_ATTR_PERMISSIONS = 0x00000004
export const SSH_FILEXFER_ATTR_ACMODTIME = 0x00000008
export const SSH_FILEXFER_ATTR_EXTENDED = 0x80000000
