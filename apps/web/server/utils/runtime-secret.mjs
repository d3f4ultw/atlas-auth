import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from 'node:fs'

const MAX_SECRET_FILE_BYTES = 64 * 1024
const SECRET_NAMES = new Set([
  'NUXT_SECRET',
  'NUXT_WEB_DB_URL',
  'WEB_DATABASE_URL',
])

export class RuntimeSecretError extends Error {
  constructor(name) {
    super(`Invalid runtime secret configuration for ${name}`)
    this.name = 'RuntimeSecretError'
  }
}

function invalidSecret(name) {
  return new RuntimeSecretError(name)
}

function effectiveEnvironment(env) {
  const selectors = [env.APP_ENV, env.NUXT_APP_ENV, env.NODE_ENV]
    .filter(value => value !== undefined)

  if (selectors.some(value => value !== 'development')) {
    return 'non-development'
  }

  return selectors.length > 0 ? 'development' : 'unknown'
}

function validateFileMetadata(name, metadata) {
  if (!metadata.isFile()) {
    throw invalidSecret(name)
  }

  if (
    typeof process.getuid !== 'function'
    || metadata.uid !== BigInt(process.getuid())
  ) {
    throw invalidSecret(name)
  }

  const mode = Number(metadata.mode & 0o7777n)
  if (mode !== 0o400 && mode !== 0o600) {
    throw invalidSecret(name)
  }
}

function readSecretFile(name, path) {
  let descriptor

  try {
    if (typeof constants.O_NOFOLLOW !== 'number') {
      throw invalidSecret(name)
    }

    const before = lstatSync(path, { bigint: true })
    validateFileMetadata(name, before)

    descriptor = openSync(
      path,
      constants.O_RDONLY
        | constants.O_CLOEXEC
        | constants.O_NOFOLLOW
        | constants.O_NONBLOCK,
    )
    const opened = fstatSync(descriptor, { bigint: true })
    validateFileMetadata(name, opened)

    const after = lstatSync(path, { bigint: true })
    validateFileMetadata(name, after)
    if (
      before.dev !== opened.dev
      || before.ino !== opened.ino
      || opened.dev !== after.dev
      || opened.ino !== after.ino
    ) {
      throw invalidSecret(name)
    }

    if (opened.size > BigInt(MAX_SECRET_FILE_BYTES)) {
      throw invalidSecret(name)
    }

    const buffer = Buffer.alloc(MAX_SECRET_FILE_BYTES + 1)
    let totalBytes = 0
    while (totalBytes < buffer.length) {
      const bytesRead = readSync(
        descriptor,
        buffer,
        totalBytes,
        buffer.length - totalBytes,
        null,
      )
      if (bytesRead === 0) {
        break
      }
      totalBytes += bytesRead
    }
    if (totalBytes > MAX_SECRET_FILE_BYTES) {
      throw invalidSecret(name)
    }

    let value = new TextDecoder('utf-8', { fatal: true })
      .decode(buffer.subarray(0, totalBytes))
    if (value.endsWith('\r\n')) {
      value = value.slice(0, -2)
    } else if (value.endsWith('\n')) {
      value = value.slice(0, -1)
    }

    if (!value || /[\0\r\n]/u.test(value)) {
      throw invalidSecret(name)
    }

    return value
  } catch (error) {
    if (error instanceof RuntimeSecretError) {
      throw error
    }
    throw invalidSecret(name)
  } finally {
    if (descriptor !== undefined) {
      closeSync(descriptor)
    }
  }
}

/**
 * Resolves one server secret from a private file mount or a development-only
 * environment value without mutating process.env
 */
export function readRuntimeSecret(name, { env = process.env, required = false } = {}) {
  if (!SECRET_NAMES.has(name)) {
    const safeName = typeof name === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/u.test(name)
      ? name
      : 'unknown'
    throw invalidSecret(safeName)
  }

  const direct = env[name]
  const filePath = env[`${name}_FILE`]

  if (direct !== undefined && filePath !== undefined) {
    throw invalidSecret(name)
  }

  if (filePath !== undefined) {
    return readSecretFile(name, filePath)
  }

  if (direct !== undefined) {
    if (effectiveEnvironment(env) !== 'development' || /[\0\r\n]/u.test(direct)) {
      throw invalidSecret(name)
    }
    if (Buffer.byteLength(direct, 'utf8') > MAX_SECRET_FILE_BYTES) {
      throw invalidSecret(name)
    }
    if (direct.length > 0) {
      return direct
    }
  }

  if (required) {
    throw invalidSecret(name)
  }
  return undefined
}
