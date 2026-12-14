import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify
} from 'node:crypto'
import { dirname, isAbsolute, resolve } from 'node:path'
import { readJson, readText, HaeError } from './util.mjs'

export const SIGNER_NOTE =
  'A valid signature shows that the holder of the signing key signed this pack at signing time. ' +
  'It does not establish the signer identity, prove non-repudiation, or show that source records are complete.'

function hashHex(data) {
  return createHash('sha256').update(data).digest('hex')
}

function publicKeyFingerprint(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' })
  return `sha256:${hashHex(der)}`
}

function makePublicKey(publicKey, source) {
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new HaeError(
      `Unsupported key type "${publicKey.asymmetricKeyType}"; this tool supports Ed25519 and HMAC key files`
    )
  }
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' })
  const fingerprint = publicKeyFingerprint(publicKey)
  return {
    alg: 'ed25519',
    fingerprint,
    keyId: `ed25519:${fingerprint}`,
    publicKey,
    publicKeyPem,
    source
  }
}

function makePrivateKey(privateKey, source) {
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new HaeError(
      `Unsupported key type "${privateKey.asymmetricKeyType}"; this tool supports Ed25519 and HMAC key files`
    )
  }
  const publicKey = createPublicKey(privateKey)
  return {
    ...makePublicKey(publicKey, source),
    privateKey,
    source
  }
}

/** Load an Ed25519 public or private PEM file. */
export function loadPemKey(path, { role = 'any' } = {}) {
  const text = readText(path)
  if (text.includes('PRIVATE KEY')) {
    const key = makePrivateKey(createPrivateKey(text), path)
    return role === 'verify' ? { ...key } : key
  }
  if (text.includes('PUBLIC KEY')) {
    if (role === 'sign') {
      throw new HaeError(`Key ${path} is a public key; signing requires a private key`)
    }
    return makePublicKey(createPublicKey(text), path)
  }
  throw new HaeError(`Key file ${path} is not a PEM public or private key`)
}

function resolveRelative(baseFile, value) {
  return isAbsolute(value) ? value : resolve(dirname(baseFile), value)
}

function resolveFromDirectory(baseDir, value) {
  return isAbsolute(value) ? value : resolve(baseDir, value)
}

function hmacKeyFromMaterial(secret, source) {
  if (!Buffer.isBuffer(secret) || secret.length < 16) {
    throw new HaeError(`HMAC key material in ${source} is missing or shorter than 16 bytes`)
  }
  const fingerprint = `sha256:${hashHex(secret)}`
  return {
    alg: 'hmac-sha256',
    fingerprint,
    keyId: `hmac-sha256:${fingerprint}`,
    secret,
    source
  }
}

/**
 * Load a key from a standalone file. Supported shapes:
 * - Ed25519 PKCS#8 private PEM or SPKI public PEM.
 * - JSON `{ "alg": "hmac-sha256", "key": "<base64>" }`.
 * - JSON `{ "alg": "ed25519", "private_key": "...", "public_key": "..." }` where the
 *   paths are resolved relative to the JSON file.
 * - JSON `{ "alg": "ed25519", "pem": "-----BEGIN ..." }`.
 */
export function loadKeyFile(path, { role = 'any' } = {}) {
  const raw = readText(path)
  if (raw.includes('-----BEGIN')) {
    return loadPemKey(path, { role })
  }
  const decoded = readJson(path)
  if (decoded.alg === 'hmac-sha256') {
    if (typeof decoded.key !== 'string') {
      throw new HaeError(`HMAC key file ${path} does not contain a "key" field`)
    }
    const key = hmacKeyFromMaterial(Buffer.from(decoded.key, 'base64'), path)
    if (decoded.fingerprint && decoded.fingerprint !== key.fingerprint) {
      throw new HaeError(`HMAC key fingerprint in ${path} does not match the key material`)
    }
    return key
  }
  if (decoded.alg === 'ed25519') {
    if (typeof decoded.private_key === 'string') {
      return loadPemKey(resolveRelative(path, decoded.private_key), { role })
    }
    if (typeof decoded.public_key === 'string') {
      return loadPemKey(resolveRelative(path, decoded.public_key), { role: 'verify' })
    }
    if (typeof decoded.pem === 'string') {
      if (decoded.pem.includes('PRIVATE KEY')) {
        return makePrivateKey(createPrivateKey(decoded.pem), path)
      }
      return makePublicKey(createPublicKey(decoded.pem), path)
    }
  }
  throw new HaeError(`Unsupported key file format: ${path}`)
}

function checkExpected(key, expected) {
  if (!expected) return key
  if (expected.alg && expected.alg !== key.alg) {
    throw new HaeError(`Key algorithm mismatch: expected ${expected.alg}, loaded ${key.alg}`)
  }
  if (expected.fingerprint && expected.fingerprint !== key.fingerprint) {
    throw new HaeError(
      `Key fingerprint mismatch: config expects ${expected.fingerprint}, loaded ${key.fingerprint}`
    )
  }
  return key
}

/** Load a signing key from an init config `key` block. Paths are relative to baseDir. */
export function loadSigningKeyFromConfig(keyConfig, baseDir) {
  if (!keyConfig || typeof keyConfig !== 'object') {
    throw new HaeError('No signing key configured')
  }
  let key
  if (keyConfig.alg === 'hmac-sha256') {
    if (typeof keyConfig.key_file === 'string') {
      key = loadKeyFile(resolveFromDirectory(baseDir, keyConfig.key_file), { role: 'sign' })
    } else if (typeof keyConfig.key === 'string') {
      key = hmacKeyFromMaterial(Buffer.from(keyConfig.key, 'base64'), 'config key')
    } else if (typeof keyConfig.private_key === 'string') {
      key = loadKeyFile(resolveFromDirectory(baseDir, keyConfig.private_key), { role: 'sign' })
    }
  } else if (keyConfig.alg === 'ed25519') {
    if (typeof keyConfig.key_file === 'string') {
      key = loadKeyFile(resolveFromDirectory(baseDir, keyConfig.key_file), { role: 'sign' })
    } else if (typeof keyConfig.private_key === 'string') {
      key = loadPemKey(resolveFromDirectory(baseDir, keyConfig.private_key), { role: 'sign' })
    }
  }
  if (!key) throw new HaeError('Unsupported signing key configuration')
  if (!key.privateKey && !key.secret) {
    throw new HaeError('The configured key is not a signing key')
  }
  return checkExpected(key, keyConfig)
}

/** Load a verification key from an init config `key` block. */
export function loadVerificationKeyFromConfig(keyConfig, baseDir) {
  if (!keyConfig || typeof keyConfig !== 'object') {
    throw new HaeError('No verification key configured')
  }
  let key
  if (keyConfig.alg === 'hmac-sha256') {
    if (typeof keyConfig.key_file === 'string') {
      key = loadKeyFile(resolveFromDirectory(baseDir, keyConfig.key_file), { role: 'verify' })
    } else if (typeof keyConfig.key === 'string') {
      key = hmacKeyFromMaterial(Buffer.from(keyConfig.key, 'base64'), 'config key')
    }
  } else if (keyConfig.alg === 'ed25519') {
    if (typeof keyConfig.key_file === 'string') {
      key = loadKeyFile(resolveFromDirectory(baseDir, keyConfig.key_file), { role: 'verify' })
    } else if (typeof keyConfig.public_key === 'string') {
      key = loadPemKey(resolveFromDirectory(baseDir, keyConfig.public_key), { role: 'verify' })
    } else if (typeof keyConfig.private_key === 'string') {
      key = loadPemKey(resolveFromDirectory(baseDir, keyConfig.private_key), { role: 'verify' })
    }
  }
  if (!key) throw new HaeError('Unsupported verification key configuration')
  return checkExpected(key, keyConfig)
}

export function loadPublicKeyPem(pem, source = 'embedded public key') {
  try {
    return makePublicKey(createPublicKey(pem), source)
  } catch (error) {
    if (error instanceof HaeError) throw error
    throw new HaeError(`Cannot parse ${source}: ${error.message}`)
  }
}

export function signCanonical(key, text) {
  const bytes = Buffer.from(text, 'utf8')
  if (key.alg === 'ed25519') {
    if (!key.privateKey) throw new HaeError('Ed25519 signing requires a private key')
    return cryptoSign(null, bytes, key.privateKey).toString('base64')
  }
  if (key.alg === 'hmac-sha256') {
    if (!key.secret) throw new HaeError('HMAC signing requires the shared key')
    return createHmac('sha256', key.secret).update(bytes).digest('base64')
  }
  throw new HaeError(`Unsupported signing algorithm: ${key.alg}`)
}

export function verifyCanonical(key, text, signatureBase64) {
  const bytes = Buffer.from(text, 'utf8')
  if (key.alg === 'ed25519') {
    if (!key.publicKey) throw new HaeError('Ed25519 verification requires a public key')
    return cryptoVerify(null, bytes, key.publicKey, Buffer.from(signatureBase64, 'base64'))
  }
  if (key.alg === 'hmac-sha256') {
    if (!key.secret) throw new HaeError('HMAC verification requires the shared key')
    const expected = createHmac('sha256', key.secret).update(bytes).digest()
    const actual = Buffer.from(signatureBase64, 'base64')
    if (expected.length !== actual.length) return false
    return timingSafeEqual(expected, actual)
  }
  throw new HaeError(`Unsupported signing algorithm: ${key.alg}`)
}

export function generateEd25519KeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' })
  const key = makePublicKey(publicKey, 'generated')
  return {
    alg: 'ed25519',
    privateKeyPem,
    publicKeyPem,
    fingerprint: key.fingerprint,
    keyId: key.keyId
  }
}

export function generateHmacKey() {
  const secret = randomBytes(32)
  const key = hmacKeyFromMaterial(secret, 'generated')
  return {
    alg: 'hmac-sha256',
    secretBase64: secret.toString('base64'),
    fingerprint: key.fingerprint,
    keyId: key.keyId
  }
}

export function signerMetadataForKey(key) {
  const metadata = {
    alg: key.alg,
    key_id: key.keyId,
    fingerprint: key.fingerprint,
    identity_established: false,
    note: SIGNER_NOTE
  }
  if (key.alg === 'ed25519') {
    metadata.public_key = key.publicKeyPem
  }
  return metadata
}
