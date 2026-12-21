import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { request } from 'node:https'
import { checkServerIdentity } from 'node:tls'

const serviceName = 'api'
const readinessPath = '/api/health/db'
const fingerprintPattern = /^[a-f0-9]{64}$/u

export async function probeApiReadiness({ ca, expectedFingerprint, port = 3000, lookup }) {
  if (!ca?.length || (expectedFingerprint && !fingerprintPattern.test(expectedFingerprint))) {
    throw new Error('API readiness probe configuration is invalid')
  }

  const body = await new Promise((resolve, reject) => {
    const req = request({
      hostname: serviceName,
      servername: serviceName,
      port,
      path: readinessPath,
      method: 'GET',
      agent: false,
      ca,
      lookup,
      rejectUnauthorized: true,
      checkServerIdentity(hostname, certificate) {
        return checkServerIdentity(hostname, { ...certificate, subject: {} })
      },
      signal: AbortSignal.timeout(5000),
    }, (response) => {
      response.on('error', reject)
      if (response.statusCode !== 200 || response.headers.location) {
        response.destroy()
        reject(new Error('API readiness response was rejected'))
        return
      }

      let bytes = 0
      const chunks = []
      response.on('data', (chunk) => {
        bytes += chunk.length
        if (bytes > 8192) {
          response.destroy(new Error('API readiness response exceeded its size limit'))
          return
        }
        chunks.push(chunk)
      })
      response.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })
    req.on('error', reject)
    req.end()
  })

  const result = JSON.parse(body)
  const fingerprint = result?.build?.source_fingerprint
  if (result?.status !== 'ok' || result?.service !== serviceName || result?.database !== 'connected'
    || typeof fingerprint !== 'string' || !fingerprintPattern.test(fingerprint)
    || (expectedFingerprint && fingerprint !== expectedFingerprint)) {
    throw new Error('API readiness response or source fingerprint did not match')
  }
  return fingerprint
}

if (process.argv[1] === '-') {
  try {
    const ca = await readFile(process.env.NUXT_AUTH_SERVER_CA_FILE)
    if (process.env.API_PROBE_WEB_CONFIG === 'true') {
      const candidateCaHash = process.env.API_PROBE_CANDIDATE_CA_SHA256
      if (process.env.APP_ENV !== 'production'
        || (process.env.NUXT_APP_ENV !== undefined && process.env.NUXT_APP_ENV !== 'production')
        || process.env.NUXT_AUTH_SERVER_BASE_URL !== 'https://api:3000'
        || Object.hasOwn(process.env, 'NUXT_AUTHSERVER_BASE_URL')
        || !fingerprintPattern.test(candidateCaHash ?? '')
        || createHash('sha256').update(ca).digest('hex') !== candidateCaHash) {
        throw new Error('Running Web private API configuration differs from the candidate')
      }
    }
    const fingerprint = await probeApiReadiness({
      ca,
      expectedFingerprint: process.env.EXPECTED_API_SOURCE_FINGERPRINT,
    })
    process.stdout.write(fingerprint)
  } catch {
    console.error('Private API TLS readiness or source fingerprint validation failed')
    process.exitCode = 1
  }
}
