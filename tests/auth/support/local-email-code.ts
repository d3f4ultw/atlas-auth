import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { resolve } from 'node:path'

const execFileAsync = promisify(execFile)

export async function readLocalEmailCode(
  recipient: string,
  template: 'email_verification' | 'password_reset',
): Promise<string> {
  const helper = resolve(process.cwd(), 'scripts/read-development-email-code.mjs')
  const result = await execFileAsync(
    process.execPath,
    [helper, '--recipient', recipient, '--template', template, '--since-seconds', '300'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        AUTH_TEST_PROFILE: 'local',
        AUTH_TEST_LOCAL_EMAIL_PROVIDER: 'log',
      },
      timeout: 20000,
      maxBuffer: 4096,
      windowsHide: true,
    },
  )
  const code = result.stdout.trim()
  if (!code) throw new Error('local email helper returned no code')
  return code
}
