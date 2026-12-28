// run.mjs resolves @FASTUI@ to the explicitly supplied FastUI checkout, then
// bundles the three real, dependency-light source entrypoints in a scratch dir.
import { FastUIClient } from '@FASTUI@/packages/sdk-core/src/http.ts'
import { createFastIAMAuthAdapter } from '@FASTUI@/packages/auth-ui/src/adapter.ts'
import { createIAMAPI } from '@FASTUI@/plugins/plugin-iam/src/api.ts'

const client = new FastUIClient({ apiBase: '/api/v1' })
const auth = createFastIAMAuthAdapter(client, '/auth', {
  cookieOnly: true, allowRegistration: false, allowPersonalTokens: false,
  allowOAuthLinking: false, profileWrite: true,
})
const admin = createIAMAPI(client, '/iam')
const expectedStatus = async (status, op) => {
  try {
    await op()
  } catch (err) {
    if (err.status === status) return status
    throw new Error('Expected HTTP ' + status + ', got ' + err.status)
  }
  throw new Error('Expected HTTP ' + status + ', got success')
}
window.probe = {
  unauthenticated: () => expectedStatus(401, () => admin.listAccounts()),
  login: async () => {
    const result = await auth.login({
      identifier: 'fixture-admin@example.test', password: 'Fixture-Only-Strong123!',
    })
    return { account: result.account, hasToken: !!result.token || !!client.getToken() }
  },
  list: () => admin.listAccounts(),
  create: () => admin.createAccount({ email: 'fixture-user@example.test', display_name: 'Fixture 用户' }),
  wrongRealm: async () => {
    client.setRealm('fixture-other')
    try {
      return await expectedStatus(403, () => admin.listAccounts())
    } finally {
      client.setRealm(undefined)
    }
  },
  profile: () => auth.updateProfile({ display_name: 'Fixture 管理员' }),
  me: () => auth.getMe(),
  audit: () => admin.listAudits(),
  logout: () => auth.logout(),
}
