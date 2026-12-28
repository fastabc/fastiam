// Opt-in headless Chromium probe for browser transport using native FastIAM
// endpoints and FastUI's actual adapters. It never contacts a real deployment.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '../../../..')
const fastui = resolve(process.env.FASTUI_DIR || join(root, '..', 'fastui'))
assert(process.env.FASTUI_PLAYWRIGHT, 'Set FASTUI_PLAYWRIGHT to the installed Playwright package entrypoint')
const { chromium } = await import(pathToFileURL(resolve(process.env.FASTUI_PLAYWRIGHT)).href)
const scratch = mkdtempSync(join(tmpdir(), 'fastiam-fastui-'))
const fixture = join(scratch, process.platform === 'win32' ? 'fixture.exe' : 'fixture')
const entry = join(scratch, 'probe.js')
const bundle = join(scratch, 'bundle.js')
let host, browser, hostExit

try {
  // No dependency install or output inside the FastUI checkout.
  const fragments = readFileSync(join(here, 'probe.js'), 'utf8')
  const absoluteImports = fragments.replaceAll('@FASTUI@', fastui.replaceAll('\\', '/'))
  writeFileSync(entry, absoluteImports)
  execFileSync(process.env.BUN || 'bun', ['build', '--target=browser', '--outfile=' + bundle, entry], { cwd: scratch, stdio: 'inherit' })
  execFileSync(process.env.GO || 'go', ['build', '-o', fixture, './httpapi/admin/testdata/fastui'], {
    cwd: root, env: { ...process.env, GOWORK: 'off', GOPROXY: 'off' }, stdio: 'inherit',
  })
  host = spawn(fixture, [bundle], { stdio: ['pipe', 'pipe', 'inherit'], cwd: scratch })
  hostExit = new Promise(resolve => host.once('close', resolve))
  const lines = createInterface({ input: host.stdout })
  const { main, secondary, spki } = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Local fixture startup timed out')), 15000)
    const failed = () => { clearTimeout(timer); reject(new Error('Local fixture failed to start')) }
    host.once('error', failed)
    host.once('exit', failed)
    lines.once('line', line => {
      clearTimeout(timer)
      try { resolve(JSON.parse(line)) } catch (err) { reject(err) }
    })
  })
  lines.close()
  for (const origin of [main, secondary]) {
    const u = new URL(origin)
    assert.equal(u.protocol, 'https:')
    assert.equal(u.hostname, '127.0.0.1')
    assert(u.port && u.pathname === '/')
  }
  assert.notEqual(main, secondary)
  browser = await chromium.launch({
    ...(process.env.FASTUI_CHROME ? { executablePath: process.env.FASTUI_CHROME } : {}),
    // Scope the self-signed test certificate exception to the fixture SPKI; do
    // not disable HTTPS validation generally or alter the system trust store.
    args: ['--ignore-certificate-errors-spki-list=' + spki],
  })
  const context = await browser.newContext()
  let externalRequests = 0
  await context.route('**/*', route => {
    if ([main, secondary].includes(new URL(route.request().url()).origin)) return route.continue()
    externalRequests++
    return route.abort()
  })
  const page = await context.newPage()
  page.setDefaultTimeout(15000)
  await page.goto(main)
  await page.waitForFunction(() => !!window.probe)
  assert.equal(await page.evaluate(() => window.probe.unauthenticated()), 401)

  const loginResponse = page.waitForResponse(r => r.url() === main + '/auth/login' && r.request().method() === 'POST')
  const login = await page.evaluate(() => window.probe.login())
  const loginHTTP = await loginResponse
  assert.equal(loginHTTP.status(), 200)
  assert.equal('token' in await loginHTTP.json(), false)
  assert.equal(login.account.email, 'fixture-admin@example.test')
  assert(login.account.id && !login.hasToken)
  const sessionCookies = (await context.cookies(main)).filter(c => c.name.startsWith('__Host-'))
  assert.equal(sessionCookies.length, 1)
  const sessionCookie = sessionCookies[0]
  assert(sessionCookie.secure && sessionCookie.httpOnly && sessionCookie.path === '/' && sessionCookie.domain === '127.0.0.1')
  assert.equal(sessionCookie.sameSite, 'Lax')
  assert.equal(await page.evaluate(() => document.cookie.includes('__Host-')), false)

  const accounts = await page.evaluate(() => window.probe.list())
  assert.equal(accounts.total, 1)
  assert(accounts.items.some(u => u.id === login.account.id))
  const createResponse = page.waitForResponse(r => r.url() === main + '/api/v1/iam/accounts' && r.request().method() === 'POST')
  const created = await page.evaluate(() => window.probe.create())
  const createHTTP = await createResponse
  assert.equal(createHTTP.status(), 201)
  const headers = await createHTTP.request().allHeaders()
  assert.equal(!!headers.authorization, false)
  assert(!!headers.cookie?.includes(sessionCookie.name + '='))
  assert.equal(created.display_name, 'Fixture 用户')
  const readback = await page.evaluate(() => window.probe.list())
  assert.equal(readback.total, 2)
  assert(readback.items.some(u => u.id === created.id))
  assert.equal(await page.evaluate(() => window.probe.wrongRealm()), 403)
  const profile = await page.evaluate(() => window.probe.profile())
  assert.equal(profile.display_name, 'Fixture 管理员')
  assert.equal((await page.evaluate(() => window.probe.me())).display_name, 'Fixture 管理员')
  assert((await page.evaluate(() => window.probe.audit())).items.some(a => a.action === 'iam.createAccount'))

  // Same-site but a distinct origin: the real browser sends the secure cookie,
  // and the native server must deny the write before inspecting its body.
  const other = await context.newPage()
  await other.goto(secondary)
  const crossResponse = other.waitForResponse(r => r.url() === main + '/api/v1/iam/accounts' && r.request().method() === 'POST')
  await other.evaluate(async main => {
    const res = await fetch(main + '/api/v1/iam/accounts', {
      method: 'POST', mode: 'no-cors', credentials: 'include',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({ email: 'fixture-secondary@example.test', display_name: 'Secondary fixture' }),
    })
    return res.type
  }, main)
  const cross = await crossResponse
  assert.equal(cross.status(), 403)
  const crossHeaders = await cross.request().allHeaders()
  assert.equal(crossHeaders.origin, secondary)
  assert(!!crossHeaders.cookie?.includes(sessionCookie.name + '='))
  // Some Chromium/Playwright combinations omit Fetch Metadata from request
  // introspection. Origin and the cookie are required even in that case.
  if (crossHeaders['sec-fetch-site']) assert.equal(crossHeaders['sec-fetch-site'], 'same-site')
  assert.equal((await page.evaluate(() => window.probe.list())).total, 2)
  await other.close()

  const logoutResponse = page.waitForResponse(r => r.url() === main + '/auth/logout' && r.request().method() === 'POST')
  await page.evaluate(() => window.probe.logout())
  assert.equal((await logoutResponse).status(), 204)
  assert.equal((await context.cookies(main)).filter(c => c.name === sessionCookie.name).length, 0)
  assert.equal(await page.evaluate(() => window.probe.unauthenticated()), 401)
  assert.equal(externalRequests, 0)
  console.log('PASS: Chromium + native HTTPS; FastUIClient/createIAMAPI/auth adapter; cookie-only login, list/create/readback, realm isolation, profile/audit, cross-origin cookie-write rejection, logout')
} finally {
  await browser?.close()
  if (host) {
    host.stdin.end()
    const closed = await Promise.race([hostExit.then(() => true), new Promise(resolve => setTimeout(() => resolve(false), 3000))])
    if (!closed) {
      host.kill()
      await hostExit
    }
  }
  rmSync(scratch, { recursive: true, force: true })
}
