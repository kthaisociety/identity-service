// Optional smoke check for the documentation viewer. Run with the preview server up.
import assert from 'node:assert/strict'
import { access } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { pages } from './catalog.mjs'
const { chromium } = createRequire(new URL('./.local/check.cjs', import.meta.url))('playwright-core')
const browser = await chromium.launch({ channel: 'chrome' })
try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 900 } })
  const errors = []
  page.on('pageerror', err => errors.push(err.message))
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()) })
  page.setDefaultTimeout(4000)
  await page.goto('http://127.0.0.1:18046/')
  await page.waitForSelector('#guide')
  assert.equal(await page.locator('#guide li').count(), 3)
  await page.click('#guide summary >> nth=1')
  await page.click('#guide a[href="#refresh"]')
  await page.waitForSelector('#source[href="refresh.md"]')
  await page.click('main header a')
  await page.click('#guide header a')
  for (const { id, files } of pages) {
    for (const file of files) await access(new URL('../../' + file, import.meta.url))
    await page.click('nav a[href="#' + id + '"]')
    await page.waitForSelector('#source[href="' + id + '.md"]')
    if (id === 'history') {
      assert.ok(await page.locator('article').count() >= 19)
      for (const href of await page.locator('article a[href^="#"]').evaluateAll(links => links.map(a => a.hash))) {
        assert.ok(href.startsWith('#history/') || pages.some(p => '#' + p.id === href), href)
      }
    } else {
      await page.waitForSelector('#graph svg')
      assert.ok(await page.locator('article p').first().innerText())
      await page.click('#fit')
      await page.click('#plus')
    }
    assert.deepEqual(errors, [], id + ': ' + errors.join(', '))
  }
  await page.click('nav a[href="#map"]')
  await page.click('#compare')
  await page.waitForSelector('[id*="-Onboarding-"]')
  for (const node of await page.locator('.node').all()) {
    await node.click()
    assert.ok(await page.innerText('article p'))
    assert.equal(await node.getAttribute('aria-pressed'), 'true')
  }
  await page.click('#compare')
  await page.waitForSelector('[id*="-Onboarding-"]', { state: 'detached' })
  await page.fill('#search', 'IT-92 · 18')
  await page.click('nav a.result')
  await page.click('article.selected a[href="#import"]')
  await page.waitForSelector('#source[href="import.md"]')
  await page.setViewportSize({ width: 390, height: 844 })
  await page.click('#mobile')
  await page.click('nav a[href="#login"]')
  await page.waitForSelector('#source[href="login.md"]')
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  assert.deepEqual(errors, [])
  console.log('Verified ' + pages.length + ' views, source paths, map, history and mobile navigation.')
} finally {
  await browser.close()
}
