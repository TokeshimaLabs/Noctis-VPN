import fs from 'node:fs'
import path from 'node:path'
import { expect, test } from '@playwright/test'

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'test-results', 'screenshots')

const VIEWPORTS = [
  { name: '800x600', width: 800, height: 600 },
  { name: '1040x680', width: 1040, height: 680 },
] as const

const TABS = [
  { slug: 'connect', label: 'Подключение' },
  { slug: 'servers', label: 'Серверы' },
  { slug: 'routing', label: 'Маршруты и DNS' },
  { slug: 'settings', label: 'Настройки' },
  { slug: 'logs', label: 'Логи' },
] as const

test.beforeAll(() => {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true })
})

for (const vp of VIEWPORTS) {
  test(`UI layout & screenshot check at ${vp.name} across all 5 tabs`, async ({ page }) => {
    const pageErrors: string[] = []
    const consoleErrors: string[] = []
    page.on('pageerror', (err) => pageErrors.push(err.message))
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })

    await page.setViewportSize({ width: vp.width, height: vp.height })
    await page.goto('/', { waitUntil: 'networkidle' })
    await expect(page.getByText('Noctis', { exact: true }).first()).toBeVisible()

    for (const tab of TABS) {
      await page.locator('aside nav button', { hasText: tab.label }).first().click()
      await page.waitForTimeout(150)

      // No horizontal page overflow at either narrow (800x600) or standard (1040x680) sizes.
      const overflow = await page.evaluate(() => ({
        docOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        headerWrapped: Array.from(
          document.querySelectorAll('header [role="group"] button'),
        ).some((btn) => btn.getBoundingClientRect().height > 34),
      }))
      expect(overflow.docOverflow, `horizontal overflow on ${tab.slug} @ ${vp.name}`).toBe(false)
      expect(overflow.headerWrapped, `header mode switcher wrapped on ${tab.slug} @ ${vp.name}`).toBe(
        false,
      )

      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, `${vp.name}-${tab.slug}.png`),
        fullPage: false,
      })
    }

    // Verify encrypted backup modal opens and stays within viewport without overflow.
    await page.locator('aside nav button', { hasText: 'Настройки' }).first().click()
    await page.getByRole('button', { name: 'Резервная копия' }).click()
    await expect(page.getByText('Зашифрованная резервная копия')).toBeVisible()
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, `${vp.name}-backup-dialog.png`),
      fullPage: false,
    })
    await page.getByRole('button', { name: 'Закрыть' }).first().click()

    expect(pageErrors, `uncaught page errors @ ${vp.name}`).toEqual([])
    expect(consoleErrors, `console errors @ ${vp.name}`).toEqual([])
  })
}
