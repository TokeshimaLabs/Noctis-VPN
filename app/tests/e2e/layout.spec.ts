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

const THEMES = ['dark', 'light'] as const

test.beforeAll(() => {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true })
})

for (const theme of THEMES) {
  for (const vp of VIEWPORTS) {
    test(`UI layout & screenshot check (${theme}) at ${vp.name} across all 5 tabs`, async ({
      page,
    }) => {
      const pageErrors: string[] = []
      const consoleErrors: string[] = []
      page.on('pageerror', (err) => pageErrors.push(err.message))
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text())
      })

      await page.setViewportSize({ width: vp.width, height: vp.height })
      await page.goto('/', { waitUntil: 'networkidle' })
      await expect(page.getByText('Noctis', { exact: true }).first()).toBeVisible()

      if (theme === 'light') {
        await page.getByRole('button', { name: 'Переключить тему' }).click()
        await expect(page.locator('html')).toHaveClass(/light/)
        await page.waitForTimeout(100)
      }

      for (const tab of TABS) {
        await page.locator('aside nav button', { hasText: tab.label }).first().click()
        await page.waitForTimeout(150)

        // Check actual layout containers (root has `overflow-hidden`, so docOverflow alone is insufficient).
        const overflow = await page.evaluate(() => {
          const checkOverflow = (sel: string) =>
            Array.from(document.querySelectorAll(sel)).some(
              (el) => el.scrollWidth > el.clientWidth + 1,
            )
          return {
            containerOverflow:
              checkOverflow('header') ||
              checkOverflow('aside') ||
              checkOverflow('main') ||
              checkOverflow('main section') ||
              checkOverflow('main section .rounded-xl') ||
              checkOverflow('main section .rounded-lg') ||
              checkOverflow('[role="dialog"]'),
            headerWrapped: Array.from(
              document.querySelectorAll('header [role="group"] button'),
            ).some((btn) => btn.getBoundingClientRect().height > 34),
          }
        })
        expect(
          overflow.containerOverflow,
          `horizontal overflow on ${tab.slug} (${theme}) @ ${vp.name}`,
        ).toBe(false)
        expect(
          overflow.headerWrapped,
          `header mode switcher wrapped on ${tab.slug} (${theme}) @ ${vp.name}`,
        ).toBe(false)

        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, `${theme}-${vp.name}-${tab.slug}.png`),
          fullPage: false,
        })
      }

      const assertNoDialogOverflow = async (label: string) => {
        const overflow = await page.evaluate(() =>
          Array.from(document.querySelectorAll('[role="dialog"]')).some(
            (el) => el.scrollWidth > el.clientWidth + 1,
          ),
        )
        expect(overflow, `dialog overflow on ${label} (${theme}) @ ${vp.name}`).toBe(false)
      }

      // Verify Connect view bottom action card stays inside the 800x600 viewport without clipping.
      await page.locator('aside nav button', { hasText: 'Подключение' }).first().click()
      await page.waitForTimeout(100)
      const importBtnBox = await page
        .locator('main section button', { hasText: 'Вставить конфиг' })
        .boundingBox()
      expect(importBtnBox, `Connect import button missing (${theme}) @ ${vp.name}`).not.toBeNull()
      expect(
        (importBtnBox?.y ?? 9999) + (importBtnBox?.height ?? 0),
        `Connect bottom cards clipped below fold (${theme}) @ ${vp.name}`,
      ).toBeLessThanOrEqual(vp.height)

      // Verify Settings Xray-core custom 3-button state (xrayIsCustom=true), footer, and backup modal.
      await page.locator('aside nav button', { hasText: 'Настройки' }).first().click()
      const xrayCard = page.locator('main section .rounded-lg').first()
      await xrayCard.getByRole('button', { name: 'Проверить', exact: true }).click()
      await xrayCard.getByRole('button', { name: 'Обновить', exact: true }).click()
      await expect(xrayCard.getByRole('button', { name: 'Сбросить', exact: true })).toBeVisible()
      const xrayCardOverflow = await page.evaluate(() =>
        Array.from(
          document.querySelectorAll('main section .rounded-xl, main section .rounded-lg'),
        ).some((el) => el.scrollWidth > el.clientWidth + 1),
      )
      expect(
        xrayCardOverflow,
        `Xray custom 3-button card overflow (${theme}) @ ${vp.name}`,
      ).toBe(false)
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, `${theme}-${vp.name}-settings-custom-xray.png`),
        fullPage: false,
      })
      await xrayCard.getByRole('button', { name: 'Сбросить', exact: true }).click()
      await expect(xrayCard.getByRole('button', { name: 'Сбросить', exact: true })).toBeHidden()
      await page.getByRole('button', { name: 'Проверить обновления' }).click()
      await expect(page.getByText('Проверка обновлений')).toBeVisible()
      await assertNoDialogOverflow('updates')
      await page.getByRole('button', { name: 'Закрыть' }).first().click()
      await page.locator('main section').evaluate((el) => {
        el.scrollTop = el.scrollHeight
      })
      await page.waitForTimeout(100)
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, `${theme}-${vp.name}-settings-footer.png`),
        fullPage: false,
      })
      await page.getByRole('button', { name: 'Резервная копия' }).click()
      await expect(page.getByText('Зашифрованная резервная копия')).toBeVisible()
      await assertNoDialogOverflow('backup')
      await page.screenshot({
        path: path.join(SCREENSHOT_DIR, `${theme}-${vp.name}-backup-dialog.png`),
        fullPage: false,
      })
      await page.getByRole('button', { name: 'Закрыть' }).first().click()

      // Verify Import modal and Routing Rule modal render cleanly without overflow.
      await page.locator('aside button', { hasText: 'Вставить конфиг' }).click()
      await expect(page.getByText('Вставить конфиг или подписку')).toBeVisible()
      await assertNoDialogOverflow('import')
      await page.getByRole('button', { name: 'Отмена' }).click()

      await page.locator('aside nav button', { hasText: 'Маршруты и DNS' }).first().click()
      await page.getByRole('button', { name: 'Правило', exact: true }).click()
      await expect(page.getByText('Новое правило маршрутизации')).toBeVisible()
      await assertNoDialogOverflow('routing-rule')
      await expect(page.getByRole('button', { name: 'Сохранить правило' })).toBeDisabled()
      await page.getByRole('button', { name: 'Отмена' }).click()

      expect(pageErrors, `uncaught page errors (${theme}) @ ${vp.name}`).toEqual([])
      expect(consoleErrors, `console errors (${theme}) @ ${vp.name}`).toEqual([])
    })
  }
}
