import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('HAWK keeps the key-recovery problem separate from the unforgeability reduction', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
  });
  await page.goto('.');
  const exhibit = page.locator('#exhibit-lip');
  const introduction = exhibit.locator('header, .section-heading').first();
  await expect(introduction).toContainText('Direct key recovery');
  await expect(introduction).toContainText('reduces strong unforgeability to omSVP');
  const chip = introduction.locator('[data-term="module-lip"]');
  await chip.press('Enter');
  await expect(page.getByText(/formal strong-unforgeability reduction uses omSVP/)).toBeVisible();

  const scan = await new AxeBuilder({ page }).include('#exhibit-lip .section-heading')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
