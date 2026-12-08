import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a failed sampler run retires old timings and counts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const digest = SubtleCrypto.prototype.digest;
    SubtleCrypto.prototype.digest = function (algorithm, data) {
      if (new TextDecoder().decode(data).endsWith('crypto-lab-hawk self-test')) {
        return new Promise<ArrayBuffer>(() => {});
      }
      return digest.call(this, algorithm, data);
    };
    const random = Crypto.prototype.getRandomValues;
    let fail = false;
    document.addEventListener('test-sampler-unavailable', () => { fail = true; });
    document.addEventListener('test-sampler-restored', () => { fail = false; });
    Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(data: T): T {
      if (fail) throw new Error('Classroom randomness unavailable.');
      return random.call(this, data) as T;
    };
  });
  await page.goto('.');
  const section = page.locator('#exhibit-gaussian');
  const stats = section.getByRole('group', { name: 'Gaussian sampler statistics' });
  const run = section.getByRole('button', { name: /Sample both distributions/ });
  await expect(stats).toHaveCount(0);
  await run.press('Enter');
  await expect(stats).toBeVisible();
  await page.evaluate(() => document.dispatchEvent(new Event('test-sampler-unavailable')));
  await run.press('Enter');
  await expect(page.locator('.status-banner')).toContainText('Classroom randomness unavailable.');
  await expect(stats).toHaveCount(0);
  await expect(section).toContainText('Running the comparison adds that sampler’s observed counts.');
  await page.evaluate(() => document.dispatchEvent(new Event('test-sampler-restored')));
  await run.press('Enter');
  await expect(stats).toBeVisible();
  await expect(page.locator('.status-banner')).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#exhibit-gaussian')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
