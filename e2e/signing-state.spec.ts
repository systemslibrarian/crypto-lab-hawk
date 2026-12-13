import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a rejected tighter bound labels the last accepted signature as previous evidence', async ({ page }) => {
  test.setTimeout(150_000);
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
    Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(data: T): T {
      // A fixed classroom salt makes the same-key rerun use the same norm.
      if (data instanceof Uint8Array && data.length === 24) {
        data.fill(0x42);
        return data;
      }
      return random.call(this, data) as T;
    };
  });
  await page.goto('./#exhibit-signing');
  await expect(page.getByRole('row', { name: /^Outer signing restart loop/ })).toContainText('norm check or signature encoding');
  const section = page.locator('#exhibit-signing');
  const statistics = section.getByRole('group', { name: 'Signing statistics' });
  const sign = section.getByRole('button', { name: /Generate HAWK-512/ });
  await section.getByLabel('Message').fill('A classroom message for the norm check');
  await sign.press('Enter');
  await expect(statistics.getByText('PASS', { exact: true })).toBeVisible({ timeout: 45_000 });
  await expect(statistics.locator('.metric-card', { hasText: 'Restart count' })).toContainText('0');
  const slider = section.getByRole('slider', { name: /Acceptance bound/ });
  const defaultBound = await slider.getAttribute('aria-valuetext');
  const norm = Number((await section.locator('#bound-help strong').first().innerText()).replace(/[^0-9]/g, ''));
  expect(norm).toBeGreaterThan(0);
  const tightBound = Math.round(norm * 0.6);
  expect(tightBound).toBeLessThan(norm);
  await slider.press('Home');
  await expect(page.locator('.status-banner')).toContainText(`acceptance bound (${tightBound.toLocaleString()})`);
  await expect(page.locator('.status-banner')).toContainText('The previous result and its acceptance bound were restored.');
  await expect(page.locator('.status-banner')).toBeFocused();
  await expect(section.getByText('Previous result.', { exact: true })).toBeVisible();
  await expect(statistics.getByText('Previous verification', { exact: true })).toBeVisible();
  await expect(slider).toHaveAttribute('aria-valuetext', defaultBound!);
  await expect(statistics.getByText('PASS', { exact: true })).toBeVisible();
  // Step down once from the restored default to re-sign with the same key.
  await slider.press('ArrowLeft');
  await expect(statistics.getByText('Verification', { exact: true })).toBeVisible({ timeout: 45_000 });
  await expect(section.getByText('Previous result.', { exact: true })).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#exhibit-signing')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('changing signing inputs retires a pending result and leaves focus on the new settings', async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const digest = SubtleCrypto.prototype.digest;
    let holdFirst = true;
    SubtleCrypto.prototype.digest = async function (algorithm, data) {
      const input = new TextDecoder().decode(data);
      if (input.endsWith('crypto-lab-hawk self-test')) return new Promise<ArrayBuffer>(() => {});
      if (holdFirst && input.endsWith('Original classroom message')) {
        holdFirst = false;
        document.body.dataset.signingHeld = 'true';
        await new Promise<void>(resolve => {
          document.addEventListener('release-classroom-signing', () => resolve(), { once: true });
        });
      }
      return digest.call(this, algorithm, data);
    };
  });
  await page.goto('.');
  const section = page.locator('#exhibit-signing');
  const message = section.getByLabel('Message');
  const statistics = section.getByRole('group', { name: 'Signing statistics' });
  await message.fill('Original classroom message');
  await section.getByRole('button', { name: /Generate HAWK-512/ }).press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-signing-held', 'true');

  const larger = section.getByRole('radio', { name: /HAWK-1024/ });
  await larger.press('Enter');
  await expect(larger).toHaveAttribute('aria-checked', 'true');
  await expect(section).toHaveAttribute('aria-busy', 'false');
  await expect(statistics).toHaveCount(0);
  await expect(larger).toBeFocused();
  await message.fill('Revised classroom message');
  await page.evaluate(() => document.dispatchEvent(new Event('release-classroom-signing')));
  await section.getByRole('button', { name: /Generate HAWK-1024/ }).press('Enter');
  await expect(statistics.getByText('PASS', { exact: true })).toBeVisible({ timeout: 45_000 });
  await expect(statistics).toContainText('Signature — HAWK-1024 spec');

  const timing = section.getByRole('region', { name: 'Classroom workload timings' });
  await expect(timing.getByRole('heading', { name: 'HAWK classroom model' })).toBeVisible();
  await expect(timing).toContainText('Mean for three passes');
  await expect(timing).toContainText('Mean per simulated run');
  const timingScope = section.locator('#workload-timing-scope');
  await expect(timingScope).toContainText('timed signing path omits the Gaussian coefficient sampler');
  await expect(timingScope).toContainText('capped at 16 iterations per run');
  const timingAudit = await new AxeBuilder({ page }).include('#exhibit-signing .bench-strip').include('#workload-timing-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(timingAudit.violations).toEqual([]);

  await message.fill('Another classroom message');
  await expect(message).toBeFocused();
  await expect(message).toHaveValue('Another classroom message');
  await expect(statistics).toHaveCount(0);
  const audit = await new AxeBuilder({ page }).include('#exhibit-signing')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});
