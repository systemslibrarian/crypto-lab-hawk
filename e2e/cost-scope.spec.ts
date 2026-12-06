import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('HAWK cost table separates totals from the challenge solver calls', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    // Keep the unrelated automatic signing/keygen check pending.
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
  });
  await page.goto('.');
  const panel = page.locator('#cryptanalysis-2026');
  const table = panel.getByRole('table');
  await expect(table).toHaveAccessibleName(/Modeled total key-recovery gates/);
  await expect(table.getByRole('rowheader')).toHaveText(['HAWK-512', 'HAWK-1024']);
  await expect(table.getByRole('row', { name: /HAWK-512/ }).locator('.attack-cell sup')).toHaveText('108');
  await expect(table.getByRole('row', { name: /HAWK-1024/ }).locator('.attack-cell sup')).toHaveText('182');
  await expect(panel.getByText('modeled gates per solver call', { exact: false })).toContainText('HAWK-256');
  await expect(panel.getByText('modeled gates per solver call', { exact: false })).toContainText('two HAWK-256 challenges');
  const result = await new AxeBuilder({ page }).include('#cryptanalysis-2026')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('the comparison identifies padded Falcon and separates coefficient work from signing time', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
  });
  await page.goto('.');
  const overview = page.locator('.comparison-strip');
  await expect(overview.getByText('Published signature sizes').locator('..')).toContainText('Falcon-512 666 B (padded)');
  await expect(overview.getByText('Timing considerations').locator('..')).toContainText('fixed coefficient table traversal, possible signing restart');
  const table = page.getByRole('table', { name: /Side-by-side comparison/ });
  await expect(table.getByRole('row', { name: /Timing considerations/ })).toContainText('signing may retry');
  const result = await new AxeBuilder({ page }).include('.comparison-strip').include('.table-scroll')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
