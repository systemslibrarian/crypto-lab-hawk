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


test('the HAWK quiz distinguishes the key relation from the unforgeability claim', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
  });
  await page.goto('.');
  const question = page.locator('fieldset.quiz-question').filter({ hasText: 'What are the roles of module-LIP and omSVP in HAWK?' });
  const answer = question.getByRole('button', { name: /v1.1 unforgeability reduction uses omSVP/ });
  await answer.press('Enter');
  const feedback = question.locator('.quiz-feedback');
  await expect(feedback).toBeFocused();
  await expect(feedback).toContainText('reduces strong unforgeability to the one-more approximate shortest vector problem');
  await expect(feedback).toContainText('under its stated assumptions');
  await expect(feedback).toContainText('classroom model demonstrates the verification identity');
  await page.keyboard.press('Tab');
  await expect(page.locator('[data-quiz="q-automorphism"]').first()).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#quiz')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the sampler completes zero without a sign draw and discloses its timing limits', async ({ page }) => {
  await page.addInitScript(() => {
    // Keep the independent startup signing self-test pending.
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
    const random = Crypto.prototype.getRandomValues;
    const leadingThreshold = 13274277035441303552n;
    let draws = 0;
    Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(values: T): T {
      if (values instanceof Uint32Array && values.length === 2) {
        // Startup example, equality, just below, and well above T[0].
        const words = [leadingThreshold, leadingThreshold, leadingThreshold - 1n, (1n << 64n) - 1n];
        const word = words[draws++] ?? words[3];
        values[0] = Number(word >> 32n);
        values[1] = Number(word & 0xffffffffn);
        return values;
      }
      if (values instanceof Uint8Array && values.length === 1) {
        values[0] = 1;
        return values;
      }
      return random.call(this, values) as T;
    };
  });
  await page.goto('.');
  const sampler = page.locator('#exhibit-gaussian');
  const newDraw = sampler.getByRole('button', { name: 'New random draw' });
  const step = sampler.getByRole('button', { name: 'Step', exact: true });
  const reveal = sampler.getByRole('button', { name: 'Reveal sign bit' });
  await expect(sampler.locator('.cdt-aggregate')).toHaveCount(0);
  await newDraw.press('Enter');
  for (let index = 0; index < 7; index += 1) {
    await expect(step).toBeFocused();
    await page.keyboard.press('Enter');
  }
  await expect(sampler.locator('.cdt-final')).toHaveText('Magnitude 0 (zero needs no sign bit) = 0');
  await expect(sampler.locator('.cdt-bell')).toContainText('After 7 of 7 comparisons, the word is strictly below 0');
  await expect(sampler.locator('.cdt-bell-tick-selected')).toHaveText('0');
  await expect(sampler.locator('.cdt-bell-bar-hit title')).toContainText('k=0');
  const chart = sampler.locator('.cdt-bell');
  const needle = chart.locator('.cdt-track-needle');
  const threshold = chart.locator('.cdt-track-thresh').first();
  const firstThresholdX = await threshold.getAttribute('x1');
  expect(await needle.getAttribute('x1')).toEqual(firstThresholdX);
  await expect(reveal).toBeDisabled();
  await expect(newDraw).toBeFocused();
  await expect(sampler.locator('.cdt-aggregate')).toContainText('samples so far: 1');
  await sampler.getByRole('button', { name: 'Run to end' }).click();
  await expect(sampler.locator('.cdt-aggregate')).toContainText('samples so far: 1');
  await newDraw.press('Enter');
  for (let index = 0; index < 7; index += 1) {
    await expect(step).toBeFocused();
    await page.keyboard.press('Enter');
  }
  await expect(reveal).toBeEnabled();
  await expect(reveal).toBeFocused();
  await reveal.click();
  await expect(sampler.locator('.cdt-final')).toHaveText('Magnitude 1 × -1 = -1');
  await expect(sampler.locator('.cdt-aggregate')).toContainText('samples so far: 2');
  await newDraw.press('Enter');
  await sampler.getByRole('button', { name: 'Run to end' }).click();
  await expect(sampler.locator('.cdt-final')).toHaveText('Magnitude 0 (zero needs no sign bit) = 0');
  await expect(sampler.locator('.cdt-bell-bar-hit title')).toContainText('k=0');
  expect(Number(await needle.getAttribute('x1'))).toBeGreaterThan(Number(firstThresholdX));
  await expect(chart).toContainText('full 0-to-1 scale');
  await expect(sampler.locator('.cdt-shell')).toContainText('alone gives no constant-time guarantee');
  await expect(page.locator('#sampler-leakage-limits')).toContainText('residual leakage still detectable');
  const scan = await new AxeBuilder({ page }).include('#sampler-leakage-limits')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the bell curve includes and marks the most extreme table output', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
    const random = Crypto.prototype.getRandomValues;
    Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(values: T): T {
      if (values instanceof Uint32Array && values.length === 2) {
        values.fill(0);
        return values;
      }
      if (values instanceof Uint8Array && values.length === 1) {
        values[0] = 1;
        return values;
      }
      return random.call(this, values) as T;
    };
  });
  await page.goto('./#exhibit-gaussian');
  const sampler = page.locator('#exhibit-gaussian');
  const reference = sampler.locator('.flow-card').filter({ has: page.getByRole('heading', { name: 'HAWK reference signing path' }) });
  await expect(reference).toContainText('walk both parity tables and select the required coset');
  await expect(reference).toContainText('restart the signature if its norm check fails');
  await expect(sampler).toContainText('Gaussian reference over the displayed integers');
  await sampler.getByRole('button', { name: 'New random draw' }).click();
  await sampler.getByRole('button', { name: 'Run to end' }).click();
  await expect(sampler.locator('.cdt-final')).toHaveText('Magnitude 7 × -1 = -7');
  await expect(sampler.locator('.cdt-bell')).toContainText('After 7 of 7 comparisons, the word is strictly below 7');
  await expect(sampler.locator('.cdt-bell-tick-selected')).toHaveText('-7');
  await expect(sampler.locator('.cdt-bell-bar-hit title')).toHaveText('k=-7, P=0.000150%');
  await expect(sampler.locator('.cdt-bell')).toContainText('divides its probability equally between the two signs');
  await expect(sampler.locator('.cdt-track-thresh title').last()).toHaveText('T[6] tail P=0.000300%');
  const lastComparison = sampler.locator('.cdt-step').last();
  await expect(lastComparison).toContainText('Chance of passing: 0.000300%');
  const tailReference = sampler.locator('.hist-pmf-dot title').filter({ hasText: 'k=-7,' });
  await expect(tailReference).toHaveText('k=-7, expected=0.000161%');
  await expect(sampler.locator('.cdt-aggregate')).toContainText('Latest landed at k = -7');
  await expect(sampler.locator('.hist-axis-ticks')).toContainText('-7');
  const table = sampler.getByRole('table');
  await sampler.getByText('Gaussian chart values', { exact: true }).press('Enter');
  const tail = table.getByRole('row').filter({ has: page.getByRole('rowheader', { name: '-7', exact: true }) });
  await expect(tail.getByRole('cell')).toHaveText(['—', '—', '0.000161%']);
  await sampler.getByRole('button', { name: /Sample both distributions/ }).press('Enter');
  await expect(sampler.locator('.hist-bars title')).toHaveText('k=-7, observed=100.00%');
  await expect(sampler.locator('.histogram-figure')).toBeFocused();
  await sampler.getByText('Gaussian chart values', { exact: true }).press('Enter');
  await expect(tail.getByRole('cell')).toHaveText(['4,096', '100.00%', '0.000161%']);
  const scan = await new AxeBuilder({ page }).include('.cdt-section').include('.histogram-data')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the HAWK timeline and deployment guidance retain the paper’s bounds and scope', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    SubtleCrypto.prototype.digest = () => new Promise(() => {});
  });
  await page.goto('.');
  const timeline = page.locator('.timeline-alert').filter({ hasText: '28 July 2026' });
  await expect(timeline).toContainText('modeled bound');
  await expect(timeline).toContainText('measured recoveries only at HAWK-256');
  const guidance = page.locator('#exhibit-deploy .accent-purple');
  await expect(guidance).toContainText('with p an odd prime');
  await expect(guidance).toContainText('still needs its own security analysis');
  await expect(guidance.getByRole('link', { name: 'Theorem 7.1' })).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('.timeline').include('#exhibit-deploy .accent-purple')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
