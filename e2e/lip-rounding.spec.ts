import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

async function pauseSigningSelfTest(page: Page): Promise<void> {
  // These controls need neither the signing path nor its self-test.
  await page.route(/\/assets\/index-[^/]+\.js$/, async route => {
    const response = await route.fetch();
    const bundle = await response.text();
    const call = /,([\w$]+)\(\);\s*$/.exec(bundle);
    if (!call || !bundle.match(new RegExp(`async function ${call[1]}\\(\\)\\{[^}]*try\\{[^;]*crypto-lab-hawk self-test`))) {
      await route.abort();
      return;
    }
    await route.fulfill({ response, body: bundle.slice(0, call.index) + ';\n' });
  });
}

test('classroom signing distinguishes the parity check and historical parameter label', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await pauseSigningSelfTest(page);
  await page.goto('./#exhibit-signing');
  const panel = page.locator('#exhibit-signing');
  await expect(panel).toContainText('sampled parity bases that fail the mod-2 invertibility check');
  await expect(panel.locator('#message-help')).toContainText('does not solve the reference HAWK NTRU equation');
  const scope = page.locator('.transparency');
  await expect(scope).toContainText('f·G − g·F = 1 modulo X');
  await expect(scope).toContainText('A constant determinant of 3 passes the parity check');
  await expect(scope).not.toContainText('f·G − g·F = q');
  await panel.locator('[data-role="message-input"]').fill('Fictional library notice');
  await panel.locator('[data-action="run-signing"]').click();
  const stats = panel.getByRole('group', { name: 'Signing statistics' });
  await expect(stats).toContainText('Historical parameter label', { timeout: 20_000 });
  await expect(stats).toContainText('PASS');
  await expect(stats.getByText('Signature — this build', { exact: true }).locator('..')).toContainText('920 B');
  await expect(stats.getByText('Public key — this build', { exact: true }).locator('..')).toContainText('14.00 KiB');
  await expect(panel).toContainText('The default 0/1 coordinates take seven bits each');
  await expect(scope).toContainText('The signature is bit-packed, but uses a different layout');
  await expect(scope).toContainText('a wrong-key example and a coefficient-change example');
  const scan = await new AxeBuilder({ page }).include('#exhibit-signing')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('signature size comparisons identify the parameter sets and signing attempts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await pauseSigningSelfTest(page);
  await page.goto('./#exhibit-schemes');
  const exhibit = page.locator('#exhibit-schemes');
  await expect(exhibit.locator('.comparison-strip')).toContainText('Published signature sizes');
  await expect(exhibit.locator('.comparison-strip')).toContainText('Falcon-512 666 B');
  await expect(exhibit.locator('.comparison-strip')).toContainText('ML-DSA-44 2,420 B');
  await expect(exhibit.locator('.comparison-strip')).toContainText('HAWK-512 555 B');
  const table = exhibit.getByRole('table');
  await expect(table.getByRole('row', { name: /^Parameter set/ })).toContainText('ML-DSA-44 (Category 2)');
  await expect(table.getByRole('row', { name: /^Parameter set/ })).toContainText('HAWK-512 (historical candidate)');
  await expect(table.getByRole('row', { name: /^Public key size/ })).toContainText('1,312 B');
  await expect(table.getByRole('row', { name: /^Outer signing restart loop/ })).toContainText('4.25 / 5.1 / 3.85');
  await expect(exhibit.getByRole('link', { name: /FIPS 204 Tables 1 and 2/ })).toBeVisible();
  await exhibit.getByRole('radio', { name: /^ML-DSA/ }).click();
  const detail = exhibit.locator('#scheme-detail-panel');
  await expect(detail).toContainText('4.25 for ML-DSA-44, 5.1 for ML-DSA-65, and 3.85 for ML-DSA-87');
  await expect(detail).toContainText('averages');
  await exhibit.getByRole('radio', { name: /^HAWK/ }).click();
  await expect(detail).toContainText('A signing attempt can still restart');
  const audit = await new AxeBuilder({ page }).include('#exhibit-schemes')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('a skew-basis rounding result can differ from the closest grid point', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await pauseSigningSelfTest(page);
  await page.goto('.');
  const exhibit = page.locator('#exhibit-lip');
  const guide = page.getByRole('navigation', { name: 'Suggested learning path' });
  await expect(guide.getByRole('link', { name: /Compare two lattice bases/ }))
    .toContainText('HAWK publishes a Gram matrix.');
  await expect(exhibit.locator('.section-heading'))
    .toContainText('Changing the basis can change the point returned by coordinate rounding.');
  const handle = exhibit.getByRole('slider', { name: /Hash target position/ });
  await expect(handle).toHaveAttribute('aria-valuetext', 'target at 1.3, 1.7 in lattice units');
  await handle.press('ArrowDown');
  await expect(handle).toBeFocused();
  await expect(handle).toHaveAttribute('aria-valuetext', 'target at 1.3, 1.2 in lattice units');

  const target = [1.3, 1.2];
  const distanceSquared = ([x, y]: number[]) => (x - target[0]) ** 2 + (y - target[1]) ** 2;
  const grid = [-2, 0, 2, 4, 6];
  const closest = grid.flatMap(x => grid.map(y => [x, y]))
    .sort((a, b) => distanceSquared(a) - distanceSquared(b))[0];
  expect(closest).toEqual([2, 2]);
  expect(distanceSquared([4, 2])).toBeGreaterThan(distanceSquared(closest));
  const readout = exhibit.locator('.lip-coeffs');
  await expect(readout).toHaveText(/rounded = .* = \(2, 2\)/);
  await exhibit.getByRole('radio', { name: 'Skew basis' }).click();
  await expect(readout).toHaveText(/rounded = .* = \(4, 2\)/);
  await expect(exhibit.getByText('Rounded lattice point', { exact: true })).toBeVisible();
  await expect(exhibit.locator('.lip-readout')).not.toContainText(/nearest/i);
  const axe = await new AxeBuilder({ page }).include('.lip-shell')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);

  const history = page.locator('#cryptanalysis-2026');
  await expect(history).toContainText('assumed a nontrivial automorphism was supplied');
  await expect(history).toContainText('cost relied on standard heuristics');
  await expect(history).toContainText('July reduction is unconditional');
  await expect(history.getByRole('heading', { name: 'Scope of the July result' })).toBeVisible();
  await expect(history).toContainText('no NIST HAWK standard was published');
  await expect(history).toContainText('The total gate counts use the AGPS20 cost model');
  await expect(history).toContainText('small classroom dimensions');
  await expect(page.locator('meta[name="description"]')).toHaveAttribute(
    'content', /small-dimensional model/,
  );
  await expect(history.getByRole('link', { name: /Van Gent and Pulles/ })).toHaveAttribute(
    'href', /^https:\/\/csrc\.nist\.gov\/.*#page=2$/,
  );
  const historyAxe = await new AxeBuilder({ page }).include('#cryptanalysis-2026')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(historyAxe.violations).toEqual([]);
});

test('sampler measurements name the classroom algorithms and their limits', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await pauseSigningSelfTest(page);
  await page.goto('./#exhibit-gaussian');
  const exhibit = page.locator('#exhibit-gaussian');
  await exhibit.getByRole('button', { name: /Sample both distributions/ }).click();
  const measurements = exhibit.getByRole('group', { name: 'Gaussian sampler statistics' });
  await expect(measurements).toContainText('Lab’s integer table sampler');
  await expect(measurements).toContainText('Lab’s Box–Muller sampler');
  await expect(measurements).toContainText('Table sampler’s observed variance');
  await expect(exhibit).toContainText('It gives an approximate integer distribution.');
  await expect(exhibit).toContainText('uses a discrete proposal');
  await expect(exhibit).toContainText('measures each full classroom loop');
  await expect(exhibit).toContainText('Each sampler drew 4,096 values');
  await expect(exhibit).toContainText('JavaScript still branches');
  await expect(exhibit).toContainText('These timings do not establish constant-time behavior.');
  const audit = await new AxeBuilder({ page }).include('#exhibit-gaussian')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});
