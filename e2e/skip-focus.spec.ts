import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1200]) {
  test(`both skip links focus the main content at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('.');
    const main = page.getByRole('main');
    await expect(main).toHaveCount(1);

    for (const name of ['Skip to content', 'Skip to main content']) {
      await page.getByRole('link', { name, exact: true }).press('Enter');
      await expect(main).toBeFocused();
      await page.keyboard.press('Tab');
      expect(await main.evaluate(element => element.contains(document.activeElement))).toBe(true);
    }

    const result = await new AxeBuilder({ page })
      .withRules(['bypass', 'landmark-one-main', 'landmark-main-is-top-level']).analyze();
    expect(result.violations).toEqual([]);
  });
}
