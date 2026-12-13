import { test, expect } from '@playwright/test';
import * as path from 'path';

test.describe('AegisChain Trust Platform Dashboard E2E', () => {
  test('exercises all interactive views and captures updated screenshots', async ({ page }) => {
    const imgDir = path.resolve(process.cwd(), '../docs/img');

    await page.goto('/');
    await page.waitForLoadState('networkidle');

    // 1. Overview
    await expect(page.locator('.brand-title')).toBeVisible();
    await expect(page.locator('text=Admission Ledger Feed')).toBeVisible();
    await expect(page.locator('text=Namespace TrustPolicy Bindings')).toBeVisible();
    await page.screenshot({ path: path.join(imgDir, 'dashboard-overview.png'), fullPage: true });

    // 2. Provenance Graph
    await page.click('#tab-graph');
    await expect(page.locator('text=End-to-End Cryptographic Provenance Graph')).toBeVisible();
    await page.click('#node-builder');
    await expect(page.locator('text=Verification Claims: SLSA L3 Provenance')).toBeVisible();
    await page.screenshot({ path: path.join(imgDir, 'provenance-graph.png'), fullPage: true });

    // 3. Decision Ledger & Tamper Detection
    await page.click('#tab-decisions');
    await expect(page.locator('text=Cryptographic Ledger Hash Chain Inspector')).toBeVisible();
    await expect(page.locator('text=Admission Decisions Explorer')).toBeVisible();
    await page.screenshot({ path: path.join(imgDir, 'decision-explorer.png'), fullPage: true });

    // 4. Interactive Admission Simulator / OPA Policy Evaluator
    await page.click('#tab-simulator');
    await expect(page.locator('text=Interactive Admission Simulator')).toBeVisible();
    await page.click('#preset-missing-vuln');
    await page.click('#btn-run-simulation');
    await expect(page.locator('text=ADMISSION BLOCKED (DENY)')).toBeVisible();
    await expect(page.locator('text=vuln_scan_missing').first()).toBeVisible();
    await expect(page.locator('.toast-item')).toHaveCount(0, { timeout: 6000 });
    await page.screenshot({ path: path.join(imgDir, 'admission-simulator.png'), fullPage: true });

    // 5. Dependency Risk Scorer (OSV Lookup vs Heuristics + AST)
    await page.click('#tab-risk');
    await expect(page.locator('text=Dependency Risk Scorer')).toBeVisible();
    await page.click('#btn-score-pkg');
    await expect(page.locator('text=OSV MAL-* Advisory Snapshot Lookup').first()).toBeVisible();
    await page.screenshot({ path: path.join(imgDir, 'risk-scorer.png'), fullPage: true });

    // 6. Active OPA Rego v1 Policies & Exemptions
    await page.click('#tab-policies');
    await expect(page.locator('text=Active OPA Rego v1 Policies')).toBeVisible();
    await expect(page.locator('text=signature_required').first()).toBeVisible();
    await expect(page.locator('text=rollback_detected').first()).toBeVisible();
    await page.screenshot({ path: path.join(imgDir, 'policy-waivers.png'), fullPage: true });
  });
});
