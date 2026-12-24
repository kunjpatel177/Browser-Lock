import { runCryptoTests } from './crypto.test.js';
import { runStorageTests } from './storage.test.js';
import { runAuthTests } from './auth.test.js';
import { runLockTests } from './lock.test.js';
import { runWebsiteTests } from './website.test.js';

const summaryEl = document.getElementById('summary-banner');
const resultsEl = document.getElementById('results-container');
const runBtn = document.getElementById('btn-run-tests');

async function execute() {
  runBtn.disabled = true;
  summaryEl.className = 'alert alert-info';
  summaryEl.textContent = 'Running tests (600,000-iteration PBKDF2 tests may take a few seconds)...';
  resultsEl.textContent = '';

  const start = performance.now();
  const all = [
    ...(await runCryptoTests()),
    ...(await runStorageTests()),
    ...(await runAuthTests()),
    ...(await runLockTests()),
    ...(await runWebsiteTests())
  ];
  const elapsed = ((performance.now() - start) / 1000).toFixed(2);

  const passed = all.filter((r) => r.passed).length;
  const failed = all.length - passed;

  summaryEl.className = `alert ${failed === 0 ? 'alert-success' : 'alert-danger'}`;
  summaryEl.textContent = `${passed}/${all.length} tests passed (${failed} failed) in ${elapsed}s.`;

  for (const item of all) {
    const row = document.createElement('div');
    row.className = 'test-row';

    const left = document.createElement('div');
    const title = document.createElement('div');
    title.textContent = `[${item.suite}] ${item.name}`;
    left.appendChild(title);
    if (!item.passed && item.error) {
      const err = document.createElement('div');
      err.className = 'text-xs mono';
      err.style.color = 'var(--status-danger)';
      err.textContent = item.error;
      left.appendChild(err);
    }

    const badge = document.createElement('span');
    badge.className = `badge ${item.passed ? 'badge-success' : 'badge-danger'}`;
    badge.textContent = item.passed ? 'PASS' : 'FAIL';

    row.append(left, badge);
    resultsEl.appendChild(row);
  }

  runBtn.disabled = false;
}

runBtn.addEventListener('click', execute);
execute();
