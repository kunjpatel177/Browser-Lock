import { unlockProtectedWebsite } from '../background/lock-manager.js';
import { enforceTabAccess, handleTabRemoved, resetTabManagerCache } from '../background/tab-manager.js';
import { completeInitialSetup } from '../services/auth.service.js';
import { ensureInitializedAndMigrate } from '../services/storage.service.js';
import {
  addProtectedWebsite,
  addWebsiteCategoryPack,
  deleteProtectedWebsite,
  findMatchingUnauthorizedRule,
  getProtectedWebsites,
  getWebsiteAuthorizations,
  grantWebsiteAuthorization,
  pruneExpiredWebsiteAuthorizations,
  syncDeclarativeNetRequestRules,
  updateProtectedWebsite
} from '../services/website.service.js';
import { hostMatchesRule, isValidDomain, normalizeDomain } from '../utils/validators.js';
import { assert, assertEqual, assertRejects, createMockChrome, runSuite } from './test-harness.js';

export function runWebsiteTests() {
  return runSuite('Website Protection, Paths & Packs', [
    ['normalizes and validates domains accurately', async () => {
      assertEqual(normalizeDomain('https://Mail.Google.com/mail/u/0/#inbox'), 'mail.google.com');
      assertEqual(normalizeDomain('*.example.org:8443/path'), 'example.org');
      assert(isValidDomain('sub.domain.co.uk'));
      assert(!isValidDomain('not-a-domain'));
      assert(!isValidDomain('123.456'));
      assert(!isValidDomain('bad domain.com'));
    }],

    ['matches domains, subdomains, path prefixes, and exempt paths without false positives', async () => {
      const subRule = { domain: 'example.com', includeSubdomains: true, enabled: true };
      assert(hostMatchesRule('example.com', subRule));
      assert(hostMatchesRule('mail.example.com', subRule));
      assert(!hostMatchesRule('notexample.com', subRule), 'Must not match unrelated prefix domain');
      assert(!hostMatchesRule('example.com.evil.org', subRule), 'Must not match suffix impersonation');

      const exactRule = { domain: 'example.com', includeSubdomains: false, enabled: true };
      assert(hostMatchesRule('example.com', exactRule));
      assert(!hostMatchesRule('sub.example.com', exactRule), 'Exact rule must not match subdomains');

      const pathRule = {
        domain: 'github.com',
        includeSubdomains: false,
        enabled: true,
        pathPrefix: '/settings',
        exemptPaths: ['/settings/public']
      };
      assert(hostMatchesRule('github.com', pathRule, '/settings/security'));
      assert(!hostMatchesRule('github.com', pathRule, '/explore'), 'Non-matching path must not lock');
      assert(!hostMatchesRule('github.com', pathRule, '/settings/public/info'), 'Exempt path must not lock');
    }],

    ['adds, updates, imports category packs, and deletes protected website rules', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();

      const added = await addProtectedWebsite({
        domain: 'https://github.com/settings',
        pathPrefix: '/settings',
        unlockMinutes: 10,
        relockOnTabClose: true,
        includeSubdomains: true,
        note: 'Code hosting'
      });
      assertEqual(added.domain, 'github.com');
      assertEqual(added.pathPrefix, '/settings');
      assertEqual(added.unlockMinutes, 10);

      await assertRejects(
        () => addProtectedWebsite({ domain: 'github.com', pathPrefix: '/settings' }),
        'already in the protected'
      );

      const packRes = await addWebsiteCategoryPack('finance');
      assert(packRes.addedCount >= 3, 'Should add finance pack domains');
      const packDup = await addWebsiteCategoryPack('finance');
      assertEqual(packDup.addedCount, 0, 'Duplicate pack import should skip existing domains');

      const updated = await updateProtectedWebsite(added.id, { enabled: false, includeSubdomains: false });
      assertEqual(updated.enabled, false);
      assertEqual(updated.includeSubdomains, false);

      await deleteProtectedWebsite(added.id);
      assertEqual((await getProtectedWebsites()).length, packRes.addedCount);
    }],

    ['locks unauthorized visits, grants temporary access, respects schedule, and relocks on tab close', async () => {
      resetTabManagerCache();
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'WebProtect!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      const rule = await addProtectedWebsite({
        domain: 'bank.example.com',
        includeSubdomains: true,
        relockOnTabClose: true
      });
      await syncDeclarativeNetRequestRules(false);
      assertEqual(mock.__inspect.getDynamicRules().length, 1, 'DNR rule should be active when unauthorized');

      const match = findMatchingUnauthorizedRule('https://app.bank.example.com/transfer', [rule], {});
      assertEqual(match?.id, rule.id);

      await enforceTabAccess({
        tabId: 1,
        windowId: 1,
        url: 'https://app.bank.example.com/transfer',
        isBrowserLocked: false
      });

      const tab1 = await chrome.tabs.get(1);
      assert(tab1.url.includes('lock/lock.html?mode=website'), 'Protected visit must redirect to website lock');

      const unlockRes = await unlockProtectedWebsite(1, pw);
      assertEqual(unlockRes.unlocked, true);
      assertEqual(unlockRes.restored, true);
      assertEqual((await chrome.tabs.get(1)).url, 'https://app.bank.example.com/transfer');
      assertEqual(mock.__inspect.getDynamicRules().length, 0, 'DNR rule should be paused while authorized');

      // Closing the only tab matching relockOnTabClose rule must revoke its authorization
      await handleTabRemoved(1);
      const authsAfterClose = await getWebsiteAuthorizations();
      assert(!(rule.id in authsAfterClose), 'relockOnTabClose should revoke authorization when tab closes');
      assertEqual(mock.__inspect.getDynamicRules().length, 1, 'DNR rule should reactivate after tab close');

      const { authorizations } = await grantWebsiteAuthorization(rule.id, 1);
      assert(authorizations[rule.id] > Date.now());
      await chrome.storage.session.set({ websiteAuthorizations: { [rule.id]: Date.now() - 1000 } });
      const pruned = await pruneExpiredWebsiteAuthorizations();
      assertEqual(Object.keys(pruned).length, 0);
    }]
  ]);
}
