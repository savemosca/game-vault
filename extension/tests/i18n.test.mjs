import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const load = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));

test('every extension text exists in every language, with the same placeholders', () => {
  const en = load('../_locales/en/messages.json');
  for (const lang of ['es', 'it']) {
    const other = load(`../_locales/${lang}/messages.json`);
    assert.deepEqual(Object.keys(other).sort(), Object.keys(en).sort(), lang);
    for (const key of Object.keys(en)) {
      assert.deepEqual(other[key].placeholders ?? {}, en[key].placeholders ?? {}, `${lang}: ${key}`);
    }
  }
});

test('the manifest falls back to English', () => {
  assert.equal(load('../manifest.json').default_locale, 'en');
});
