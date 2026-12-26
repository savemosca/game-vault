import assert from 'node:assert/strict';
import { test } from 'node:test';
import { platformFor, sameTitleGame, titleKey } from '../src/lib/titleSearch.ts';

test('titles are compared without case, accents or punctuation', () => {
  assert.equal(titleKey('Example: Café Quest™ '), titleKey('example café quest™'));
  assert.equal(sameTitleGame([{ title: 'Example: Quest' }], 'example quest')?.title, 'Example: Quest');
  assert.equal(sameTitleGame([{ title: 'Example Quest 2' }], 'Example Quest'), undefined);
  assert.equal(sameTitleGame([{ title: '!!!' }], '???'), undefined);
});

test('the platform is filled in only when there is no doubt', () => {
  assert.equal(platformFor({ systems: ['PS5'], links: {} }, true, ''), 'PS5');
  assert.equal(platformFor({ systems: ['PS5', 'PC'], links: {} }, true, ''), '');
  assert.equal(platformFor({ systems: ['PS5'], links: {} }, true, 'PS4'), 'PS4');
  assert.equal(platformFor({ systems: [], links: { steam: '1' } }, false, ''), 'Steam');
  assert.equal(platformFor({ systems: ['PS5'], links: {} }, false, ''), '');
});
