import assert from 'node:assert/strict';
import { test } from 'node:test';
import { withAssetCache } from '../src/http-security.ts';

const asset = () => new Response('x', { headers: { 'Content-Type': 'text/css', ETag: '"a"' } });

test('hashed build assets are immutable, fonts cached for a week, html and errors untouched', () => {
  const css = withAssetCache('/assets/index-abc123.css', asset());
  assert.equal(css.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');
  assert.equal(css.headers.get('ETag'), '"a"');
  const font = withAssetCache('/fonts/JetBrainsMonoNerdFontMono-Regular.woff2', asset());
  assert.equal(font.headers.get('Cache-Control'), 'public, max-age=604800');
  assert.equal(withAssetCache('/index.html', asset()).headers.get('Cache-Control'), null);
  assert.equal(withAssetCache('/assets/x.js', new Response('', { status: 404 })).headers.get('Cache-Control'), null);
});
