import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { installBuilder } from './install-builder.mjs';
import { publish } from './publish.mjs';

const digest = value => createHash('sha256').update(value).digest('hex');
async function temp(t) {
  const dir = await mkdtemp(fileURLToPath(new URL('../.test-', import.meta.url)));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

const payload = Buffer.from('BePack builder test bytes');
const pin = { tag: 'bepack-ci-test', sha256: digest(payload) };
const repo = 'BedrockMod/bepack-template';
const url = 'https://github.com/' + repo + '/releases/download/' + pin.tag + '/bepack-ci-linux-x86_64';
function builderFetch({ immutable = true, digestOverride, bytes = payload } = {}) {
  return async (address, options) => {
    assert.equal(new Headers(options.headers).has('Authorization'), false);
    if (address === url) return new Response(bytes);
    assert.equal(address, 'https://api.github.com/repos/' + repo + '/releases/tags/' + pin.tag);
    return Response.json({ tag_name: pin.tag, draft: false, immutable, assets: [{
      name: 'bepack-ci-linux-x86_64', state: 'uploaded', size: payload.length,
      digest: 'sha256:' + (digestOverride ?? pin.sha256), browser_download_url: url,
    }] });
  };
}

test('missing or malformed pin never makes a network request', async () => {
  for (const bad of [{ tag: null, sha256: null }, { ...pin, tag: '../test' }, { ...pin, sha256: 'x' }]) {
    await assert.rejects(installBuilder('unused', bad, () => assert.fail('Unexpected download')), /pin is missing or invalid/);
  }
});

test('installs only verified bytes from the immutable asset', async t => {
  const path = join(await temp(t), 'builder');
  await installBuilder(path, pin, builderFetch());
  assert.deepEqual(await readFile(path), payload);
});

test('rejects mutable release, contradictory metadata and corrupted bytes', async t => {
  const path = join(await temp(t), 'builder');
  for (const [options, error] of [
    [{ immutable: false }, /not immutable/],
    [{ digestOverride: '0'.repeat(64) }, /asset does not match/],
    [{ bytes: Buffer.alloc(payload.length) }, /SHA-256 or size mismatch/],
    [{ bytes: Buffer.alloc(payload.length + 1) }, /exceeds its declared size/],
  ]) {
    await assert.rejects(installBuilder(path, pin, builderFetch(options)), error);
    await assert.rejects(readFile(path), { code: 'ENOENT' });
  }
});

const token = 'bepack-registry-vt-upload-consent-v1';
const marker = '<!-- ' + token + ' -->';
async function authorRelease(t, { notes, consent, immutable = true, tamperAsset = false } = {}) {
  const project = await temp(t);
  const build = join(project, 'build');
  const github = join(project, '.github');
  await Promise.all([mkdir(build), mkdir(github)]);
  const asset = 'test-1.0.0-windows.bepack';
  const bytes = Buffer.from('BePack test bytes');
  const sha256 = digest(bytes);
  const commit = 'a'.repeat(40);
  const tag = 'v1.0.0-windows';
  const env = { GITHUB_REPOSITORY: 'owner/test', GITHUB_REF_NAME: tag, GITHUB_SHA: commit, RUNNER_TEMP: project };
  await writeFile(join(build, asset), bytes);
  await writeFile(join(build, 'build.json'), JSON.stringify({ asset, sha256, files: { [sha256]: asset }, prerelease: false }));
  if (notes != null) await writeFile(join(github, 'bepack-release-notes.txt'), notes);
  if (consent != null) await writeFile(join(github, 'bepack-registry-vt-consent'), consent);
  let release;
  const calls = [];
  function gh(command, args, opts) {
    assert.equal(command, 'gh');
    calls.push(args);
    const [noun, verb] = args;
    switch (noun + ' ' + verb) {
      case 'api repos/owner/test/git/ref/tags/' + tag:
        return JSON.stringify({ object: { sha: commit, type: 'commit' } });
      case 'api repos/owner/test/releases?per_page=100':
        return JSON.stringify([release ? [release] : []]);
      case 'release create':
        assert.ok(args.includes('--verify-tag'));
        assert.ok(args.includes('--draft'));
        release = { id: 1, tag_name: tag, prerelease: false, draft: true, immutable: false, assets: [],
          html_url: 'https://github.com/owner/test/releases/tag/' + tag,
          body: readFileSync(args[args.indexOf('--notes-file') + 1], 'utf8') };
        return '';
      case 'release upload':
        assert.deepEqual(readFileSync(args[3]), bytes);
        release.assets.push({ id: 2, name: asset });
        return '';
      case 'api repos/owner/test/releases/1':
        if (args.includes('PATCH')) Object.assign(release, { draft: false, immutable });
        return JSON.stringify(release);
      case 'api repos/owner/test/releases/assets/2':
        writeFileSync(opts.stdio[1], tamperAsset ? Buffer.from('different bytes') : bytes);
        return '';
      default:
        assert.fail('Unexpected gh command ' + JSON.stringify(args));
    }
  }
  return { run: () => publish([project, build], env, gh), state: () => release, calls };
}

test('publishes the immutable, verified package; rerunning does not recreate or reupload', async t => {
  const fixture = await authorRelease(t, { notes: 'Release notes', consent: token + '\n' });
  await fixture.run();
  await fixture.run();
  assert.equal(fixture.state().body, 'Release notes\n\n' + marker);
  assert.equal(fixture.state().immutable, true);
  assert.equal(fixture.calls.filter(args => args[0] === 'release').length, 2);
});

test('publishes a package without author upload consent and no marker', async t => {
  const fixture = await authorRelease(t);
  await fixture.run();
  assert.equal(fixture.state().body, '');
});

test('never emits consent based on handwritten notes or invalid consent bytes', async t => {
  for (const [options, error] of [
    [{ notes: marker }, /reserved Registry consent marker/],
    [{ consent: token }, /Invalid Registry upload consent file/],
    [{ consent: token + '\r\n' }, /Invalid Registry upload consent file/],
    [{ consent: token + '\nextra\n' }, /Invalid Registry upload consent file/],
  ]) {
    const fixture = await authorRelease(t, options);
    await assert.rejects(fixture.run(), error);
    assert.deepEqual(fixture.calls, []);
  }
});

test('rejects a differing GitHub asset before changing the draft', async t => {
  const fixture = await authorRelease(t, { tamperAsset: true });
  await assert.rejects(fixture.run(), /asset digest differs/);
  assert.equal(fixture.state().draft, true);
});

test('rejects a publication when GitHub does not report it immutable', async t => {
  const fixture = await authorRelease(t, { immutable: false });
  await assert.rejects(fixture.run(), /did not confirm the immutable Release/);
});
