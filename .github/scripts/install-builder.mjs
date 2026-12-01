import { createHash } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { chmod, mkdtemp, readFile, rename, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { pathToFileURL } from 'node:url';

const repo = 'BedrockMod/bepack-template';
const assetName = 'bepack-ci-linux-x86_64';
const api = 'https://api.github.com/repos/' + repo;
const pinFile = new URL('../bepack-ci.json', import.meta.url);
const maxBytes = 100 * 1024 * 1024;

export async function installBuilder(destination, pin, request = fetch) {
  const { tag, sha256 } = pin ?? {};
  if (!destination || typeof tag !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(tag)
    || typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sha256)) {
    throw new Error('Official BePack builder pin is missing or invalid. Use a template revision with a verified release pin.');
  }
  const signal = AbortSignal.timeout(120_000);
  // Anonymous GitHub API lookups are rate limited on shared runner addresses.
  // The workflow's own read-only token is used when the step provides it.
  const token = process.env.GITHUB_TOKEN;
  const headers = { Accept: 'application/vnd.github+json', ...(token ? { Authorization: 'Bearer ' + token } : {}) };
  const response = await request(api + '/releases/tags/' + encodeURIComponent(tag), {
    headers, redirect: 'error', signal,
  });
  if (!response.ok) throw new Error('Public BePack builder release lookup failed: HTTP ' + response.status);
  const release = await response.json();
  if (release.tag_name !== tag || release.draft !== false || release.immutable !== true) {
    throw new Error('Official BePack builder release is not immutable or does not match the pinned tag');
  }
  const matches = release.assets?.filter(asset => asset.name === assetName) ?? [];
  const url = 'https://github.com/' + repo + '/releases/download/' + encodeURIComponent(tag) + '/' + assetName;
  const [asset] = matches;
  if (matches.length !== 1 || asset.browser_download_url !== url || asset.state !== 'uploaded'
    || !Number.isSafeInteger(asset.size) || asset.size <= 0 || asset.size > maxBytes
    || (asset.digest != null && asset.digest !== 'sha256:' + sha256)) {
    throw new Error('Official BePack builder asset does not match the pinned release');
  }
  const download = await request(url, { signal });
  if (!download.ok || !download.body) throw new Error('Public BePack builder download failed: HTTP ' + download.status);
  const temp = await mkdtemp(join(dirname(destination), '.bepack-builder-'));
  try {
    const path = join(temp, assetName);
    const digest = createHash('sha256');
    let size = 0;
    await pipeline(Readable.fromWeb(download.body), new Transform({
      transform(chunk, _encoding, done) {
        size += chunk.length;
        if (size > asset.size) return done(new Error('Official BePack builder exceeds its declared size'));
        digest.update(chunk);
        done(null, chunk);
      },
    }), createWriteStream(path, { flags: 'wx', mode: 0o600 }), { signal });
    if (size !== asset.size || digest.digest('hex') !== sha256) {
      throw new Error('Official BePack builder SHA-256 or size mismatch');
    }
    await chmod(path, 0o700);
    await rename(path, destination);
    console.log('Verified immutable BePack builder ' + tag + ' (' + sha256 + ')');
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  await installBuilder(process.argv[2], JSON.parse(await readFile(pinFile, 'utf8')));
}
