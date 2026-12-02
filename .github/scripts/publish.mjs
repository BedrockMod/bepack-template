import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, createReadStream, openSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

const sha256 = /^[a-f0-9]{64}$/;
function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}
async function hash(path) {
  const digest = createHash('sha256');
  for await (const chunk of createReadStream(path)) digest.update(chunk);
  return digest.digest('hex');
}
export async function publish([project, buildDir], env = process.env, execute = execFileSync) {
  const { GITHUB_REPOSITORY: repo, GITHUB_REF_NAME: tag, GITHUB_SHA: commit } = env;
  const root = () => 'repos/' + repo;
  function gh(...args) {
    return execute('gh', args, { encoding: 'utf8', timeout: 180_000, stdio: ['ignore', 'pipe', 'inherit'] });
  }
  function api(path, ...args) {
    return JSON.parse(gh('api', root() + path, ...args));
  }
  function verifyTag() {
    let object = api('/git/ref/tags/' + encodeURIComponent(tag)).object;
    for (let i = 0; object?.type === 'tag' && i < 8; i++) {
      requireThat(/^[0-9a-f]{40}$/.test(object.sha), 'Invalid annotated tag object');
      object = api('/git/tags/' + object.sha).object;
    }
    requireThat(object?.type === 'commit' && object.sha === commit, 'Tag no longer points to the triggering commit');
  }
  requireThat(project && buildDir && /^[\w.-]+\/[\w.-]+$/.test(repo) && /^v[0-9A-Za-z.-]+-windows$/.test(tag) && /^[a-f0-9]{40}$/.test(commit), 'Invalid GitHub publishing context');
  const build = JSON.parse(await readFile(join(buildDir, 'build.json'), 'utf8'));
  requireThat(/^[a-z0-9][a-zA-Z0-9.-]*-windows\.bepack$/.test(build.asset) && sha256.test(build.sha256)
      && build.files?.[build.sha256] === build.asset && typeof build.prerelease === 'boolean', 'Invalid build record');
  const packagePath = join(buildDir, build.asset);
  requireThat(await hash(packagePath) === build.sha256, 'Package differs from the verified build');
  let notes = '';
  try { notes = await readFile(join(project, '.github', 'bepack-release-notes.txt'), 'utf8'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const body = notes.trim();
  requireThat(Buffer.byteLength(body) <= 65536, 'Release body exceeds its size limit');
  verifyTag();
  const temp = await mkdtemp(join(env.RUNNER_TEMP || tmpdir(), 'bepack-publish-'));
  try {
    function matchingRelease() {
      const releases = JSON.parse(gh('api', root() + '/releases?per_page=100', '--paginate', '--slurp')).flat();
      const matches = releases.filter(item => item.tag_name === tag);
      requireThat(matches.length <= 1, 'Multiple Releases use this tag. Resolve the duplicate drafts before retrying.');
      return matches[0];
    }
    let matched = matchingRelease();
    if (!matched) {
      const draftFile = join(temp, 'draft.json');
      await writeFile(draftFile, JSON.stringify({ tag_name: tag, target_commitish: commit,
        name: tag, body, draft: true, prerelease: build.prerelease }), 'utf8');
      verifyTag();
      matched = api('/releases', '--method', 'POST', '--input', draftFile);
    }
    requireThat(Number.isSafeInteger(matched?.id) && matched.id > 0, 'GitHub did not return a valid Release ID');
    const releaseId = matched.id;
    const getRelease = () => api('/releases/' + releaseId);
    function verifyMetadata(release) {
      requireThat(release.tag_name === tag && release.prerelease === build.prerelease
        && (release.body ?? '') === body, 'Existing Release has different metadata');
    }
    let release = matched;
    verifyMetadata(release);
    const releaseBody = release.body;
    requireThat(release.draft || release.immutable === true, 'Existing public Release is not immutable');
    if (release.draft && !release.assets.length) {
      const endpoint = 'https://uploads.github.com/' + root() + '/releases/' + releaseId
        + '/assets?name=' + encodeURIComponent(build.asset);
      const uploaded = JSON.parse(gh('api', endpoint, '--method', 'POST',
        '-H', 'Content-Type: application/octet-stream', '--input', packagePath));
      requireThat(Number.isSafeInteger(uploaded?.id) && uploaded.id > 0 && uploaded.name === build.asset,
        'GitHub did not confirm the uploaded Release asset');
      release = getRelease();
      verifyMetadata(release);
      requireThat(release.draft === true && release.assets?.length === 1 && release.assets[0].id === uploaded.id,
        'Release changed during asset upload. Inspect the draft before retrying.');
    }
    requireThat(release.assets.length === 1 && release.assets[0].name === build.asset, 'Release asset set differs from the build');
    const downloaded = join(temp, 'package.bepack');
    const assetId = release.assets[0].id;
    requireThat(Number.isSafeInteger(assetId) && assetId > 0, 'Invalid Release asset ID');
    const fd = openSync(downloaded, 'wx');
    try {
      execute('gh', ['api', root() + '/releases/assets/' + assetId, '-H', 'Accept: application/octet-stream'], {
        timeout: 180_000, stdio: ['ignore', fd, 'inherit'],
      });
    } finally {
      closeSync(fd);
    }
    requireThat(await hash(downloaded) === build.sha256, 'GitHub Release asset digest differs from the build');
    verifyTag();
    const published = release.draft
      ? api('/releases/' + releaseId, '--method', 'PATCH', '-F', 'draft=false')
      : getRelease();
    verifyMetadata(published);
    requireThat(published.draft === false && published.immutable === true && published.body === releaseBody
      && published.assets?.length === 1 && published.assets[0].id === assetId && published.assets[0].name === build.asset,
    'GitHub did not confirm the immutable Release. Enable immutable releases in repository settings.');
    verifyTag();
    console.log(published.html_url);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  await publish(process.argv.slice(2));
}
