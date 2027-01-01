import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'edgessh-sync-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const env = {
    ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: join(root, 'gitconfig'),
    GIT_AUTHOR_NAME: 'test', GIT_AUTHOR_EMAIL: 'test@example.org',
    GIT_COMMITTER_NAME: 'test', GIT_COMMITTER_EMAIL: 'test@example.org',
  };
  function git(repo: string, ...args: string[]) {
    return execFileSync('git', args, { cwd: join(root, repo), env, encoding: 'utf8' }).trim();
  }
  function commit(repo: string, value: string, file = 'data') {
    writeFileSync(join(root, repo, file), value);
    git(repo, 'add', file);
    git(repo, 'commit', '-qm', value);
    return git(repo, 'rev-parse', 'HEAD');
  }
  git('.', 'init', '-q', '-b', 'main', 'upstream');
  const base = commit('upstream', 'base');
  git('.', 'clone', '-q', '--bare', 'upstream', 'origin');
  git('.', 'clone', '-q', 'origin', 'work');
  git('work', 'config', `url.${pathToFileURL(join(root, 'upstream'))}.insteadOf`, 'https://github.com/test/project.git');

  function sync(deployed = '', source = 'test/project') {
    writeFileSync(join(root, 'work/output'), '');
    // Only the GitHub status API is stubbed. All Git operations use the temporary repositories.
    const script = fileURLToPath(new URL('../scripts/sync-fork.sh', import.meta.url)).replaceAll('\\', '/');
    const result = spawnSync('bash', ['-c', `
      gh() {
        [[ "$2" == "repos/test/fork/commits/$(git rev-parse HEAD)/status" ]] || return 1
        if [[ "$DEPLOYED" == "$(git rev-parse HEAD)" ]]; then echo success; fi
      }
      source "$1"
    `, 'bash', script], {
      cwd: join(root, 'work'), encoding: 'utf8',
      env: { ...env, SYNC_REPOSITORY: source, SYNC_BRANCH: 'main', DEPLOYED: deployed,
        GITHUB_REPOSITORY: 'test/fork', GITHUB_OUTPUT: 'output', GITHUB_STEP_SUMMARY: 'summary' },
    });
    if (result.error) throw result.error;
    return { status: result.status, error: result.stderr, output: readFileSync(join(root, 'work/output'), 'utf8').trim() };
  }
  return { root, base, git, commit, sync, head: () => git('origin', 'rev-parse', 'main') };
}

test('fork sync requires opt-in, retries an unrecorded deployment and skips a successful one', (t) => {
  const { base, commit, head, sync } = fixture(t);
  const target = commit('upstream', 'new');
  const disabled = sync('', '');
  assert.equal(disabled.status, 0, disabled.error);
  assert.equal(disabled.output, '');
  assert.equal(head(), base);
  for (const deployed of [base, '']) {
    const result = sync(deployed);
    assert.equal(result.status, 0, result.error);
    assert.equal(result.output, `deployment_ref=${target}`);
    assert.equal(head(), target);
  }
  const done = sync(target);
  assert.equal(done.status, 0, done.error);
  assert.equal(done.output, '');
});

test('fork sync deploys the actual merge commit and preserves local changes', (t) => {
  const { git, commit, sync, head } = fixture(t);
  const local = commit('work', 'local', 'custom');
  git('work', 'push', '-q', 'origin', 'main');
  const target = commit('upstream', 'remote');
  const result = sync();
  assert.equal(result.status, 0, result.error);
  assert.equal(git('origin', 'show', '-s', '--format=%P', 'main'), `${local} ${target}`);
  assert.equal(result.output, `deployment_ref=${head()}`);
});

for (const scenario of ['conflict', 'workflow', 'concurrent push'] as const) {
  test(`fork sync fails without pushing or deploying on ${scenario}`, (t) => {
    const { root, git, commit, head, sync } = fixture(t);
    if (scenario === 'conflict') {
      commit('work', 'local');
      git('work', 'push', '-q', 'origin', 'main');
    } else if (scenario === 'workflow') {
      mkdirSync(join(root, 'upstream/.github/workflows'), { recursive: true });
      commit('upstream', 'workflow', '.github/workflows/test.yml');
    } else {
      git('.', 'clone', '-q', 'origin', 'other');
      commit('other', 'concurrent');
      git('other', 'push', '-q', 'origin', 'main');
    }
    commit('upstream', 'remote');
    const before = head();
    const result = sync();
    assert.equal(result.status, 1, result.error);
    const messages = { conflict: 'Merge of', workflow: 'Workflow files changed', 'concurrent push': 'Push failed' };
    assert.ok(result.error.includes('::error::' + messages[scenario]), result.error);
    assert.equal(result.output, '');
    assert.equal(head(), before);
  });
}
