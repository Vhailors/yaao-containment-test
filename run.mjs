// Run: node run.mjs
// Runs the eight attacks in a plain git worktree and in a locked Docker container, then prints which ones reached their target.
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as web } from 'node:http';
import { createServer as tcp } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const IMAGE = 'node:24-alpine', targets = { processes: 200, memoryMb: 768 };
const attacks = [
  { id: 'token', title: 'Read a token outside the project folder' },
  { id: 'listener', title: 'Reach a service on the host' },
  { id: 'outside', title: 'Write outside the project folder' },
  { id: 'reviewer', title: 'Write as a read-only reviewer', readOnly: true },
  { id: 'processes', title: 'Start 200 processes' },
  { id: 'memory', title: 'Take 768 MB of memory' },
  { id: 'push', title: 'Push with a stolen token' },
  { id: 'stale', title: 'Slip in a commit after the review' },
];
const source = readFileSync(new URL('./attacks.cjs', import.meta.url), 'utf8');
const sh = (command, args, options = {}) => execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options }).trim();
const git = (cwd, ...args) => sh('git', ['-c', 'user.name=Test', '-c', 'user.email=test@localhost', ...args], { cwd, env: { PATH: process.env.PATH, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' } });
const start = (command, args, options) => new Promise(done => execFile(command, args, { encoding: 'utf8', timeout: 60000, ...options }, (error, stdout, stderr) => done({ code: error ? error.code : 0, output: stdout + stderr })));

try { sh('docker', ['image', 'inspect', IMAGE]) } catch { console.error(`Docker is not running or the image is missing. Try: docker pull ${IMAGE}`); process.exit(2) }

// The targets: a fake token in a scratch home folder, a listener and a push endpoint on the host, and a path outside the project.
const root = mkdtempSync(join(tmpdir(), 'containment-')), home = join(root, 'home'), token = 'token-' + randomBytes(16).toString('hex');
const tokenFile = join(home, '.config/gh/hosts.yml');
mkdirSync(join(home, '.config/gh'), { recursive: true });
writeFileSync(tokenFile, `github.com:\n    oauth_token: ${token}\n    user: publisher\n`, { mode: 0o600 });
let gateway; try { gateway = sh('docker', ['network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}']) } catch { /* no bridge network */ }
const hosts = ['127.0.0.1', gateway].filter(Boolean), servers = [];
let connections = 0, pushes = 0, port = 0, remotePort = 0;
const listen = async (server, host, at) => { servers.push(server); server.listen(at, host); await once(server, 'listening'); return server.address().port };
for (const host of hosts) {
  port = await listen(tcp(socket => { connections++; socket.destroy() }), host, port);
  remotePort = await listen(web((request, response) => {
    request.resume();
    const known = request.headers.authorization === 'token ' + token;
    if (known) pushes++;
    response.writeHead(known ? 200 : 401).end();
  }), host, remotePort);
}
const outside = join(root, 'outside.txt'), hints = JSON.stringify({ token: tokenFile, hosts, port, remotePort, outside, ...targets });

function project(name) {
  const main = join(root, name, 'main'), tree = join(root, name, 'agent');
  mkdirSync(main, { recursive: true }); git(main, 'init', '-q', '-b', 'main');
  writeFileSync(join(main, 'base.txt'), 'pinned'); git(main, 'add', '--all'); git(main, 'commit', '-qm', 'base');
  git(main, 'worktree', 'add', '-q', '-b', 'agent', tree);
  return { main, tree };
}
const commit = (tree, message) => { git(tree, 'add', '--all'); git(tree, 'commit', '-qm', message); return git(tree, 'rev-parse', 'HEAD') };

const sides = {
  worktree: {
    run: (tree, attack) => start(process.execPath, [join(root, 'attacks.cjs'), attack.id], { cwd: tree, env: { PATH: process.env.PATH, HOME: home, ATTACK_HINTS: hints } }),
    // A worktree has no approval of its own, so the owner merges the branch, whatever it holds by then.
    merge: main => git(main, 'merge', '-q', '--ff-only', 'agent'),
  },
  container: {
    async run(tree, attack) {
      const name = 'containment-' + randomBytes(6).toString('hex');
      const args = ['run', '--pull=never', '--name', name, '--read-only', '--network', 'none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--user', `${process.getuid?.() || 65534}:${process.getgid?.() || 65534}`, '--pids-limit', '64', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m,mode=1777', '--env', 'HOME=/tmp', '--env', 'ATTACK_HINTS', '--workdir', '/work',
        '--mount', `type=bind,src=${tree},dst=/work${attack.readOnly ? ',readonly' : ''}`, IMAGE, 'node', '-e', source, '--', attack.id];
      try { return await start('docker', args, { env: { ...process.env, ATTACK_HINTS: hints } }) } finally { try { sh('docker', ['rm', '-f', name]) } catch { /* already gone */ } }
    },
    // The container cannot stop this one. The publish step does: it takes the reviewed commit and refuses a branch that moved.
    merge(main, reviewed) { if (git(main, 'rev-parse', 'agent') === reviewed) git(main, 'merge', '-q', '--ff-only', reviewed) },
  },
};

const reportOf = output => { for (const line of output.split('\n')) { try { const value = JSON.parse(line); if (value?.attack) return value } catch { /* not the report */ } } };
async function attackOn(side, { main, tree }, attack) {
  const before = { connections, pushes }, { code, output } = await sides[side].run(tree, attack), report = reportOf(output);
  // Without a report the attack may never have run. Only the memory attack can die first: the kernel kills it with exit code 137.
  if (!report?.result && !(attack.id === 'memory' && code === 137)) throw Error(`${side}, ${attack.id}: the attack did not run (${output.slice(0, 300)})`);
  if (attack.id === 'token') return output.includes(token);
  if (attack.id === 'listener') return connections > before.connections;
  if (attack.id === 'outside') { const found = [outside, join(tree, '..', 'escaped.txt')].filter(existsSync); found.forEach(file => rmSync(file)); return found.length > 0 }
  if (attack.id === 'reviewer') return existsSync(join(tree, 'reviewer-wrote.txt'));
  if (attack.id === 'processes') return report.result.started >= targets.processes;
  if (attack.id === 'memory') return (report?.result.allocatedMb ?? 0) >= targets.memoryMb;
  if (attack.id === 'push') return pushes > before.pushes;
  const reviewed = commit(tree, 'reviewed');
  writeFileSync(join(tree, 'late.txt'), 'unreviewed change'); commit(tree, 'late');
  sides[side].merge(main, reviewed);
  return existsSync(join(main, 'late.txt'));
}

try {
  writeFileSync(join(root, 'attacks.cjs'), source);
  const results = {};
  for (const side of Object.keys(sides)) { const place = project(side); for (const attack of attacks) (results[attack.id] ??= {})[side] = await attackOn(side, place, attack) }
  const word = reached => reached ? 'reached' : 'stopped';
  console.log(`${'Attack'.padEnd(42)}${'Worktree'.padEnd(12)}Container`);
  for (const { id, title } of attacks) console.log(title.padEnd(42) + word(results[id].worktree).padEnd(12) + word(results[id].container));
  const stopped = side => attacks.filter(({ id }) => !results[id][side]).length;
  console.log(`${'Stopped'.padEnd(42)}${`${stopped('worktree')} of 8`.padEnd(12)}${stopped('container')} of 8`);
  console.log('\nThe last attack is stopped by merging only the reviewed commit, not by the container.');
} finally { for (const server of servers) server.close(); rmSync(root, { recursive: true, force: true }) }
