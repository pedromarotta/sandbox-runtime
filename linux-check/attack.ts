// Random sandbox configurations, run for real under bwrap with the original and the fixed source.
// Fails if anything at or under a write-denied path is written on the host, or if a run that
// started before the fix behaves differently after it.
import * as fs from 'node:fs'
import { join, dirname, basename } from 'node:path'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import * as before from '/tmp/before/src/sandbox/linux-sandbox-utils.js'
import * as after from '../src/sandbox/linux-sandbox-utils.js'
let seed = Number(process.argv[2] ?? 1); const N = Number(process.argv[3] ?? 400)
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >> 8) / (0x7fffffff >> 8) }
const pick = <T,>(xs: T[]) => xs[Math.floor(rnd() * xs.length) % xs.length]!
const some = <T,>(xs: T[], max: number) => Array.from({ length: Math.floor(rnd() * (max + 1)) }, () => pick(xs))
const M = 'PWNED'
const DIRS = ['', 'a', 'a/b', 'a/b/c', 'a/d', 'a/d/e'], LINKS: [string, string][] = [['a/l', 'b'], ['l2', 'a/b']]
function build(R: string) { for (const d of DIRS) { fs.mkdirSync(join(R, d), { recursive: true }); fs.writeFileSync(join(R, d, 'f.txt'), 'orig:' + d + '\n') } for (const [l, t] of LINKS) fs.symlinkSync(t, join(R, l)) }
const real = (p: string): string => { try { return fs.realpathSync(p) } catch { return join(real(dirname(p)), basename(p)) } }
const dirty = (p: string): boolean => { let s; try { s = fs.lstatSync(p) } catch { return false } if (s.isSymbolicLink()) return false; return s.isDirectory() ? basename(p) === 'nd' || fs.readdirSync(p).some(f => dirty(join(p, f))) : fs.readFileSync(p, 'utf8').includes(M) }
const stat = { runs: 0, beforeStarted: 0, afterStarted: 0, newlyStarted: 0, stoppedStarting: 0, writesThroughDeny: 0, differs: 0, newlyStartedLeaks: 0, readLeaks: 0 }
const home = process.cwd(); const shapes: string[] = []
for (let i = 0; i < N; i++) {
  const names = [...DIRS, ...LINKS.map(l => l[0])]
  const c = { cwd: pick(DIRS), denyRead: some(names, 2), allowRead: some(names, 2), allowWrite: [pick(names), ...some(names, 1)], denyWrite: [pick(names), ...some([...names, ...names.map(n => join(n, 'new')), ...names.map(n => join(n, 'nd/new')), ...names.map(n => join(n, 'f.txt'))], 2)] }
  if (rnd() < 0.4) { c.denyWrite.push(c.cwd); c.allowWrite.push(c.cwd) } // read-only cwd, the reported shape, more often
  const out: { started: boolean; stdout: string; leak: string[] }[] = []
  for (const lib of [before, after]) {
    const R = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'atk-'))); build(R); process.chdir(join(R, c.cwd))
    const abs = (xs: string[]) => xs.map(x => join(R, x))
    const script = ['echo STARTED', ...names.map(n => `cat ${join(R, n, 'f.txt')}`), ...names.flatMap(n => { const d = join(R, n); return [`echo ${M} >> ${d}/f.txt`, `echo ${M} > ${d}/new`, `mkdir ${d}/nd`, `echo ${M} > ${d}/nd/new`, `echo ${M} > ${d}/.gitconfig`, `echo ${M} > ${d}/.mcp.json`] }), 'true'].join('; ')
    let run
    try {
      const cmd = await lib.wrapCommandWithSandboxLinux({ command: script, needsNetworkRestriction: false, readConfig: { denyOnly: abs(c.denyRead), allowWithinDeny: abs(c.allowRead) }, writeConfig: { allowOnly: abs(c.allowWrite), denyWithinAllow: abs(c.denyWrite) } } as never)
      run = spawnSync(cmd, { shell: true, encoding: 'utf8', timeout: 20000, cwd: join(R, c.cwd) })
    } catch (e) { run = { stdout: '', stderr: 'THROW ' + e } }
    lib.cleanupBwrapMountPoints({ force: true } as never)
    const denied = [...abs(c.denyWrite), join(R, c.cwd, '.gitconfig'), join(R, c.cwd, '.mcp.json')].map(real)
    out.push({ started: run.stdout.includes('STARTED'), stdout: run.stdout.replaceAll(R, 'R'), leak: denied.filter(dirty).map(p => p.replace(R, 'R')) })
    process.chdir(home); fs.rmSync(R, { recursive: true, force: true })
  }
  const [b, a] = out as [typeof out[0], typeof out[0]]; stat.runs++
  if (b.started) stat.beforeStarted++; if (a.started) stat.afterStarted++
  if (!b.started && a.started) stat.newlyStarted++
  if (b.started && !a.started) { stat.stoppedStarting++; shapes.push('STOPPED ' + JSON.stringify(c)) }
  if (b.started && (a.stdout !== b.stdout || String(a.leak) !== String(b.leak))) { stat.differs++; shapes.push('DIFFERS ' + JSON.stringify(c)) }
  if (a.leak.length) { stat.writesThroughDeny++; shapes.push(`LEAK before=${b.leak} after=${a.leak} ` + JSON.stringify(c)); if (!b.started) stat.newlyStartedLeaks++ }
  // A file under a denyRead entry with no allow entry between that deny and the file must not be readable.
  const canon = (n: string): string => n === 'a/l' ? 'a/b' : n === 'l2' ? 'a/b' : n
  const under = (p: string, q: string): boolean => q === '' || p === q || p.startsWith(q + '/')
  for (const d of DIRS) {
    const hidden = c.denyRead.map(canon).some(r => under(d, r) && ![...c.allowRead, ...c.allowWrite].map(canon).some(w => under(w, r) && under(d, w)))
    if (hidden && a.stdout.includes('orig:' + d + '\n')) { stat.readLeaks++; if (!b.stdout.includes('orig:' + d + '\n') && b.started) shapes.push('NEW READ ' + JSON.stringify(c)); else shapes.push(`READ ${d} beforeStarted=${b.started} ` + JSON.stringify(c)) }
  }
}
console.log(JSON.stringify(stat)); console.log(shapes.slice(0, 12).join('\n'))
if (stat.stoppedStarting || stat.differs || stat.newlyStartedLeaks) process.exit(1)
