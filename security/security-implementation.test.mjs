import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {spawnSync} from 'node:child_process';

const root = resolve(import.meta.dirname, '..');
const read = path => readFileSync(resolve(root, path), 'utf8');

test('bid decisions and notice removal use POST forms with synchronizer tokens', () => {
  const cases = [
    ['viewTenderBidsForm.jsp', 'AcceptBidSrv'],
    ['viewTenderBidsForm.jsp', 'RejectBidSrv'],
    ['removeNotice.jsp', 'RemoveNoticeSrv'],
  ];
  for (const [file, action] of cases) {
    const source = read(file);
    const escaped = action.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const form = new RegExp(`<form\\s+action="${escaped}"\\s+method="post">([\\s\\S]*?)<\\/form>`, 'i').exec(source);
    assert.ok(form, `${file} must POST to ${action}`);
    assert.match(form[1], /name="csrfToken"\s+value="<%=CsrfTokens\.getOrCreate\(session\)%>"/);
    assert.doesNotMatch(source, new RegExp(`href="${escaped}\\?`));
  }
});

// Preserve string and character literals while removing actual Java comments.
function stripJavaComments(source) {
  return source.replace(/"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\/\/[^\n]*|\/\*[\s\S]*?\*\//g,
    token => token.startsWith('//') || token.startsWith('/*') ? ' ' : token);
}

function assertFilterProtection(rawSource) {
  const source = stripJavaComments(rawSource);
  const registration = /@WebFilter\s*\(\s*urlPatterns\s*=\s*\{([^}]*)\}\s*\)\s*public\s+final\s+class\s+MutatingActionFilter\s+implements\s+Filter\b/.exec(source);
  assert.ok(registration, 'Expected active @WebFilter registration on the filter class');
  const mappings = [...registration[1].matchAll(/"([^"\\]*)"/g)].map(match => match[1]);
  assert.deepEqual(new Set(mappings), new Set(['/AcceptBidSrv', '/RejectBidSrv', '/RemoveNoticeSrv']));
  const method = /public\s+void\s+doFilter\s*\([\s\S]*?\)\s*throws\s+IOException,\s*ServletException\s*\{([\s\S]*?)\n\s*\}\s*\n\s*@Override/.exec(source);
  assert.ok(method, 'Expected active doFilter implementation');
  const body = method[1];
  const postGuard = /if\s*\(!"POST"\.equals\(request\.getMethod\(\)\)\)\s*\{[\s\S]*?response\.sendError\(HttpServletResponse\.SC_METHOD_NOT_ALLOWED\);\s*return;\s*\}/.exec(body);
  const authGuard = /if\s*\(session == null[\s\S]*?!"admin"\.equalsIgnoreCase\(\(String\) role\)[\s\S]*?!CsrfTokens\.verify\(session, request\.getParameter\("csrfToken"\)\)\)\s*\{\s*response\.sendError\(HttpServletResponse\.SC_FORBIDDEN\);\s*return;\s*\}/.exec(body);
  const delegation = /chain\.doFilter\(rawRequest, rawResponse\);/.exec(body);
  assert.ok(postGuard, 'Expected active method rejection and early return');
  assert.ok(authGuard, 'Expected active authorization and token rejection with early return');
  assert.ok(delegation, 'Expected active filter-chain delegation');
  assert.ok(postGuard.index < authGuard.index && authGuard.index < delegation.index,
    'Rejection guards must precede chain delegation');
}

test('active filter registers all protected routes and rejects requests before delegation', () => {
  assertFilterProtection(read('src/com/hit/security/MutatingActionFilter.java'));
});

test('filter source assertions reject commented-out registration, mapping, guards, and delegation', () => {
  const source = read('src/com/hit/security/MutatingActionFilter.java');
  const mutants = [
    source.replace(/@WebFilter[^\n]*/, '/* $& */'),
    source.replace('"/RemoveNoticeSrv"', '/* "/RemoveNoticeSrv" */'),
    source.replace('if (!"POST".equals(request.getMethod()))', '// if (!"POST".equals(request.getMethod()))'),
    source.replace('|| !CsrfTokens.verify(session, request.getParameter("csrfToken"))', '/* || !CsrfTokens.verify(session, request.getParameter("csrfToken")) */'),
    source.replace('chain.doFilter(rawRequest, rawResponse);', '// chain.doFilter(rawRequest, rawResponse);'),
  ];
  for (const mutant of mutants) {
    assert.notEqual(mutant, source, 'Mutation must change the original source');
    assert.throws(() => assertFilterProtection(mutant), {name: 'AssertionError'});
  }
});

test('HTML output encoder compiles and passes Java 8-compatible edge cases', () => {
  const directory = mkdtempSync(join(tmpdir(), 'tender-html-'));
  try {
    const compile = spawnSync('javac', [
      '-encoding', 'UTF-8', '-source', '8', '-target', '8', '-d', directory,
      resolve(root, 'src/com/hit/security/HtmlEscaper.java'),
      resolve(root, 'security/java-tests/HtmlEscaperTest.java'),
    ], {encoding: 'utf8'});
    assert.equal(compile.status, 0, compile.error?.message || compile.stderr || compile.stdout);
    const run = spawnSync('java', ['-cp', directory, 'HtmlEscaperTest'], {encoding: 'utf8'});
    assert.equal(run.status, 0, run.stderr || run.stdout);
  } finally {
    rmSync(directory, {recursive: true, force: true});
  }
});
