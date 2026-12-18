import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { DEFAULT_PAGES, SHOW_MENU_ENTRY, fileOf, main, nameOf } from '../scripts/take-pictures.mjs';

// These tests only call pure functions and the command line checks of main(). Every main() call here is
// one that parseArgs() or the same-name check refuses with exit code 2 before the script looks at the
// build folder, starts a server or starts Chrome. A call that passed the checks would do all of that, so
// no test makes one. Nothing here writes a file, waits, or depends on the clock.
// The menu expression (SHOW_MENU_ENTRY) is evaluated through node:vm in a made-up page of plain objects.
// No browser is started.

// The themes and the widths of the pictures, as written in take-pictures.mjs (THEMES and SIZES).
const THEMES = ['light', 'dark'];
const WIDTHS = [1440, 390];

// main() writes its messages with console.error. The test replaces the write methods of the two streams
// for the duration of the call and puts them back afterwards. A refused command line returns before the
// first await in main(), so everything is written while the methods are replaced.
async function run(argv) {
  const out = [];
  const err = [];
  const writeOut = process.stdout.write;
  const writeErr = process.stderr.write;
  process.stdout.write = (chunk) => { out.push(String(chunk)); return true; };
  process.stderr.write = (chunk) => { err.push(String(chunk)); return true; };
  let pending;
  try {
    pending = main(argv);
  } finally {
    process.stdout.write = writeOut;
    process.stderr.write = writeErr;
  }
  const code = await pending;
  return { code, stdout: out.join(''), stderr: err.join('') };
}

const USAGE = /usage: site\/scripts\/take-pictures\.mjs <dist> <out-dir> \[--page <path>\]\.\.\./;

// ---- DEFAULT_PAGES

test('DEFAULT_PAGES holds 9 paths', () => {
  assert.ok(Array.isArray(DEFAULT_PAGES));
  assert.equal(DEFAULT_PAGES.length, 9);
});

test('every default page starts and ends with a slash', () => {
  for (const page of DEFAULT_PAGES) {
    assert.ok(page.startsWith('/'), page);
    assert.ok(page.endsWith('/'), page);
  }
});

test('the default pages are all different', () => {
  assert.equal(new Set(DEFAULT_PAGES).size, DEFAULT_PAGES.length);
});

test('the default pages get 9 different names', () => {
  const names = DEFAULT_PAGES.map(nameOf);
  assert.equal(new Set(names).size, names.length);
  assert.deepEqual(names, ['home', 'pki', 'learn', 'learn_what-is-a-root', 'how-it-works', 'guides_openpgp-sign-git', 'glossary', 'design', 'status']);
});

// ---- nameOf

test('nameOf: the slash alone is home', () => {
  assert.equal(nameOf('/'), 'home');
});

test('nameOf: /pki/ is pki', () => {
  assert.equal(nameOf('/pki/'), 'pki');
});

test('nameOf: a slash inside the path becomes an underscore', () => {
  assert.equal(nameOf('/learn/what-is-a-root/'), 'learn_what-is-a-root');
});

test('nameOf: a path without the last slash gets the same name as with it', () => {
  assert.equal(nameOf('/pki'), 'pki');
  assert.equal(nameOf('/learn/what-is-a-root'), 'learn_what-is-a-root');
  assert.equal(nameOf('/pki'), nameOf('/pki/'));
});

test('nameOf: letters, digits, dot, underscore and hyphen stay as they are', () => {
  assert.equal(nameOf('/Ab-9.x_y/'), 'Ab-9.x_y');
});

test('nameOf: any other character becomes an underscore', () => {
  assert.equal(nameOf('/a b/c?d'), 'a_b_c_d');
  assert.equal(nameOf('/x%20y/'), 'x_20y');
  assert.equal(nameOf('/a:b/'), 'a_b');
});

test('nameOf: an underscore at the start or at the end is dropped', () => {
  assert.equal(nameOf('/a/b/'), 'a_b');
  assert.equal(nameOf('//a//'), 'a');
});

test('nameOf: a path with only odd characters gets the name "page"', () => {
  assert.equal(nameOf('//'), 'page');
  assert.equal(nameOf('/?/'), 'page');
  assert.equal(nameOf(''), 'page');
});

test('nameOf: two slashes are not home, they are "page"', () => {
  assert.notEqual(nameOf('//'), nameOf('/'));
  assert.equal(nameOf('//'), 'page');
});

// ---- fileOf

test('fileOf: the documented examples', () => {
  assert.equal(fileOf('/pki/', 'light', 1440), 'pki-light-1440.png');
  assert.equal(fileOf('/learn/what-is-a-root/', 'dark', 390), 'learn_what-is-a-root-dark-390.png');
  assert.equal(fileOf('/', 'light', 1440), 'home-light-1440.png');
});

test('fileOf: both themes and both widths of the script', () => {
  assert.equal(fileOf('/pki/', 'light', 1440), 'pki-light-1440.png');
  assert.equal(fileOf('/pki/', 'light', 390), 'pki-light-390.png');
  assert.equal(fileOf('/pki/', 'dark', 1440), 'pki-dark-1440.png');
  assert.equal(fileOf('/pki/', 'dark', 390), 'pki-dark-390.png');
});

test('fileOf: every default page, theme and width gives a .png name of the plain shape', () => {
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        const file = fileOf(page, theme, width);
        assert.ok(file.endsWith('.png'), file);
        assert.match(file, /^[A-Za-z0-9._-]+-(light|dark)-(1440|390)\.png$/, file);
      }
    }
  }
});

test('fileOf: no default file name has two underscores in a row or an underscore next to the hyphen before the theme', () => {
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        const file = fileOf(page, theme, width);
        assert.ok(!file.includes('__'), file);
        assert.ok(!file.includes(`_-${theme}`), file);
        assert.ok(!file.includes(`-_`), file);
      }
    }
  }
});

test('fileOf: the 36 default pictures all have different names', () => {
  const files = [];
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) files.push(fileOf(page, theme, width));
    }
  }
  assert.equal(files.length, 36);
  assert.equal(new Set(files).size, 36);
});

// ---- main: a wrong command line, refused before anything else happens

test('main: no arguments gives exit 2, a message and the usage on standard error', async () => {
  const r = await run([]);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: give the build folder and the folder for the pictures/);
  assert.match(r.stderr, USAGE);
});

test('main: one argument only gives exit 2', async () => {
  const r = await run(['a']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /give the build folder and the folder for the pictures/);
  assert.match(r.stderr, USAGE);
});

test('main: three folders give exit 2', async () => {
  const r = await run(['a', 'b', 'c']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /give the build folder and the folder for the pictures/);
});

test('main: an unknown option gives exit 2 and names the option', async () => {
  const r = await run(['a', 'b', '--bogus']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: unknown option --bogus/);
  assert.match(r.stderr, USAGE);
});

test('main: --page without a value gives exit 2', async () => {
  const r = await run(['a', 'b', '--page']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: --page needs a path that starts with "\/"/);
  assert.match(r.stderr, USAGE);
});

test('main: --page with a value that does not start with a slash gives exit 2', async () => {
  const r = await run(['a', 'b', '--page', 'pki/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /--page needs a path that starts with "\/"/);
});

test('main: the same page given twice gives exit 2 and names both pages', async () => {
  const r = await run(['a', 'b', '--page', '/a/b/', '--page', '/a/b/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /the pages \/a\/b\/ and \/a\/b\/ would get the same file name \(a_b-<theme>-<width>\.png\)/);
  assert.match(r.stderr, USAGE);
});

test('main: two different pages with the same name give exit 2 (an underscore and a slash)', async () => {
  assert.equal(nameOf('/a/b/'), nameOf('/a_b/'));
  const r = await run(['a', 'b', '--page', '/a/b/', '--page', '/a_b/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /the pages \/a\/b\/ and \/a_b\/ would get the same file name \(a_b-<theme>-<width>\.png\)/);
});

test('main: two different pages with the same name give exit 2 (with and without the last slash)', async () => {
  assert.equal(nameOf('/pki'), nameOf('/pki/'));
  const r = await run(['a', 'b', '--page', '/pki', '--page', '/pki/']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /the pages \/pki and \/pki\/ would get the same file name \(pki-<theme>-<width>\.png\)/);
});

test('main: a page named "page" and a page of odd characters give exit 2', async () => {
  assert.equal(nameOf('//'), nameOf('/page/'));
  const r = await run(['a', 'b', '--page', '/page/', '--page', '//']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /would get the same file name \(page-<theme>-<width>\.png\)/);
});

test('main: the page order does not matter for the same-name refusal', async () => {
  const r = await run(['a', 'b', '--page', '/a_b/', '--page', '/a/b/']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /the pages \/a_b\/ and \/a\/b\/ would get the same file name/);
});

// ---- SHOW_MENU_ENTRY

// The expression runs in a new context. A new context has only the JavaScript built-ins plus the two names
// given here, document and getComputedStyle. A use of any other page global (window, for example) throws
// a ReferenceError, so the test fails by itself.
const ENTRY_SELECTOR = 'nav[aria-label="Main"] a[aria-current="page"]';

// A made-up box. scrollTo() records a copy of its argument and sets scrollTop; like a real box it does not
// go below 0, unless settle() gives the value to set.
function box({ parent = null, overflowY = 'visible', scrollHeight = 0, clientHeight = 0, scrollTop = 0, rect = { top: 0, height: 0 }, settle } = {}) {
  const el = {
    parentElement: parent, overflowY, scrollHeight, clientHeight, scrollTop, calls: [],
    getBoundingClientRect: () => rect,
    scrollTo(arg) {
      el.calls.push({ ...arg });
      el.scrollTop = settle ? settle(arg.top) : Math.max(0, arg.top);
    },
  };
  return el;
}

// A made-up page: html, then body inside it, then whatever the test puts under body. entry is the element
// that querySelector() returns, or null for no entry.
function page({ entry = null, body = box(), documentElement = box() } = {}) {
  body.parentElement = documentElement;
  const asked = [];
  const document = {
    body,
    documentElement,
    querySelector(selector) {
      asked.push(selector);
      return entry;
    },
  };
  const getComputedStyle = (el) => ({ overflowY: el.overflowY });
  return { document, getComputedStyle, asked };
}

// Runs the expression in the made-up page and gives the answer.
function show(p) {
  return runInNewContext(SHOW_MENU_ENTRY, { document: p.document, getComputedStyle: p.getComputedStyle });
}

test('SHOW_MENU_ENTRY is a non-empty string', () => {
  assert.equal(typeof SHOW_MENU_ENTRY, 'string');
  assert.ok(SHOW_MENU_ENTRY.length > 0);
});

test('SHOW_MENU_ENTRY: no entry gives "no entry", asks for the Main nav link of the current page and scrolls nothing', () => {
  const body = box({ overflowY: 'auto', scrollHeight: 5000, clientHeight: 900 });
  const documentElement = box({ overflowY: 'auto', scrollHeight: 5000, clientHeight: 900 });
  const p = page({ entry: null, body, documentElement });
  assert.equal(show(p), 'no entry');
  assert.deepEqual(p.asked, [ENTRY_SELECTOR]);
  assert.equal(body.calls.length, 0);
  assert.equal(documentElement.calls.length, 0);
});

test('SHOW_MENU_ENTRY: no ancestor that scrolls gives "no pane" and no scrollTo call', () => {
  const body = box();
  const outer = box({ parent: body, overflowY: 'auto', scrollHeight: 400, clientHeight: 400 });
  const inner = box({ parent: outer, overflowY: 'visible', scrollHeight: 800, clientHeight: 400 });
  const entry = box({ parent: inner });
  const p = page({ entry, body });
  assert.equal(show(p), 'no pane');
  assert.equal(outer.calls.length, 0);
  assert.equal(inner.calls.length, 0);
  assert.equal(body.calls.length, 0);
});

test('SHOW_MENU_ENTRY: a closed pane (height 0), as on a phone, gives "no pane"', () => {
  const body = box();
  const closed = box({ parent: body, overflowY: 'auto', scrollHeight: 0, clientHeight: 0 });
  const entry = box({ parent: closed });
  const p = page({ entry, body });
  assert.equal(show(p), 'no pane');
  assert.equal(closed.calls.length, 0);
});

test('SHOW_MENU_ENTRY: body and documentElement are never taken, even when they scroll', () => {
  const documentElement = box({ overflowY: 'auto', scrollHeight: 6000, clientHeight: 900 });
  const body = box({ overflowY: 'auto', scrollHeight: 6000, clientHeight: 900 });
  const holder = box({ parent: body, overflowY: 'visible' });
  const entry = box({ parent: holder });
  const p = page({ entry, body, documentElement });
  assert.equal(show(p), 'no pane');
  assert.equal(body.calls.length, 0);
  assert.equal(documentElement.calls.length, 0);
});

test('SHOW_MENU_ENTRY: an entry below the middle moves the pane down to centre it', () => {
  const body = box();
  const pane = box({ parent: body, overflowY: 'auto', scrollHeight: 3000, clientHeight: 840, scrollTop: 0, rect: { top: 60, height: 840 } });
  const entry = box({ parent: pane, rect: { top: 1200, height: 30 } });
  const p = page({ entry, body });
  assert.equal(show(p), 'menu at 735 px');
  assert.equal(pane.calls.length, 1);
  assert.deepEqual(pane.calls[0], { top: 735, behavior: 'instant' });
  assert.equal(body.calls.length, 0);
});

test('SHOW_MENU_ENTRY: an entry above the middle of a scrolled pane asks for a negative top and the box stops at 0', () => {
  const body = box();
  const pane = box({ parent: body, overflowY: 'auto', scrollHeight: 3000, clientHeight: 840, scrollTop: 200, rect: { top: 60, height: 840 } });
  const entry = box({ parent: pane, rect: { top: 100, height: 20 } });
  const p = page({ entry, body });
  assert.equal(show(p), 'menu at 0 px');
  assert.equal(pane.calls.length, 1);
  assert.deepEqual(pane.calls[0], { top: -170, behavior: 'instant' });
});

test('SHOW_MENU_ENTRY: with two scrolling ancestors only the nearer one is moved', () => {
  const body = box();
  const outer = box({ parent: body, overflowY: 'auto', scrollHeight: 2000, clientHeight: 900, rect: { top: 0, height: 900 } });
  const nearer = box({ parent: outer, overflowY: 'auto', scrollHeight: 3000, clientHeight: 840, rect: { top: 60, height: 840 } });
  const entry = box({ parent: nearer, rect: { top: 1200, height: 30 } });
  const p = page({ entry, body });
  assert.equal(show(p), 'menu at 735 px');
  assert.equal(nearer.calls.length, 1);
  assert.equal(outer.calls.length, 0);
});

test('SHOW_MENU_ENTRY: overflow "scroll" counts like "auto"', () => {
  const body = box();
  const pane = box({ parent: body, overflowY: 'scroll', scrollHeight: 3000, clientHeight: 840, rect: { top: 60, height: 840 } });
  const entry = box({ parent: pane, rect: { top: 1200, height: 30 } });
  const p = page({ entry, body });
  assert.equal(show(p), 'menu at 735 px');
  assert.equal(pane.calls.length, 1);
});

test('SHOW_MENU_ENTRY: the answer is the scroll position after the call, rounded', () => {
  const body = box();
  const pane = box({ parent: body, overflowY: 'auto', scrollHeight: 3000, clientHeight: 840, rect: { top: 60, height: 840 }, settle: () => 12.6 });
  const entry = box({ parent: pane, rect: { top: 1200, height: 30 } });
  const p = page({ entry, body });
  assert.equal(show(p), 'menu at 13 px');
});
