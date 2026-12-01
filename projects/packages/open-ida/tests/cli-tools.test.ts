/**
 * CLI tests for the filesystem-wide helpers.
 *
 * These drive the built entry (`dist/cli.js`) in `--json` mode, so the command
 * tree, argument parsing, rendering and the helpers are exercised together.
 * Fixtures are created under a private temporary directory and removed after
 * every test.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, gzipSync } from 'node:zlib';

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const cliEntry = path.join(packageRoot, 'dist', 'cli.js');

interface GrepData {
    pattern: string;
    files: Array<{
        path: string;
        size: number;
        truncated: boolean;
        hits: Array<{ offset: number; line?: number; column?: number; preview: string }>;
    }>;
    total: number;
    truncated: boolean;
}

interface JsStringsData {
    path: string;
    strings: Array<{ offset: number; value: string }>;
    total: number;
    truncated: boolean;
}

interface FindData {
    hits: Array<{ offset: number; length: number; preview: string; section: string | null; rva: number | null }>;
    total: number;
}

function run<T>(args: string[]): T {
    const result = spawnSync(process.execPath, [cliEntry, '--json', ...args], { encoding: 'utf8' });
    assert.equal(result.status, 0, `exit ${result.status}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
    const envelope = JSON.parse(result.stdout) as { ok: boolean; data: T };
    assert.equal(envelope.ok, true);
    return envelope.data;
}

function fixture(): string {
    return mkdtempSync(path.join(os.tmpdir(), 'open-ida-cli-'));
}

function cleanup(directory: string): void {
    rmSync(directory, { recursive: true, force: true });
}

test('grep walks a directory recursively and honours --glob', () => {
    const root = fixture();
    try {
        mkdirSync(path.join(root, 'sub'));
        mkdirSync(path.join(root, 'notes'));
        writeFileSync(path.join(root, 'a.js'), 'const token = "GREP_TOKEN_ONE";\n');
        writeFileSync(path.join(root, 'sub', 'b.js'), '// GREP_TOKEN_TWO\n');
        writeFileSync(path.join(root, 'notes', 'plain.txt'), 'GREP_TOKEN_THREE\n');
        writeFileSync(path.join(root, 'notes', 'readme.md'), 'GREP_TOKEN_FOUR\n');

        const onlyJs = run<GrepData>(['grep', root, '--pattern', 'GREP_TOKEN_[A-Z]+', '--glob', '*.js', '--context', '40']);
        assert.equal(onlyJs.total, 2);
        assert.deepEqual(onlyJs.files.map((file) => path.basename(file.path)).sort(), ['a.js', 'b.js']);
        const first = onlyJs.files.find((file) => path.basename(file.path) === 'a.js');
        assert.ok(first !== undefined);
        assert.equal(first.hits[0].line, 1);
        assert.equal(first.hits[0].column, 16);
        assert.ok(first.hits[0].preview.includes('GREP_TOKEN_ONE'));

        const mixed = run<GrepData>(['grep', root, '--pattern', 'GREP_TOKEN_[A-Z]+', '--glob', '*.js,*.md']);
        assert.equal(mixed.total, 3);
        assert.ok(mixed.files.some((file) => path.basename(file.path) === 'readme.md'));

        const repeated = run<GrepData>(['grep', root, '--pattern', 'GREP_TOKEN_[A-Z]+', '--glob', '*.js', '--glob', '*.md']);
        assert.equal(repeated.total, 3);

        const limited = run<GrepData>(['grep', root, '--pattern', 'GREP_TOKEN_[A-Z]+', '--limit', '1']);
        assert.equal(limited.total, 1);
        assert.equal(limited.truncated, true);
    } finally {
        cleanup(root);
    }
});

test('grep inflates gzip and zip containers before searching', () => {
    const root = fixture();
    try {
        const gzipPath = path.join(root, 'bundle.js.gz');
        writeFileSync(gzipPath, gzipSync(Buffer.from('function load() { return "GREP_GZIP_TOKEN"; }\n')));
        const gzip = run<GrepData>(['grep', gzipPath, '--pattern', 'GREP_GZIP_TOKEN']);
        assert.equal(gzip.total, 1);
        assert.equal(gzip.files[0].path, gzipPath);
        assert.equal(gzip.files[0].hits[0].line, 1);
        assert.ok(gzip.files[0].size < 100);

        const rawGzip = run<GrepData>(['grep', gzipPath, '--pattern', 'GREP_GZIP_TOKEN', '--inflate', 'off']);
        assert.equal(rawGzip.total, 0);

        const zipPath = path.join(root, 'bundle.zip');
        writeFileSync(
            zipPath,
            createZip([
                { name: 'assets/app.js', data: Buffer.from('const code = "GREP_ZIP_TOKEN";\n') },
                { name: 'assets/app.css', data: Buffer.from('body { color: red; }\n') },
            ]),
        );
        const zip = run<GrepData>(['grep', zipPath, '--pattern', 'GREP_ZIP_TOKEN']);
        assert.equal(zip.total, 1);
        assert.equal(zip.files[0].path, `${zipPath}!assets/app.js`);
        assert.equal(zip.files[0].hits[0].line, 1);
    } finally {
        cleanup(root);
    }
});

test('js-strings decodes escapes, keeps template text and deduplicates', () => {
    const root = fixture();
    try {
        const file = path.join(root, 'bundle.js');
        const lines = [
            "const first = 'plain-token';",
            'const second = "double\\u0020quoted";',
            'const third = `template-${name}-value`;',
            "const fourth = 'escaped\\'quote\\nnext-line';",
            "const repeat = 'plain-token';",
        ];
        writeFileSync(file, `${lines.join('\n')}\n`);
        const content = lines.join('\n');

        const deduped = run<JsStringsData>(['js-strings', file, '--min-length', '5']);
        const values = deduped.strings.map((entry) => entry.value);
        assert.ok(values.includes('plain-token'));
        assert.ok(values.includes('double quoted'));
        assert.ok(values.includes('template-${name}-value'));
        assert.ok(values.includes("escaped'quote\nnext-line"));
        assert.equal(values.filter((value) => value === 'plain-token').length, 1);
        assert.equal(deduped.total, 4);
        assert.equal(deduped.strings[0].offset, content.indexOf("'plain-token'"));

        const everything = run<JsStringsData>(['js-strings', file, '--min-length', '5', '--no-dedupe']);
        assert.equal(everything.total, 5);

        const filtered = run<JsStringsData>(['js-strings', file, '--min-length', '5', '--pattern', 'token']);
        assert.deepEqual(
            filtered.strings.map((entry) => entry.value),
            ['plain-token'],
        );
    } finally {
        cleanup(root);
    }
});

const nativeAddon = path.join(packageRoot, 'node_modules', '@wae', 'open-ida-win32-x64', 'open-ida.win32-x64.node');

test('find annotates PE hits with section and RVA and filters with --section', { skip: !existsSync(nativeAddon) }, () => {
    const plain = run<FindData>(['find', nativeAddon, '--pattern', 'binary_info', '--limit', '10']);
    assert.ok(plain.hits.length >= 1);
    assert.equal(plain.total, plain.hits.length);
    assert.ok(plain.hits.every((hit) => 'section' in hit && 'rva' in hit));
    assert.ok(plain.hits.some((hit) => hit.section === '.rdata' && hit.rva !== null));

    const filtered = run<FindData>(['find', nativeAddon, '--pattern', 'binary_info', '--limit', '10', '--section', 'rdata']);
    assert.ok(filtered.hits.length >= 1);
    assert.equal(filtered.total, filtered.hits.length);
    assert.ok(filtered.hits.every((hit) => hit.section !== null && hit.section.replace(/^\./, '').toLowerCase() === 'rdata'));
    assert.ok(filtered.hits.every((hit) => typeof hit.rva === 'number'));
});

/** Builds a minimal ZIP with stored and deflated entries, enough for the reader. */
function createZip(entries: ReadonlyArray<{ name: string; data: Buffer }>): Buffer {
    const locals: Buffer[] = [];
    const centrals: Buffer[] = [];
    let offset = 0;
    for (const entry of entries) {
        const name = Buffer.from(entry.name, 'utf8');
        const packed = deflateRawSync(entry.data);
        const local = Buffer.alloc(30);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4);
        local.writeUInt16LE(0x0800, 6);
        local.writeUInt16LE(8, 8);
        local.writeUInt32LE(0, 10);
        local.writeUInt32LE(0, 14);
        local.writeUInt32LE(packed.length, 18);
        local.writeUInt32LE(entry.data.length, 22);
        local.writeUInt16LE(name.length, 26);
        local.writeUInt16LE(0, 28);
        locals.push(local, name, packed);

        const central = Buffer.alloc(46);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE(20, 4);
        central.writeUInt16LE(20, 6);
        central.writeUInt16LE(0x0800, 8);
        central.writeUInt16LE(8, 10);
        central.writeUInt32LE(0, 12);
        central.writeUInt32LE(0, 16);
        central.writeUInt32LE(packed.length, 20);
        central.writeUInt32LE(entry.data.length, 24);
        central.writeUInt16LE(name.length, 28);
        central.writeUInt16LE(0, 30);
        central.writeUInt16LE(0, 32);
        central.writeUInt16LE(0, 34);
        central.writeUInt16LE(0, 36);
        central.writeUInt32LE(0, 38);
        central.writeUInt32LE(offset, 42);
        centrals.push(central, name);

        offset += local.length + name.length + packed.length;
    }
    const centralDirectory = Buffer.concat(centrals);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(centralDirectory.length, 12);
    eocd.writeUInt32LE(offset, 16);
    return Buffer.concat([...locals, centralDirectory, eocd]);
}
