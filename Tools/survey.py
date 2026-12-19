#!/usr/bin/env python3
"""Survey a Luraph v14.7 sample corpus and compare it with a replica artifact.

Usage:
  python3 tools/survey.py
  python3 tools/survey.py --samples DIR --artifact output.lua
"""
import argparse
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for cand in (os.path.join(ROOT, 'python-reference'), '/home/rei/re/luraph'):
    if os.path.exists(os.path.join(cand, 'pack.py')):
        sys.path.insert(0, cand)
        break
import pack          # noqa: E402
import lzdec         # noqa: E402
import container     # noqa: E402

DEFAULT_SAMPLES = '/home/rei/obfuscator-samples/Luraph/v14.7'
DEFAULT_CANONICAL = '0e656c334afb45a2.lua'


def split_shell(data):
    """Return (pre, blob1, mid, blob2, post) or None if not this shell style."""
    lph = data.find(b'LPH>')
    if lph < 0:
        return None
    i1 = data.rfind(b'[=[', max(0, lph - 10), lph)
    if i1 < 0:
        return None
    j1 = data.find(b']=]', i1)
    if j1 < 0:
        return None
    i2 = data.find(b'[=[', j1)
    if i2 < 0:
        return None
    j2 = data.find(b']=]', i2)
    if j2 < 0:
        return None
    return (data[:i1 + 3], data[i1 + 3:j1],
            data[j1:i2 + 3], data[i2 + 3:j2], data[j2:])


def h(b):
    return hashlib.sha256(b).hexdigest()[:16]


def unpack_blob(text):
    raw = pack.a85_decode(text.decode('latin-1'))
    return lzdec.decode(raw)[0]


def scan(samples):
    rows = []
    groups = collections.Counter()
    styles = collections.Counter()
    heads = collections.Counter()
    files = sorted(f for f in os.listdir(samples) if f.endswith('.lua'))
    for n, fn in enumerate(files, 1):
        data = open(os.path.join(samples, fn), 'rb').read()
        parts = split_shell(data)
        if parts is None:
            styles['no-LPH-shell'] += 1
            head = data[:80]
            if b'Enum.CompressionAlgorithm' in data[:4000]:
                heads['zstd-loader'] += 1
            elif b'return(function()' in head:
                heads['return-function'] += 1
            elif b'return({' in head:
                heads['return-table'] += 1
            else:
                heads['other'] += 1
            rows.append({'file': fn, 'size': len(data),
                         'style': 'no-LPH-shell'})
            continue
        styles['LPH-shell'] += 1
        pre, b1, mid, b2, post = parts
        key = (len(pre), h(pre), len(mid), h(mid), len(post), h(post))
        groups[key] += 1
        rows.append({'file': fn, 'size': len(data), 'style': 'LPH-shell',
                     'prefix_len': len(pre), 'prefix_hash': h(pre),
                     'mid_len': len(mid), 'mid_hash': h(mid),
                     'post_len': len(post), 'post_hash': h(post),
                     'blob1_len': len(b1), 'blob1_hash': h(b1),
                     'blob2_len': len(b2)})
        if n % 250 == 0:
            print('  scanned %d/%d' % (n, len(files)), flush=True)
    return files, rows, groups, styles, heads


def compare(canonical_path, artifact_path):
    canon = open(canonical_path, 'rb').read()
    repl = open(artifact_path, 'rb').read()
    cp, cb1, cm, cb2, cpo = split_shell(canon)
    rp, rb1, rm, rb2, rpo = split_shell(repl)
    print('\n== %s vs %s ==' % (os.path.basename(canonical_path),
                                os.path.basename(artifact_path)))
    print('%-28s %10s %10s  %s' % ('item', 'sample', 'replica', 'match'))
    rows = [
        ('prefix before blob1', len(cp), len(rp), cp == rp),
        ('middle', len(cm), len(rm), cm == rm),
        ('tail after blob2', len(cpo), len(rpo), cpo == rpo),
        ('blob1 packed text', len(cb1), len(rb1), cb1 == rb1),
        ('blob2 packed text', len(cb2), len(rb2), cb2 == rb2),
        ('whole file', len(canon), len(repl), canon == repl),
    ]
    for name, a, b, ok in rows:
        print('%-28s %10d %10d  %s' % (name, a, b, ok))
    cvm, cbc = unpack_blob(cb1), unpack_blob(cb2)
    rvm, rbc = unpack_blob(rb1), unpack_blob(rb2)
    print('%-28s %10d %10d  %s' % ('decoded VM source',
                                   len(cvm), len(rvm), cvm == rvm))
    print('%-28s %10d %10d  %s' % ('decoded container',
                                   len(cbc), len(rbc), cbc == rbc))
    c = container.parse(cbc)
    r = container.parse(rbc)
    for label, x in (('sample', c), ('replica', r)):
        print('%s  s1: consts=%d protos=%d main=%d flag=%d'
              % (label, len(x.s1.consts), len(x.s1.protos),
                 x.s1.main, x.s1.flag))
        print('%s  s2: consts=%d protos=%d main=%d flag=%d'
              % (label, len(x.s2.consts), len(x.s2.protos),
                 x.s2.main, x.s2.flag))
    print('section-1 bytes equal:',
          container.write_section(bytearray(), c.s1)
          == container.write_section(bytearray(), r.s1))
    print('preamble equal:', c.preamble == r.preamble)
    print('first 21 s2 constants equal:',
          [x.raw for x in c.s2.consts[:21]]
          == [x.raw for x in r.s2.consts[:21]])
    print('sample  main proto shape:',
          (c.s2.protos[0].nup, c.s2.protos[0].regs,
           len(c.s2.protos[0].instrs)))
    print('replica main proto shape:',
          (r.s2.protos[0].nup, r.s2.protos[0].regs,
           len(r.s2.protos[0].instrs)))
    print('sample optional table:', c.s2.protos[0].opt_raw)
    print('replica optional table:', r.s2.protos[0].opt_raw)
    print('container round-trip of sample:', container.write(c, canon=True) == cbc)
    print('repacked VM text identical:', pack.make_blob(cvm).encode('latin-1') == cb1)
    print('repacked container text identical:',
          pack.make_blob(cbc).encode('latin-1') == cb2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--samples', default=DEFAULT_SAMPLES)
    ap.add_argument('--canonical', default=None)
    ap.add_argument('--artifact', default=None)
    ap.add_argument('--json', default=None)
    args = ap.parse_args()

    canonical = args.canonical or os.path.join(args.samples, DEFAULT_CANONICAL)
    artifact = args.artifact or os.path.join(ROOT, 'examples', 'demo.protected.lua')
    files, rows, groups, styles, heads = scan(args.samples)
    print('files:', len(files))
    print('styles:', dict(styles))
    print('non-shell heads:', dict(heads))
    print('LPH shell groups:', len(groups),
          '(unique groups: %d)' % sum(1 for v in groups.values() if v == 1))
    canon = open(canonical, 'rb').read()
    cp, cb1, cm, cb2, cpo = split_shell(canon)
    ckey = (len(cp), h(cp), len(cm), h(cm), len(cpo), h(cpo))
    print('canonical shell group count:', groups.get(ckey, 0))
    sizes = sorted(r['size'] for r in rows)
    print('corpus bytes: %d, min %d, median %d, max %d'
          % (sum(sizes), sizes[0], sizes[len(sizes) // 2], sizes[-1]))
    if os.path.exists(artifact):
        compare(canonical, artifact)
    if args.json:
        json.dump(rows, open(args.json, 'w'))


if __name__ == '__main__':
    main()
