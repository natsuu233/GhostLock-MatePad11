#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Device policy (policyvers 30) 类型表枚举 + permissive ebitmap 原位补丁。

字段布局完全对齐 4.19 内核 security/selinux/ss/policydb.c:
  header : u32 magic, u32 strlen, "SE Linux", u32 policyvers, u32 config,
           u32 sym_num, u32 ocon_num
  ebitmap: {u32 mapunit=64, u32 highbit, u32 count} + count * {u32 startbit, u64 map}
  symtab : u32 nprim, u32 nel, nel * read_f[i](...)
  common : u32[4] len,value,nprim,nel + name + nel*(u32 len,u32 value + name)
  class  : u32[6] len,len2,value,perm_nprim,perm_nel,ncons + name [+ comkey]
           + perm_nel*(len,value,name) + cons(ncons) + u32 nxt + cons(nxt)
           + u32[3] defaults + u32 default_type
  cons   : u32 perms, u32 nexpr, nexpr*{u32 expr_type,attr,op [+ names ebitmap]
           [+ type_set: ebitmap, ebitmap, u32 flags]}
  role   : u32[3] len,value,bounds + name + ebitmap dominates + ebitmap types
  type   : u32[4] len,value,prop,bounds + name        (prop&1 primary, prop&2 attr)

用法:
  python pol_perm.py <policy.bin> --list
  python pol_perm.py <policy.bin> --patch-all  out.bin
  python pol_perm.py <policy.bin> --patch-types shell,init  out.bin
"""
import struct
import sys
import hashlib
import argparse

MAGIC = 0xF97CFF8C
POLICYDB_STRING = b"SE Linux"

CEXPR_NOT, CEXPR_AND, CEXPR_OR, CEXPR_ATTR, CEXPR_NAMES = 1, 2, 3, 4, 5
CEXPR_XTARGET = 0x40
CEXPR_MAXDEPTH = 10

TYPEDATUM_PRIMARY = 1
TYPEDATUM_ATTRIBUTE = 2

# 已知的坏输入检测阈值
MAXNAME = 32768


class BadPolicy(Exception):
    pass


class Reader:
    def __init__(self, buf, pos=0, tag=""):
        self.b = buf
        self.p = pos
        self.tag = tag

    def need(self, n):
        if self.p + n > len(self.b):
            raise BadPolicy("%s: truncated at 0x%x need %d, size %d"
                            % (self.tag, self.p, n, len(self.b)))

    def u32(self):
        self.need(4)
        v = struct.unpack_from("<I", self.b, self.p)[0]
        self.p += 4
        return v

    def u64(self):
        self.need(8)
        v = struct.unpack_from("<Q", self.b, self.p)[0]
        self.p += 8
        return v

    def take(self, n):
        self.need(n)
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def name(self, ln):
        if ln == 0 or ln > MAXNAME:
            raise BadPolicy("%s: bad name len %d at 0x%x" % (self.tag, ln, self.p))
        raw = self.take(ln)
        # 内核 str_read 只保证 NUL 终止；这里要求可打印，坏布局必炸
        try:
            s = raw.decode("ascii")
        except UnicodeDecodeError:
            raise BadPolicy("%s: non-ascii name at 0x%x: %r"
                            % (self.tag, self.p - ln, raw[:40]))
        if any(ord(c) < 0x21 or ord(c) > 0x7E for c in s):
            raise BadPolicy("%s: control char in name at 0x%x: %r"
                            % (self.tag, self.p - ln, raw[:40]))
        return s


def read_ebitmap(r):
    """返回 (start_off, end_off, highbit, blocks{startbit:map})"""
    start = r.p
    mapunit = r.u32()
    highbit = r.u32()
    count = r.u32()
    if mapunit != 64:
        raise BadPolicy("%s: ebitmap mapunit %d at 0x%x" % (r.tag, mapunit, start))
    if count > 1 << 21:
        raise BadPolicy("%s: ebitmap count %d at 0x%x" % (r.tag, count, start))
    blocks = {}
    for _ in range(count):
        sb = r.u32()
        mp = r.u64()
        if sb & 63:
            raise BadPolicy("%s: ebitmap unaligned startbit %d" % (r.tag, sb))
        blocks[sb] = mp
    return start, r.p, highbit, blocks


def write_ebitmap(bits):
    bits = sorted(set(int(b) for b in bits))
    if not bits:
        return struct.pack("<III", 64, 0, 0)
    if bits[0] < 0:
        raise ValueError("negative bit")
    highbit = ((bits[-1] + 1) + 63) // 64 * 64
    blocks = {}
    for b in bits:
        sb = (b // 64) * 64
        blocks[sb] = blocks.get(sb, 0) | (1 << (b % 64))
    out = [struct.pack("<III", 64, highbit, len(blocks))]
    for sb in sorted(blocks):
        if sb > highbit - 64:
            raise ValueError("startbit beyond highbit")
        out.append(struct.pack("<IQ", sb, blocks[sb]))
    return b"".join(out)


def ebitmap_bits(blocks):
    out = []
    for sb, mp in blocks.items():
        i = 0
        while mp:
            if mp & 1:
                out.append(sb + i)
            mp >>= 1
            i += 1
    return sorted(out)


# ---------------------------------------------------------------- constraints
def read_cons(r, ncons, allowxtarget, ver):
    for _ in range(ncons):
        r.u32()                     # permissions
        nexpr = r.u32()
        if nexpr == 0 or nexpr > 4096:
            raise BadPolicy("%s: nexpr %d at 0x%x" % (r.tag, nexpr, r.p))
        depth = -1
        for _ in range(nexpr):
            et = r.u32()
            attr = r.u32()
            r.u32()                 # op
            if et == CEXPR_NOT:
                if depth < 0:
                    raise BadPolicy("%s: NOT at depth %d" % (r.tag, depth))
            elif et in (CEXPR_AND, CEXPR_OR):
                if depth < 1:
                    raise BadPolicy("%s: AND/OR at depth %d" % (r.tag, depth))
                depth -= 1
            elif et == CEXPR_ATTR:
                depth += 1
            elif et == CEXPR_NAMES:
                if not allowxtarget and (attr & CEXPR_XTARGET):
                    raise BadPolicy("%s: XTARGET in av constraint" % r.tag)
                depth += 1
                read_ebitmap(r)                    # e->names
                if ver >= 29:                      # POLICYDB_VERSION_CONSTRAINT_NAMES
                    read_ebitmap(r)                # type_set.types
                    read_ebitmap(r)                # type_set.negset
                    r.u32()                        # type_set.flags
            else:
                raise BadPolicy("%s: expr_type %d at 0x%x" % (r.tag, et, r.p))
            if depth >= CEXPR_MAXDEPTH:
                raise BadPolicy("%s: depth overflow" % r.tag)
        if depth != 0:
            raise BadPolicy("%s: depth %d != 0 at 0x%x" % (r.tag, depth, r.p))


def read_perm(r):
    ln = r.u32()
    r.u32()                         # value
    return r.name(ln)


def read_common(r, ver):
    ln, _val, _nprim, nel = r.u32(), r.u32(), r.u32(), r.u32()
    if nel > 4096:
        raise BadPolicy("%s: common nel %d" % (r.tag, nel))
    name = r.name(ln)
    perms = [read_perm(r) for _ in range(nel)]
    return name, perms


def read_class(r, ver):
    ln, ln2, _val, _pnprim, nel, ncons = (r.u32(), r.u32(), r.u32(),
                                          r.u32(), r.u32(), r.u32())
    if nel > 8192 or ncons > 8192:
        raise BadPolicy("%s: class nel/ncons %d/%d" % (r.tag, nel, ncons))
    name = r.name(ln)
    comkey = r.name(ln2) if ln2 else None
    perms = [read_perm(r) for _ in range(nel)]
    read_cons(r, ncons, False, ver)
    if ver >= 19:                   # POLICYDB_VERSION_VALIDATETRANS
        nxt = r.u32()
        if nxt > 8192:
            raise BadPolicy("%s: validatetrans ncons %d" % (r.tag, nxt))
        read_cons(r, nxt, True, ver)
    if ver >= 27:                   # POLICYDB_VERSION_NEW_OBJECT_DEFAULTS
        r.u32(); r.u32(); r.u32()
    if ver >= 28:                   # POLICYDB_VERSION_DEFAULT_TYPE
        r.u32()
    return name, comkey, perms


def read_role(r, ver):
    ln, val = r.u32(), r.u32()
    if ver >= 24:                   # POLICYDB_VERSION_BOUNDARY
        r.u32()
    name = r.name(ln)
    read_ebitmap(r)                 # dominates
    read_ebitmap(r)                 # types
    return name, val


def read_type(r, ver):
    ln, val, prop = r.u32(), r.u32(), r.u32()
    bounds = r.u32()
    name = r.name(ln)
    return name, val, prop, bounds


# --------------------------------------------------------------------- whole
def parse_policy(buf, want_types=True, verbose=False):
    r = Reader(buf, 0, "hdr")
    magic = r.u32()
    slen = r.u32()
    if magic != MAGIC:
        raise BadPolicy("magic 0x%x != 0x%x" % (magic, MAGIC))
    if slen != len(POLICYDB_STRING):
        raise BadPolicy("policy string len %d" % slen)
    s = r.take(slen)
    if s != POLICYDB_STRING:
        raise BadPolicy("policy string %r" % s)
    ver, config, sym_num, ocon_num = r.u32(), r.u32(), r.u32(), r.u32()
    if sym_num != 8 or ocon_num != 7:
        raise BadPolicy("sym_num/ocon_num %d/%d" % (sym_num, ocon_num))
    if not (15 <= ver <= 33):
        raise BadPolicy("policyvers %d" % ver)

    pcaps = read_ebitmap(r)
    perm = read_ebitmap(r)
    out = dict(version=ver, config=config, sym_num=sym_num, ocon_num=ocon_num,
               policycaps=pcaps, permissive=perm, types=[], commons=[], classes=[],
               roles=[], type_table=(None, None))

    for i in range(sym_num):
        nprim = r.u32()
        nel = r.u32()
        if nel > 200000:
            raise BadPolicy("symtab %d nel %d at 0x%x" % (i, nel, r.p))
        start = r.p
        if i == 0:
            for _ in range(nel):
                out["commons"].append(read_common(r, ver))
        elif i == 1:
            for _ in range(nel):
                out["classes"].append(read_class(r, ver))
        elif i == 2:
            for _ in range(nel):
                out["roles"].append(read_role(r, ver))
        elif i == 3:
            for _ in range(nel):
                out["types"].append(read_type(r, ver))
            out["type_table"] = (start, r.p, nprim, nel)
        else:
            # users/bools/levels/cats: 本步不需要，标记位置即停
            out["stop_after_types"] = (r.p, i, nprim, nel)
            break
        if verbose:
            print("  symtab[%d] nprim=%d nel=%d  0x%x..0x%x" %
                  (i, nprim, nel, start, r.p))
    return out


def check_types(info, verbose=True):
    """类型表自检：primary 值必须稠密覆盖 1..nprim，名字唯一、prop 合法。

    prop 语义（policydb.h）: 1=primary, 2=attribute, 3=两者。
    prop==0 的条目是 libsepol 写出来的 **typealias**（内核侧 primary/attribute
    都是 0，只占名字，值等于被别名的主类型），内核 type_index 会忽略它，
    因此永远不可能出现在 scontext->type 里，与本补丁无关。
    """
    t0, t1, nprim, nel = info["type_table"]
    types = info["types"]
    if len(types) != nel:
        raise BadPolicy("type entries %d != nel %d" % (len(types), nel))
    names, vals = {}, {}
    prim, attr_only, both, alias = 0, 0, 0, 0
    for name, val, prop, bounds in types:
        if name in names:
            raise BadPolicy("duplicate type name %s" % name)
        names[name] = val
        if prop > 3:
            raise BadPolicy("type %s bad prop %d" % (name, prop))
        if prop & TYPEDATUM_PRIMARY:
            if val in vals:
                raise BadPolicy("duplicate primary value %d (%s/%s)"
                                % (val, vals[val], name))
            if not (1 <= val <= nprim):
                raise BadPolicy("type %s value %d out of 1..%d" % (name, val, nprim))
            vals[val] = name
            prim += 1
            if prop & TYPEDATUM_ATTRIBUTE:
                both += 1
        elif prop & TYPEDATUM_ATTRIBUTE:
            attr_only += 1
        else:
            alias += 1
        if bounds > nprim:
            raise BadPolicy("type %s bounds %d > nprim %d" % (name, bounds, nprim))
    exp = set(range(1, nprim + 1))
    got = set(vals)
    if got != exp:
        miss = sorted(exp - got)[:8]
        extra = sorted(got - exp)[:8]
        raise BadPolicy("primary values not dense 1..%d (missing %s, extra %s)"
                        % (nprim, miss, extra))
    if verbose:
        print("  types: nprim=%d nel=%d  primary_only=%d primary+attr=%d "
              "attr_only=%d alias=%d  primary_slots=%d"
              % (nprim, nel, prim - both, both, attr_only, alias, prim))
        print("  type table 0x%x..0x%x (%d bytes)" % (t0, t1, t1 - t0))
    return vals, names


def patch(buf, bits, verbose=True):
    info = parse_policy(buf, verbose=verbose)
    t0, t1, nprim, nel = info["type_table"]
    pstart, pend, _hb, _blocks = info["permissive"]
    old = buf[pstart:pend]
    new = write_ebitmap(bits)
    if verbose:
        print("  permissive ebitmap: 0x%x..0x%x (%d B) -> %d B, %d bits"
              % (pstart, pend, pend - pstart, len(new), len(set(bits))))
    patched = buf[:pstart] + new + buf[pend:]
    delta = len(new) - len(old)
    # 自检：重新解析补丁后的文件，类型表必须完全一致，尾部必须逐字节相同
    info2 = parse_policy(patched, verbose=False)
    if [t[0] for t in info2["types"]] != [t[0] for t in info["types"]]:
        raise BadPolicy("post-patch type names differ")
    if [t[1] for t in info2["types"]] != [t[1] for t in info["types"]]:
        raise BadPolicy("post-patch type values differ")
    t2 = info2["type_table"][1]
    if t2 != t1 + delta:
        raise BadPolicy("post-patch type table end %d != %d" % (t2, t1 + delta))
    if patched[t2:] != buf[t1:]:
        raise BadPolicy("post-patch tail not byte-identical")
    got = ebitmap_bits(info2["permissive"][3])
    if got != sorted(set(int(b) for b in bits)):
        raise BadPolicy("post-patch permissive bits mismatch: %s" % got)
    return patched, info, delta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--patch-all", metavar="OUT")
    ap.add_argument("--patch-all-with-attrs", metavar="OUT",
                    help="连 383 个 attribute 值一起置位（内核接受，libsepol 校验拒绝）")
    ap.add_argument("--patch-types", nargs=2, metavar=("NAMES", "OUT"))
    ap.add_argument("--json", metavar="OUT")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    buf = open(a.policy, "rb").read()
    print("file %s  %d bytes  sha256=%s" %
          (a.policy, len(buf), hashlib.sha256(buf).hexdigest()))
    info = parse_policy(buf)
    vals, names = check_types(info, verbose=not a.quiet)
    pb = ebitmap_bits(info["permissive"][3])
    print("  policyvers=%d config=0x%x  policycaps_high=%d permissive_bits_existing=%d"
          % (info["version"], info["config"], info["policycaps"][2], len(pb)))
    print("  classes=%d commons=%d roles=%d"
          % (len(info["classes"]), len(info["commons"]), len(info["roles"])))

    if a.list:
        prim = sorted((v, n) for n, v, p, b in info["types"] if p & 1)
        print("  primary types: %d" % len(prim))
        for v, n in prim:
            print("    %5d %s" % (v, n))
    if a.json:
        import json
        dump = dict(version=info["version"], config=info["config"],
                    type_table=list(info["type_table"]),
                    permissive_bits=pb,
                    types=[dict(name=n, value=v, prop=p, bounds=b)
                           for n, v, p, b in info["types"]])
        open(a.json, "w").write(json.dumps(dump, indent=1))
        print("  -> %s" % a.json)

    if a.patch_all:
        # 只要 libsepol 认定的"真类型"(prop==1)：上下文里能出现的 type 值就是这些。
        prim = sorted({v for n, v, p, b in info["types"]
                       if p == TYPEDATUM_PRIMARY})
        out, info2, delta = patch(buf, prim)
        open(a.patch_all, "wb").write(out)
        print("  wrote %s  %d bytes (+%d)  bits=%d  sha256=%s"
              % (a.patch_all, len(out), delta, len(prim),
                 hashlib.sha256(out).hexdigest()))

    if a.patch_all_with_attrs:
        prim = sorted({v for n, v, p, b in info["types"]
                       if p & TYPEDATUM_PRIMARY})
        out, info2, delta = patch(buf, prim)
        open(a.patch_all_with_attrs, "wb").write(out)
        print("  wrote %s  %d bytes (+%d)  bits=%d  sha256=%s"
              % (a.patch_all_with_attrs, len(out), delta, len(prim),
                 hashlib.sha256(out).hexdigest()))

    if a.patch_types:
        want = [s.strip() for s in a.patch_types[0].split(",") if s.strip()]
        vals2 = {}
        for n, v, p, b in info["types"]:
            if p & TYPEDATUM_PRIMARY:
                vals2[n] = v
        bits = []
        for w in want:
            if w not in vals2:
                raise SystemExit("no primary type named %r" % w)
            bits.append(vals2[w])
        out, info2, delta = patch(buf, bits)
        open(a.patch_types[1], "wb").write(out)
        print("  types=%s bits=%s" % (want, bits))
        print("  wrote %s  %d bytes (+%d)  sha256=%s"
              % (a.patch_types[1], len(out), delta,
                 hashlib.sha256(out).hexdigest()))


if __name__ == "__main__":
    main()
