#!/usr/bin/env python3
"""AUD-017 independent reference of MHFE 0.7.0 for mhfe-core, written from the specification alone.

    python3 reference.py [--repo DIR] [--probe BIN] [--seed N]

--repo is the root of mhfe_core (default: the current folder); --probe is the compiled probe of
probe.rs, relative to the repository root. Without --probe only the published vectors are compared
with this reference. Python's hashlib and hmac are the only cryptography, `cryptography` only gives
Argon2id for the native engine at 64 to 1024 KiB. Exits 1 on any mismatch.
"""
import argparse, collections, glob, gzip, hashlib, hmac, itertools, json, os, random, subprocess, sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=".")
ap.add_argument("--probe")
ap.add_argument("--seed", type=int, default=17)
A = ap.parse_args()
os.chdir(A.repo)
SPEC = "tests/spec/"
UCD = "../multi-chain-wallet-tools/test/fixtures/unicode18/UnicodeData.txt.gz"
UCD_SHA = "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950"
rnd = random.Random(A.seed)
count, bad = collections.Counter(), []
sha = lambda b: hashlib.sha256(b).digest()
be = lambda n: n.to_bytes(4, "big")
def same(kind, got, want, what=""):
    count[kind] += 1
    if got != want:
        bad.append((kind, what, got, want))
def load(p): return json.load(open(SPEC + "vectors/" + p))

# ---- BIP39 and reading words
WORDS = open(SPEC + "scripts/bip39-english.txt").read().split()
assert len(WORDS) == 2048
NUM = {w: i for i, w in enumerate(WORDS)}
LENS = [12, 15, 18, 21, 24]
def numbers(ent):
    n = len(ent) * 8
    v = int.from_bytes(ent, "big") << n // 32 | sha(ent)[0] >> 8 - n // 32
    c = (n + n // 32) // 11
    return [v >> 11 * (c - 1 - i) & 2047 for i in range(c)]
def phrase(ent): return " ".join(WORDS[i] for i in numbers(ent))
def entropy(nums):
    """The entropy, or None for a wrong checksum."""
    v = 0
    for x in nums: v = v << 11 | x
    cs = len(nums) // 3
    ent = (v >> cs).to_bytes(len(nums) // 3 * 4, "big")
    return ent if numbers(ent) == list(nums) else None
ent_of = lambda text: entropy([NUM[w] for w in text.split()])
def lower_ascii(t): return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in t)
def read_word(t):
    t = lower_ascii(t)
    if t in NUM: return t
    if len(t) < 4: return None
    m = [w for w in WORDS if w.startswith(t)]
    return m[0] if len(m) == 1 else None
WHITE = set("\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000") | {chr(c) for c in range(0x2000, 0x200B)}
def tokens(text):
    out, cur = [], ""
    for c in text + " ":
        if c in WHITE:
            if cur: out.append(cur)
            cur = ""
        else: cur += c
    return out
def read_phrase(text):
    t = tokens(text)
    if len(t) not in LENS: return "InvalidWordCount { words: %d }" % len(t)
    w = [read_word(x) for x in t]
    if None in w: return "UnknownWord { position: %d }" % (w.index(None) + 1)
    if entropy([NUM[x] for x in w]) is None: return "InvalidChecksum"
    return "%d %s" % (len(w), " ".join(w))

# ---- packing
def pack(e): return e + sha(e)[:32 - len(e)]
def detected(x): return [n for n in LENS[:4] if x[n // 3 * 4:] == sha(x[:n // 3 * 4])[:32 - n // 3 * 4]]

# ---- Unicode 18: stabilized NFKD from UnicodeData.txt
raw = gzip.open(UCD).read()
assert hashlib.sha256(raw).hexdigest() == UCD_SHA, "UnicodeData.txt"
ASSIGNED, CC, CCC, DEC = set(), set(), {}, {}
first = None
for line in raw.decode().splitlines():
    f = line.split(";"); cp = int(f[0], 16)
    rng = range(first, cp + 1) if f[1].endswith("Last>") else [cp]
    if f[1].endswith("First>"): first = cp
    if f[2] != "Cs": ASSIGNED.update(rng)
    if f[2] == "Cc": CC.add(cp)
    if f[3] != "0": CCC[cp] = int(f[3])
    if f[5]: DEC[cp] = [int(x, 16) for x in f[5].split() if x[0] != "<"]
def dec(cp):
    if 0xAC00 <= cp <= 0xD7A3:
        s = cp - 0xAC00
        return [0x1100 + s // 588, 0x1161 + s % 588 // 28] + ([0x11A7 + s % 28] if s % 28 else [])
    return [y for x in DEC[cp] for y in dec(x)] if cp in DEC else [cp]
def nfkd(text):
    out, run = [], []
    for cp in (y for c in text for y in dec(ord(c))):
        if CCC.get(cp, 0): run.append(cp); continue
        out += sorted(run, key=CCC.get) + [cp]; run = []
    return "".join(map(chr, out + sorted(run, key=CCC.get)))
def encode_password(p):
    if any(ord(c) in CC or c in "\u2028\u2029" for c in p): return "ForbiddenCharacter"
    if any(ord(c) not in ASSIGNED for c in p): return "UnassignedCharacter"
    b = nfkd(p).encode()
    if not b: return "EmptyPassword"
    return "PasswordTooLong { bytes: %d }" % len(b) if len(b) > 1024 else b.hex()

# ---- suites
ID = {3: b"MHFE-BIP39-256-EXPERIMENTAL-3", 4: b"MHFE-BIP39-LP-EXPERIMENTAL-4"}
mem = lambda m: (2 + m % 2) * 2 ** (20 + m // 2)
passes = lambda p: 12 * (p + 1)
def stand_in(p, s, m, t):
    """The probe's stand-in for Argon2id."""
    M = 2 ** 64 - 1; h = 0xcbf29ce484222325; k = b""
    for b in p + s + be(m) + be(t): h = (h ^ b) * 0x100000001b3 & M
    for _ in range(4):
        h = (h ^ h >> 29) * 0x9E3779B97F4A7C15 & M; k += h.to_bytes(8, "big")
    return k
def round_mask(suite, i, r, pim, lvl, kdf, ent):
    tail = be(lvl) + be(pim) + (be(ent) if suite == 4 else b"") + be(i) + r
    si = ID[suite] + b"/ROUND-SALT" + tail; mi = ID[suite] + b"/ROUND-MASK" + tail
    s = hashlib.blake2b(si, digest_size=32).digest()[:16]
    k = kdf(s)
    m = hmac.new(k, mi, hashlib.sha256).digest()[:len(r)]
    return m, dict(salt_input_hex=si.hex(), salt_hex=s.hex(), argon2_key_hex=k.hex(), mask_input_hex=mi.hex(), mask_hex=m.hex())
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
def perm(suite, x, pim, lvl, kdf, inverse=False):
    h = len(x) // 2; l, r = x[:h], x[h:]; rec = []
    for i in (range(11, -1, -1) if inverse else range(12)):
        before = l.hex(), r.hex()
        if inverse:
            m, d = round_mask(suite, i, l, pim, lvl, kdf, len(x) * 8); l, r = xor(r, m), l
        else:
            m, d = round_mask(suite, i, r, pim, lvl, kdf, len(x) * 8); l, r = r, xor(l, m)
        rec.append(dict(round=i, left_before_hex=before[0], right_before_hex=before[1], left_after_hex=l.hex(), right_after_hex=r.hex(), **d))
    return l + r, rec
def readings(x, suite, stated):
    """The length rules, in the order of the specification's lists."""
    n = len(x) // 4 * 3
    if suite == 4: return [(n, False)]
    d = detected(x); short = [(w, True) for w in d]; full = [(24, False)]
    if stated is None: return short if len(d) == 1 else short + full if d else full
    if stated in d: return [(stated, True)]
    if stated != 24: return readings(x, 3, None) if d else "VerifierMismatch"
    return short + full
def admitted(n, stated, suite):
    if suite is not None and suite != (3 if n == 24 else 4): return "SuiteNotAdmitted { container_words: %d }" % n
    if stated is not None and stated not in LENS: return "InvalidWordCount { words: %d }" % stated
    if stated is not None and n != 24 and stated != n: return "LengthNotAdmitted { container_words: %d }" % n

# ---- MHFE-REPAIR-1
EXP, LOG = [0] * 4094, {}
v = 1
for i in range(2047):
    EXP[i] = EXP[i + 2047] = v; LOG[v] = i; v <<= 1
    if v & 2048: v ^= 0b100000000101
mul = lambda a, b: EXP[LOG[a] + LOG[b]] if a and b else 0
inv = lambda a: EXP[-LOG[a] % 2047]
def pmul(a, b):
    o = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b): o[i + j] ^= mul(x, y)
    return o
def generator(k):
    g = [1]
    for i in range(1, k + 1): g = pmul(g, [1, EXP[i]])
    return g
def parity(d, k):
    r, g = list(d) + [0] * k, generator(k)
    for i in range(len(d)):
        q = r[i]
        for j, c in enumerate(g): r[i + j] ^= mul(q, c)
    return r[-k:]
def solve(m, y):
    """One solution of m x = y over the field, or None unless it is unique."""
    m = [r[:] + [b] for r, b in zip(m, y)]; n = len(m[0]) - 1; row = 0
    for c in range(n):
        p = next((i for i in range(row, len(m)) if m[i][c]), None)
        if p is None: return None
        m[row], m[p] = m[p], m[row]; q = inv(m[row][c]); m[row] = [mul(q, z) for z in m[row]]
        for i in range(len(m)):
            if i != row and m[i][c]:
                q = m[i][c]; m[i] = [z ^ mul(q, w) for z, w in zip(m[i], m[row])]
        row += 1
    return None if any(r[-1] for r in m[row:]) else [r[-1] for r in m[:n]]
def syndromes(w, k):
    out = []
    for i in range(1, k + 1):
        s = 0
        for x in w: s = mul(s, EXP[i]) ^ x
        out.append(s)
    return out
def correct(word, erased, k):
    """The codeword within 2e + s <= k by Peterson's equations (not the crate's method), or None."""
    n = len(word); w = [0 if i in erased else x for i, x in enumerate(word)]
    s = syndromes(w, k); loc = lambda i: EXP[n - 1 - i]
    gamma = [1]
    for i in erased: gamma = pmul(gamma, [loc(i), 1])  # highest degree first: product of (1 + X x)
    gamma = gamma[::-1]  # lowest degree first
    t = [0] * k
    for i in range(k):
        for j, g in enumerate(gamma):
            if j <= i: t[i] ^= mul(g, s[i - j])
    t = t[len(erased):]  # syndromes of the errors alone
    if len(erased) > k: return None
    for e in range((k - len(erased)) // 2 + 1):
        if e:
            lam = solve([[t[i + e - 1 - j] for j in range(e)] for i in range(len(t) - e)], [t[i + e] for i in range(len(t) - e)])
            if lam is None: continue
            places = [i for i in range(n) if i not in erased and not evaluate([1] + lam, inv(loc(i)))]
            if len(places) != e: continue
        else: places = []
        at = sorted(set(erased) | set(places))
        vals = solve([[EXP[(n - 1 - p) * i % 2047] for p in at] for i in range(1, k + 1)], s) if at else [] if not any(s) else None
        if vals is None: continue
        c = w[:]
        for p, x in zip(at, vals): c[p] ^= x
        if not any(syndromes(c, k)): return c
    return None
def evaluate(low_first, x):
    o = 0
    for c in reversed(low_first): o = mul(o, x) ^ c
    return o
def repair(written, card):
    a, b = tokens(written), tokens(card); n, k = len(a), len(b)
    if n not in LENS: return "ContainerWordCount { words: %d }" % n
    if k not in (2, 4, 6, 8): return "CardWordCount { words: %d }" % k
    r = [read_word(t) for t in a + b]; er = [i for i, w in enumerate(r) if w is None]
    c = correct([NUM[w] if w else 0 for w in r], er, k)
    if c is None or entropy(c[:n]) is None: return "NotPossible"
    ch = ["%s:%d:%s:%s" % (str(i >= n).lower(), i - n + 1 if i >= n else i + 1, r[i] or "?", WORDS[c[i]]) for i in range(n + k) if r[i] is None or NUM[r[i]] != c[i]]
    return " ".join(WORDS[x] for x in c[:n]) + "|" + ",".join(ch)

# ---- MHFE-PASSWORD-CHECK-1
eff = open("vendor/eff-large-wordlist/eff_large_wordlist.txt", "rb").read()
assert sha(eff).hex() == "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
EFF = [l.split("\t")[1] for l in eff.decode().splitlines()]
EIX = {w: i for i, w in enumerate(EFF)}
W = [1, 5, 7, 11, 13]
cw = lambda d: sum(a * b for a, b in zip(W, d)) % 7776
def fit(ix, at):
    if at == 5: return cw(ix[:5])
    rest = sum(w * d for j, (w, d) in enumerate(zip(W, ix)) if j != at)
    return (ix[5] - rest) * pow(W[at], -1, 7776) % 7776
def check(p):
    t = p.split(" ")
    if len(t) != 6: return "NotApplicable"
    ix = [EIX.get(x) for x in t]; e = [i for i, x in enumerate(ix) if x is None]
    if len(e) > 1: return "NotApplicable"
    if e: return "%d %s" % (e[0] + 1, EFF[fit(ix, e[0])])
    return "Fits" if cw(ix[:5]) == ix[5] else " ".join(EFF[fit(ix, i)] for i in range(6))

# ---- MHFE-WALLET-CHECK-SEED-1
def seed(text, q): return hashlib.pbkdf2_hmac("sha512", text.encode(), b"mnemonic" + nfkd(q).encode(), 2048)
def wallet_digest(s): return sha(b"MHFE-WALLET-CHECK-SEED-1" + be(256) + s)
def wallet(text, q):
    s = seed(text, q)
    return s.hex() + (" Some(%s)" % str(wallet_digest(s)[:2] == b"\0\0").lower() if len(text.split()) == 24 else " None")

# ==== the published vectors against this reference
FILES = [(3, f) for f in sorted(glob.glob(SPEC + "vectors/suite3/*.json"))] + [(4, f) for f in sorted(glob.glob(SPEC + "vectors/suite4/*.json"))]
TR = [(s, json.load(open(f))) for s, f in FILES if "-cases" not in f]
for s, t in TR:
    i, name = t["inputs"], t["name"]; e = ent_of(i["phrase"]); x = pack(e) if s == 3 else e
    same("vector P_enc", encode_password(i["password"]), i["password_nfkd_utf8_hex"], name)
    same("vector state", x.hex(), t["packing" if s == 3 else "state"]["state_hex"], name)
    same("vector cost", (mem(i["memory_level"]), passes(i["pim"])), (t["argon2"]["memory_kib"], t["argon2"]["passes"]), name)
    for way in ("encryption", "decryption"):
        keys = {r["salt_hex"]: bytes.fromhex(r["argon2_key_hex"]) for r in t[way]["rounds"]}
        start = bytes.fromhex(t[way]["input_state_hex"])
        try: y, rec = perm(s, start, i["pim"], i["memory_level"], lambda salt: keys[salt.hex()], way == "decryption")
        except KeyError as k: bad.append(("vector round", name, "salt", str(k))); continue
        for a, b in zip(rec, t[way]["rounds"], strict=True): same("vector round", a, b, name)
        same("vector output state", y.hex(), t[way]["output_state_hex"], name)
        if way == "encryption": same("vector container", phrase(y), t["container"], name)
        else:
            got = [dict(words=n, verified=v, phrase=phrase(y[:n // 3 * 4])) for n, v in readings(y, s, None)]
            same("vector readings", got, t["recovery"] if s == 3 else [t["recovery"]], name)
for c in load("suite3/validation-cases.json")["length_detection"]:
    same("vector detection", detected(bytes.fromhex(c["state_hex"])), c["matching_short_lengths"], c["id"])
wc = load("profiles/wallet-check.json")
for c in wc["cases"]:
    d = wallet_digest(seed(c["mnemonic"], c["bip39_passphrase"]))
    same("vector wallet digest", (d.hex(), d[:2] == b"\0\0"), (c["digest_hex"], c["passes"]), c["id"])
rw = load("profiles/repair-words.json")
for c in rw["cases"]:
    for k, w in c["repair_words"].items(): same("vector card", " ".join(WORDS[x] for x in parity([NUM[y] for y in c["container"].split()], int(k))), w, c["id"])
for k, g in {2: [1, 6, 8], 4: [1, 30, 216, 960, 1024], 6: [1, 126, 1181, 1719, 2029, 1077, 1034], 8: [1, 510, 1509, 1770, 1837, 850, 1339, 600, 680]}.items(): same("spec generator", generator(k), g)
pc = load("profiles/password-check-word.json")
for c in pc["cases"]: same("vector check word", check(c["password"]), "Fits", c["password"])
for c in pc["erasures"]: same("vector erasure", check(c["input"]), "%d %s" % (c["position"], c["recovered"]), c["id"])

# ==== the crate, through the probe, against this reference
ASK = []
def ask(kind, want, *f): ASK.append((kind, want, "\t".join(map(str, f))))
hx = lambda t: t.encode().hex()
def random_text(n):
    pools = [range(0x20, 0x7F), range(0xC0, 0x250), range(0x300, 0x370), range(0xAC00, 0xD7A4), range(0xF900, 0xFB50), range(0x1100, 0x1200), sorted(CCC), sorted(DEC)]
    return "".join(chr(rnd.choice(rnd.choice(pools))) for _ in range(n))
def log_of(rec, p, m, t): return ",".join("%s:%s:%d:%d" % (p, r["salt_hex"], m, t) for r in rec)
def enc(suite, pim, lvl, pw, e, kdf=None, br=0, bu=0, fail=0):
    """The whole answer of a creation: outcome, callbacks and engine calls."""
    p = encode_password(pw); m, t = mem(lvl), passes(pim); f = kdf or (lambda s: stand_in(bytes.fromhex(p), s, m, t))
    if suite == 4 and len(e) == 32: return "SameLengthNeedsShortPhrase||"
    x = pack(e) if suite == 3 else e; y, a = perm(suite, x, pim, lvl, f); z, b = perm(suite, y, pim, lvl, f, True); assert z == x
    ev, calls = "", []
    for n, r in enumerate(a + b, 1):
        if n == 13:
            ev += "[%s]," % phrase(y)
            if bu: return "Break|%s|%s" % (ev, log_of(calls, p, m, t))
        ev += "%d/24," % n
        if n == br: return "Break|%s|%s" % (ev, log_of(calls, p, m, t))
        calls.append(r)
        if n == fail: return "Argon2Failed { code: -7 }|%s|%s" % (ev, log_of(calls, p, m, t))
    return "%s|%s|%s" % (phrase(y), ev, log_of(calls, p, m, t))
def dcr(pim, lvl, pw, y, stated, suite, br=0, fail=0, again="same", kdf=None):
    n = len(y) // 4 * 3; no = admitted(n, stated, suite); s = 3 if n == 24 else 4
    if no: return no + "||"
    p = encode_password(pw); m, t = mem(lvl), passes(pim)
    x, rec = perm(s, y, pim, lvl, kdf or (lambda q: stand_in(bytes.fromhex(p), q, m, t)), True)
    ev, calls = "", []
    for k, r in enumerate(rec, 1):
        ev += "%d/12," % k
        if k == br: return "Break|%s|%s" % (ev, log_of(calls, p, m, t))
        calls.append(r)
        if k == fail: return "Argon2Failed { code: -7 }|%s|%s" % (ev, log_of(calls, p, m, t))
    st = stated if again == "same" else again
    r = admitted(n, st, None) or readings(x, s, st)
    if not isinstance(r, str): r = ";".join("%d:%s:%s" % (w, str(v).lower(), phrase(x[:w // 3 * 4])) for w, v in r)
    return "%d#%s#%s|%s|%s" % (s, detected(x) if s == 3 else [], r, ev, log_of(calls, p, m, t))
d_ = lambda v: "-" if v is None else v

if A.probe:
    # BIP39: every width, zero, all-high, leading zeros and random; wrong widths
    for nb in (16, 20, 24, 28, 32):
        for e in [bytes(nb), b"\xff" * nb, bytes(nb - 1) + b"\1", b"\x80" + bytes(nb - 1)] + [rnd.randbytes(nb) for _ in range(400)]:
            ask("entropy to phrase", phrase(e) + " " + ",".join(str(n) for n in detected(e + b"" if nb == 32 else pack(e)) if n != nb // 4 * 3), "ent", e.hex())
    for nb in [0, 1, 4, 8, 12, 15, 17, 19, 31, 33, 36, 40, 64]: ask("entropy width refused", "InvalidEntropyLength { bytes: %d }" % nb, "ent", (b"\5" * nb).hex())
    # words: every word, every prefix of every word, and one letter changed or added
    toks = set(WORDS) | {w[:n] for w in WORDS for n in range(1, 9)} | {w.upper() for w in WORDS} | {w + "s" for w in WORDS} | {w[:4] + "x" for w in WORDS}
    toks |= {"?", "1/8", "abandon\0", "\u0430bandon", "aband\u00f6n", "\uff41bandon", "abstracts", "ABOU\u0301", "\u212aick", "\u017fing", "a\u200bct", "-", "act.", "actor,"}
    for t in sorted(toks): w = read_word(t); ask("word", 'Some("%s")' % w if w else "None", "word", hx(t))
    # phrases: spacing, case, cut words, wrong counts, unknown words, checksums
    seps = [" ", "  ", "\t", "\n", "\r\n", "\u00a0", "\u3000", "\u2028", "\x85", "\v", "\u200b", "\ufeff", "\x1c", "\0"]
    for i in range(6000):
        e = rnd.randbytes(rnd.choice([16, 20, 24, 28, 32])); w = phrase(e).split()
        for _ in range(rnd.choice([0, 0, 0, 1, 2])):
            j = rnd.randrange(len(w)); w[j] = rnd.choice([rnd.choice(WORDS), w[j][:3], w[j] + "x", "?", "act", w[j][:4]])
        if rnd.random() < .15: w = w[:-rnd.randint(1, 3)] if rnd.random() < .5 else w + rnd.sample(WORDS, rnd.randint(1, 3))
        w = [x[:max(4, rnd.randint(4, 8))] if rnd.random() < .4 else x for x in w]; w = [x.upper() if rnd.random() < .2 else x.title() if rnd.random() < .2 else x for x in w]
        s = seps if rnd.random() < .3 else seps[:4]
        t = "".join(x + rnd.choice(s) for x in w); t = rnd.choice(["", " ", "\n"]) + (t if rnd.random() < .5 else t.rstrip(" "))
        ask("phrase text", read_phrase(t), "read", hx(t))
    for t in ["", " ", "\n\t", "a " * 100000, "abandon " * 25, "abandon " * 11, "abandon " * 12, "abandon " * 13]: ask("phrase text", read_phrase(t), "read", hx(t))
    # every scalar value as a password, alone, and in a word that shows its reordering
    for cp in range(0x110000):
        if not 0xD800 <= cp < 0xE000: ask("password, one scalar", encode_password(chr(cp)), "pw", hx(chr(cp)))
    for _ in range(30000): p = random_text(rnd.randint(0, 40)); ask("password, random", encode_password(p), "pw", hx(p))
    for p in ["a" * 1023, "a" * 1024, "a" * 1025, "\ufdfa" * 31, "\ufdfa" * 32, "\ufdfa" * 31 + "a", "\ufb01" * 512, "\ufb01" * 513, "\u0301\u0316" * 256, "\u0301\u0316" * 256 + "a", " ", "a\n", "a" * 5000 + "\u0378", "a" * 5000 + "\u0378\0", "a" * 10 ** 6]:
        ask("password, limits", encode_password(p), "pw", hx(p))
    vals = load("suite3/validation-cases.json")["passwords"] + load("unicode18/password-encoding.json")["passwords"]
    for c in vals:
        b = bytes.fromhex(c["input_utf8_hex"]) if "input_utf8_hex" in c else bytes.fromhex(c["repeat_utf8_hex"]) * c["count"]
        try: p = b.decode()
        except UnicodeDecodeError: continue
        ask("password, vectors", encode_password(p), "pw", b.hex())
        if "expected_nfkd_utf8_hex" in c: same("vector password", encode_password(p), c["expected_nfkd_utf8_hex"], c["id"])
    # settings: every level, PIMs around the limits
    for lvl in range(24):
        for pim in (0, 1, 2, 1022, 1023, 1024, 2 ** 32 - 1):
            ask("work factor", "InvalidPim { pim: %d }" % pim if pim > 1023 else "InvalidMemoryLevel { level: %d }" % lvl if lvl > 21 else "%d %d" % (mem(lvl), passes(pim)), "work", pim, lvl)
    # the published transcripts, with their keys, whole
    for s, t in TR:
        i = t["inputs"]; keys = {r["salt_hex"]: r["argon2_key_hex"] for w in ("encryption", "decryption") for r in t[w]["rounds"]}
        ask("setup", "ok", "nokeys")
        for a, b in keys.items(): ask("setup", "ok", "key", a, b)
        f = lambda q, keys=keys: bytes.fromhex(keys[q.hex()])
        ask("transcript, creation", enc(s, i["pim"], i["memory_level"], i["password"], ent_of(i["phrase"]), f), "enc", s, i["pim"], i["memory_level"], hx(i["password"]), hx(i["phrase"]), 0, 0, 0)
        for st in [None] + LENS: ask("transcript, recovery", dcr(i["pim"], i["memory_level"], i["password"], ent_of(t["container"]), st, None, kdf=f), "dec", i["pim"], i["memory_level"], hx(i["password"]), hx(t["container"]), d_(st), "-", 0, 0, d_(st))
    ask("setup", "ok", "nokeys")
    # creations and recoveries with the stand-in: every suite and length, random settings and passwords
    def pwd():
        while True:
            p = random_text(rnd.randint(1, 30))
            if len(encode_password(p)) and encode_password(p)[0] not in "FUEP": return p
    def ask_enc(kind, s, pim, lvl, p, e, *stop): ask(kind, enc(s, pim, lvl, p, e, None, *stop), "enc", s, pim, lvl, hx(p), hx(phrase(e)), *(list(stop) + [0] * 3)[:3])
    def ask_dec(kind, pim, lvl, p, y, st, su, br=0, fail=0, again="same"):
        ask(kind, dcr(pim, lvl, p, y, st, su, br, fail, again), "dec", pim, lvl, hx(p), hx(phrase(y)), d_(st), d_(su), br, fail, d_(st if again == "same" else again))
    def make(s, pim, lvl, p, x): q = bytes.fromhex(encode_password(p)); return perm(s, x, pim, lvl, lambda k: stand_in(q, k, mem(lvl), passes(pim)))[0]
    for _ in range(1500):
        s = rnd.choice([3, 4]); e = rnd.randbytes(rnd.choice([16, 20, 24, 28, 32])); pim, lvl, p = rnd.randint(0, 1023), rnd.randint(0, 21), pwd()
        ask_enc("creation", s, pim, lvl, p, e)
        if s == 4 and len(e) == 32: continue
        y = make(s, pim, lvl, p, pack(e) if s == 3 else e)
        ask_dec("recovery", pim, lvl, p, y, rnd.choice([None] + LENS), None, again=rnd.choice([None, 13, 0] + LENS))
        ask_dec("recovery, wrong password", pim, lvl, pwd(), y, rnd.choice([None] + LENS), None)
    # the length rules on the published ambiguous states, and the admission table whole
    amb = [bytes.fromhex(c["state_hex"]) for c in load("suite3/validation-cases.json")["length_detection"]]
    for x in amb:
        y = make(3, 0, 0, "p", x)
        for st in [None, 0, 11, 13, 25] + LENS:
            for again in [None, 0, 13] + LENS: ask_dec("length rules", 0, 0, "p", y, st if st in LENS else None, None, again=again)
        ask("other lengths", phrase(x) + " " + ",".join(map(str, detected(x))), "ent", x.hex())
        for n in LENS[:4]:
            e = x[:n // 3 * 4]; ask("other lengths", phrase(e) + " " + ",".join(str(k) for k in detected(pack(e)) if k != n), "ent", e.hex())
    for n in LENS:
        y = rnd.randbytes(n // 3 * 4)
        for st in [None, 0, 1, 11, 13, 14, 23, 25, 2 ** 64 - 1] + LENS:
            for su in (None, 3, 4): ask_dec("admission", 0, 0, "p", y, st, su)
    # cancel before every round and when shown, and an engine that fails at every call
    for s, nb in [(3, 16), (3, 32), (4, 16), (4, 28)]:
        e = rnd.randbytes(nb); y = make(s, 0, 0, "p", pack(e) if s == 3 else e)
        for at in range(1, 25): ask_enc("cancel", s, 0, 0, "p", e, at, 0, 0); ask_enc("engine failure", s, 0, 0, "p", e, 0, 0, at)
        ask_enc("cancel", s, 0, 0, "p", e, 0, 1, 0)
        for at in range(1, 13): ask_dec("cancel", 0, 0, "p", y, None, None, at); ask_dec("engine failure", 0, 0, "p", y, None, None, 0, at)
    # cards and repairs: within the bound, at it, one beyond and far beyond; wrong cards
    for n, k in itertools.product(LENS, range(11)):
        for _ in range(8):
            t = phrase(rnd.randbytes(n // 3 * 4)); ask("card", " ".join(WORDS[x] for x in parity([NUM[w] for w in t.split()], k)) if k in (2, 4, 6, 8) else "CardWordCount { words: %d }" % k, "card", hx(t), k)
    for n, k in itertools.product(LENS, (2, 4, 6, 8)):
        shapes = [(e, s) for e in range(k // 2 + 2) for s in range(k + 2) if 2 * e + s <= k + 2]
        for (e, s), _ in itertools.product(shapes, range(12)):
            c = numbers(rnd.randbytes(n // 3 * 4)); r = [WORDS[x] for x in c + parity(c, k)]
            at = rnd.sample(range(n + k), e + s)
            for i in at[:e]: r[i] = rnd.choice([w for w in WORDS if w != r[i]])
            for i in at[e:]: r[i] = rnd.choice(["?", "zzzz", "abstracts", "ab", "\u00e9"])
            r = [w[:4].upper() if w in NUM and rnd.random() < .2 else w for w in r]
            q = " ".join(r[:n]), " ".join(r[n:]); a = repair(*q)
            if 2 * e + s <= k: same("bound holds in the reference", a.split("|")[0], " ".join(WORDS[x] for x in c))
            ask("repair within the bound" if 2 * e + s <= k else "repair beyond the bound", a, "repair", hx(q[0]), hx(q[1]))
        for _ in range(60):  # a card of another container that differs in a few words
            c = numbers(rnd.randbytes(n // 3 * 4)); o = c[:]
            for i in rnd.sample(range(n), rnd.randint(1, k)): o[i] = rnd.randrange(2048)
            q = " ".join(WORDS[x] for x in c), " ".join(WORDS[x] for x in parity(o, k)); ask("repair, foreign card", repair(*q), "repair", hx(q[0]), hx(q[1]))
    z = phrase(bytes(16))
    for q in [("", ""), (z, ""), ("", "a b"), (z, "a"), (z, "a b c"), (z, "a b c d e f g h i"), ("? " * 12, "? ?"), ("? " * 13, "? ?"), (z + " ?", "? ?"), (z, "? ? ? ? ? ? ? ?"), ("? " * 8 + "abandon abandon abandon about", "appear include vicious move uphold tiger song satoshi")]:
        ask("repair, shapes", repair(*q), "repair", hx(q[0]), hx(q[1]))
    # seeds and the wallet check
    for c in wc["cases"]: ask("wallet check", wallet(c["mnemonic"], c["bip39_passphrase"]), "seed", hx(c["mnemonic"]), hx(c["bip39_passphrase"]))
    for q in ["", " ", "\0\n", "\u209d", "\u0378", "\ufdd0", "x" * 5000, "\u0301\u0316" * 300]: ask("wallet check", wallet(z, q), "seed", hx(z), hx(q))
    for _ in range(1500): t, q = phrase(rnd.randbytes(rnd.choice([16, 20, 24, 28, 32]))), random_text(rnd.randint(0, 30)); ask("wallet check", wallet(t, q), "seed", hx(t), hx(q))
    # check words: every list word in every place by erasure, random replacements, shapes
    for i in range(7776):
        d = [rnd.randrange(7776) for _ in range(5)]; at = i % 5; d[at] = i; w = [EFF[x] for x in d + [cw(d)]]
        ask("check word index", "Some(%d)" % cw(d), "cw", *d); ask("check word, fits", "Fits", "check", hx(" ".join(w)))
        for j in {at, 5, rnd.randrange(6)}: r = w[:]; r[j] = "?"; ask("check word, one erased", "%d %s" % (j + 1, w[j]), "check", hx(" ".join(r)))
        r = w[:]; r[rnd.randrange(6)] = rnd.choice(EFF); ask("check word, replaced", check(" ".join(r)), "check", hx(" ".join(r)))
    base = [EFF[x] for x in [0, 1, 2, EIX["yo-yo"], 4]]; base.append(EFF[cw([EIX[x] for x in base])]); f = " ".join(base)
    for p in ["", " ", "     ", f, f + " ", " " + f, f.upper(), f.replace(" ", "\t"), f.replace(" ", "\u00a0"), f.replace("yo-yo", "yoyo"), " ".join(base[:5]), " " + " ".join(base[:5]), " ".join(base[:2]) + "  " + " ".join(base[3:]), "? ? " + " ".join(base[2:]), f + "\n", f.replace("yo-yo", "YO-YO"), "a b c d e f g"]:
        ask("check word, shapes", check(p), "check", hx(p))
    for d in [(7776, 0, 0, 0, 0), (0, 0, 0, 0, 7776), (65535, 0, 0, 0, 0)]: ask("check word index", "None", "cw", *d)
    # the engine's four lanes, version 0x13, no secret and no associated data
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        for kib, t in itertools.product((32, 64, 1000, 1024), (1, 3, 12)):
            p, s = rnd.randbytes(rnd.choice([1, 20, 1024])), rnd.randbytes(16)
            ask("Argon2id, OpenSSL", Argon2id(salt=s, length=32, iterations=t, lanes=4, memory_cost=kib).derive(p).hex(), "native", kib, t, p.hex(), s.hex())
    except ImportError: print("Argon2id not compared: no `cryptography`")
    run = subprocess.run([os.path.abspath(A.probe)], input="\n".join(q for *_, q in ASK) + "\n", capture_output=True, text=True)
    ans = run.stdout.split("\n")[:-1]
    if run.returncode or len(ans) != len(ASK): sys.exit("the probe stopped after %d of %d: %s" % (len(ans), len(ASK), run.stderr[-600:]))
    for (kind, want, q), got in zip(ASK, ans):
        if kind != "setup": same("crate: " + kind, got, want, q[:300])
    # Linux: with no page left for a secret, a refusal of the input still comes first (`probe oom`)
    if sys.platform == "linux":
        O = "OutOfMemory"; I = "InvalidWordCount { words: 13 }"
        rule = {"read count": "InvalidWordCount { words: 2 }", "read unknown": "UnknownWord { position: 1 }", "read checksum": O, "read good": O,
                "entropy 15": "InvalidEntropyLength { bytes: 15 }", "entropy 16": O, "others": O, "pw forbidden": "ForbiddenCharacter",
                "pw unassigned": "UnassignedCharacter", "pw empty": "EmptyPassword", "pw long": "PasswordTooLong { bytes: 2000 }", "pw good": O,
                "card 3": "CardWordCount { words: 3 }", "card 2": O, "repair container": "ContainerWordCount { words: 1 }",
                "repair card": "CardWordCount { words: 1 }", "repair good": O, "seed": O, "enc 24 in suite 4": "SameLengthNeedsShortPhrase", "enc": O,
                "dec suite": "SuiteNotAdmitted { container_words: 12 }", "dec count": I, "dec length": "LengthNotAdmitted { container_words: 12 }",
                "dec": O, "readings 13": I, "readings 12": "VerifierMismatch", "readings": O}
        lines = subprocess.run([os.path.abspath(A.probe), "oom"], capture_output=True, text=True, check=True).stdout.splitlines()
        got = dict(l.split(": ", 1) for l in lines[1:-1])
        for k, w in rule.items(): same("crate: refusal without memory", got.get(k), "Some(%s)" % w, k)
        steps = lines[-1]
        same("crate: creation, page by page", (steps.count("Some(OutOfMemory)") >= 5, steps.count("Some(") - steps.count("Some(OutOfMemory)"), steps.endswith("(24, true, None)]")), (True, 0, True), steps)

for k, n in count.items(): print("%8d  %s" % (n, k))
print("%8d  comparisons, %d mismatches" % (sum(count.values()), len(bad)))
for b in bad[:12]: print("MISMATCH", *(str(x)[:600] for x in b), sep="\n   ")
sys.exit(bool(bad))
