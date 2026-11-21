#!/usr/bin/env python3

import sys
import unittest
import struct
import itertools
import functools
import contextlib
import hashlib
import binascii
from base64 import b64decode as b64
import json
try:
    from math import gcd
except ImportError:
    from fractions import gcd

from eccref import *
from testcrypt import *
from ssh import *
from ca import CertType, make_signature_preimage, sign_cert_via_testcrypt

assert sys.version_info[:2] >= (3,0), "This is Python 3 code"

def unhex(s):
    return binascii.unhexlify(s.replace(" ", "").replace("\n", ""))

def rsa_bare(e, n):
    rsa = rsa_new()
    get_rsa_ssh1_pub(ssh_uint32(nbits(n)) + ssh1_mpint(e) + ssh1_mpint(n),
                     rsa, 'exponent_first')
    return rsa

def find_non_square_mod(p):
    # Find a non-square mod p, using the Jacobi symbol
    # calculation function from eccref.py.
    return next(z for z in itertools.count(2) if jacobi(z, p) == -1)

def fibonacci_scattered(n=10):
    # Generate a list of Fibonacci numbers with power-of-2 indices
    # (F_1, F_2, F_4, ...), to be used as test inputs of varying
    # sizes. Also put F_0 = 0 into the list as a bonus.
    yield 0
    a, b, c = 0, 1, 1
    while True:
        yield b
        n -= 1
        if n <= 0:
            break
        a, b, c = (a**2+b**2, b*(a+c), b**2+c**2)

def fibonacci(n=10):
    # Generate the full Fibonacci sequence starting from F_0 = 0.
    a, b = 0, 1
    while True:
        yield a
        n -= 1
        if n <= 0:
            break
        a, b = b, a+b

def mp_mask(mp):
    # Return the value that mp would represent if all its bits
    # were set. Useful for masking a true mathematical output
    # value (e.g. from an operation that can over/underflow, like
    # mp_sub or mp_anything_into) to check it's right within the
    # ability of that particular mp_int to represent.
    return ((1 << mp_max_bits(mp))-1)

def adjtuples(iterable, n):
    # Return all the contiguous n-tuples of an iterable, including
    # overlapping ones. E.g. if called on [0,1,2,3,4] with n=3 it
    # would return (0,1,2), (1,2,3), (2,3,4) and then stop.
    it = iter(iterable)
    toret = [next(it) for _ in range(n-1)]
    for element in it:
        toret.append(element)
        yield tuple(toret)
        toret[:1] = []

def last(iterable):
    # Return the last element of an iterable, or None if it is empty.
    it = iter(iterable)
    toret = None
    for toret in it:
        pass
    return toret

def le_integer(x, nbits):
    assert nbits % 8 == 0
    return bytes([0xFF & (x >> (8*n)) for n in range(nbits//8)])

def be_integer(x, nbits):
    return bytes(reversed(le_integer(x, nbits)))

def decode_le_integer(s):
    return sum(byte << (8*i) for i,byte in enumerate(s))

@contextlib.contextmanager
def queued_random_data(nbytes, seed):
    hashsize = 512 // 8
    data = b''.join(
        hashlib.sha512("preimage:{:d}:{}".format(i, seed).encode('ascii'))
        .digest() for i in range((nbytes + hashsize - 1) // hashsize))
    data = data[:nbytes]
    random_queue(data)
    yield None
    random_clear()

@contextlib.contextmanager
def queued_specific_random_data(data):
    random_queue(data)
    yield None
    random_clear()

@contextlib.contextmanager
def random_prng(seed):
    random_make_prng('sha256', seed)
    yield None
    random_clear()

def hash_str(alg, message):
    h = ssh_hash_new(alg)
    ssh_hash_update(h, message)
    return ssh_hash_final(h)

def hash_str_iter(alg, message_iter):
    h = ssh_hash_new(alg)
    for string in message_iter:
        ssh_hash_update(h, string)
    return ssh_hash_final(h)

def mac_str(alg, key, message, cipher=None):
    m = ssh2_mac_new(alg, cipher)
    ssh2_mac_setkey(m, key)
    ssh2_mac_start(m)
    ssh2_mac_update(m, "dummy")
    # Make sure ssh_mac_start erases previous state
    ssh2_mac_start(m)
    ssh2_mac_update(m, message)
    return ssh2_mac_genresult(m)

def lcm(a, b):
    return a * b // gcd(a, b)

def get_implementations(alg):
    return get_implementations_commasep(alg).decode("ASCII").split(",")

def get_aes_impls():
    return [impl.rsplit("_", 1)[-1]
            for impl in get_implementations("aes128_cbc")
            if impl.startswith("aes128_cbc_")]

def get_aesgcm_impls():
    return [impl.split("_", 1)[1]
            for impl in get_implementations("aesgcm")
            if impl.startswith("aesgcm_")]

class MyTestBase(unittest.TestCase):
    "Intermediate class that adds useful helper methods."
    def assertEqualBin(self, x, y):
        # Like assertEqual, but produces more legible error reports
        # for random-looking binary data.
        self.assertEqual(binascii.hexlify(x), binascii.hexlify(y))

class mpint(MyTestBase):
    def testCreation(self):
        self.assertEqual(int(mp_new(128)), 0)
        self.assertEqual(int(mp_from_bytes_be(b'ABCDEFGHIJKLMNOP')),
                         0x4142434445464748494a4b4c4d4e4f50)
        self.assertEqual(int(mp_from_bytes_le(b'ABCDEFGHIJKLMNOP')),
                         0x504f4e4d4c4b4a494847464544434241)
        self.assertEqual(int(mp_from_integer(12345)), 12345)
        decstr = '91596559417721901505460351493238411077414937428167'
        self.assertEqual(int(mp_from_decimal_pl(decstr)), int(decstr, 10))
        self.assertEqual(int(mp_from_decimal(decstr)), int(decstr, 10))
        self.assertEqual(int(mp_from_decimal("")), 0)
        # For hex, test both upper and lower case digits
        hexstr = 'ea7cb89f409ae845215822e37D32D0C63EC43E1381C2FF8094'
        self.assertEqual(int(mp_from_hex_pl(hexstr)), int(hexstr, 16))
        self.assertEqual(int(mp_from_hex(hexstr)), int(hexstr, 16))
        self.assertEqual(int(mp_from_hex("")), 0)
        p2 = mp_power_2(123)
        self.assertEqual(int(p2), 1 << 123)
        p2c = mp_copy(p2)
        self.assertEqual(int(p2c), 1 << 123)
        # Check mp_copy really makes a copy, not an alias (ok, that's
        # testing the testcrypt system more than it's testing the
        # underlying C functions)
        mp_set_bit(p2c, 120, 1)
        self.assertEqual(int(p2c), (1 << 123) + (1 << 120))
        self.assertEqual(int(p2), 1 << 123)

    def testBytesAndBits(self):
        x = mp_new(128)
        self.assertEqual(mp_get_byte(x, 2), 0)
        mp_set_bit(x, 2*8+3, 1)
        self.assertEqual(mp_get_byte(x, 2), 1<<3)
        self.assertEqual(mp_get_bit(x, 2*8+3), 1)
        mp_set_bit(x, 2*8+3, 0)
        self.assertEqual(mp_get_byte(x, 2), 0)
        self.assertEqual(mp_get_bit(x, 2*8+3), 0)
        # Currently I expect 128 to be a multiple of any
        # BIGNUM_INT_BITS value we might be running with, so these
        # should be exact equality
        self.assertEqual(mp_max_bytes(x), 128/8)
        self.assertEqual(mp_max_bits(x), 128)

        nb = lambda hexstr: mp_get_nbits(mp_from_hex(hexstr))
        self.assertEqual(nb('00000000000000000000000000000000'), 0)
        self.assertEqual(nb('00000000000000000000000000000001'), 1)
        self.assertEqual(nb('00000000000000000000000000000002'), 2)
        self.assertEqual(nb('00000000000000000000000000000003'), 2)
        self.assertEqual(nb('00000000000000000000000000000004'), 3)
        self.assertEqual(nb('000003ffffffffffffffffffffffffff'), 106)
        self.assertEqual(nb('000003ffffffffff0000000000000000'), 106)
        self.assertEqual(nb('80000000000000000000000000000000'), 128)
        self.assertEqual(nb('ffffffffffffffffffffffffffffffff'), 128)

    def testDecAndHex(self):
        def checkHex(hexstr):
            n = mp_from_hex(hexstr)
            i = int(hexstr, 16)
            self.assertEqual(mp_get_hex(n),
                             "{:x}".format(i).encode('ascii'))
            self.assertEqual(mp_get_hex_uppercase(n),
                             "{:X}".format(i).encode('ascii'))
        checkHex("0")
        checkHex("f")
        checkHex("00000000000000000000000000000000000000000000000000")
        checkHex("d5aa1acd5a9a1f6b126ed416015390b8dc5fceee4c86afc8c2")
        checkHex("ffffffffffffffffffffffffffffffffffffffffffffffffff")

        def checkDec(hexstr):
            n = mp_from_hex(hexstr)
            i = int(hexstr, 16)
            self.assertEqual(mp_get_decimal(n),
                             "{:d}".format(i).encode('ascii'))
        checkDec("0")
        checkDec("f")
        checkDec("00000000000000000000000000000000000000000000000000")
        checkDec("d5aa1acd5a9a1f6b126ed416015390b8dc5fceee4c86afc8c2")
        checkDec("ffffffffffffffffffffffffffffffffffffffffffffffffff")
        checkDec("f" * 512)

    def testComparison(self):
        inputs = [
            "0", "1", "2", "10", "314159265358979", "FFFFFFFFFFFFFFFF",

            # Test over-long versions of some of the same numbers we
            # had short forms of above
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000",

            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000001",

            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000002",

            "0000000000000000000000000000000000000000000000000000000000000000"
            "000000000000000000000000000000000000000000000000FFFFFFFFFFFFFFFF",

            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        ]
        values = [(mp_from_hex(s), int(s, 16)) for s in inputs]
        for am, ai in values:
            for bm, bi in values:
                self.assertEqual(mp_cmp_eq(am, bm) == 1, ai == bi)
                self.assertEqual(mp_cmp_hs(am, bm) == 1, ai >= bi)
                if (bi >> 64) == 0:
                    self.assertEqual(mp_eq_integer(am, bi) == 1, ai == bi)
                    self.assertEqual(mp_hs_integer(am, bi) == 1, ai >= bi)

                # mp_{min,max}{,_into} is a reasonable thing to test
                # here as well
                self.assertEqual(int(mp_min(am, bm)), min(ai, bi))
                self.assertEqual(int(mp_max(am, bm)), max(ai, bi))
                am_small = mp_copy(am if ai<bi else bm)
                mp_min_into(am_small, am, bm)
                self.assertEqual(int(am_small), min(ai, bi))
                am_big = mp_copy(am if ai>bi else bm)
                mp_max_into(am_big, am, bm)
                self.assertEqual(int(am_big), max(ai, bi))

        # Test mp_{eq,hs}_integer in the case where the integer is as
        # large as possible and the bignum contains very few words. In
        # modes where BIGNUM_INT_BITS < 64, this used to go wrong.
        mp10 = mp_new(4)
        mp_copy_integer_into(mp10, 10)
        highbit = 1 << 63
        self.assertEqual(mp_hs_integer(mp10, highbit | 9), 0)
        self.assertEqual(mp_hs_integer(mp10, highbit | 10), 0)
        self.assertEqual(mp_hs_integer(mp10, highbit | 11), 0)
        self.assertEqual(mp_eq_integer(mp10, highbit | 9), 0)
        self.assertEqual(mp_eq_integer(mp10, highbit | 10), 0)
        self.assertEqual(mp_eq_integer(mp10, highbit | 11), 0)

    def testConditionals(self):
        testnumbers = [(mp_copy(n),n) for n in fibonacci_scattered()]
        for am, ai in testnumbers:
            for bm, bi in testnumbers:
                cm = mp_copy(am)
                mp_select_into(cm, am, bm, 0)
                self.assertEqual(int(cm), ai & mp_mask(am))
                mp_select_into(cm, am, bm, 1)
                self.assertEqual(int(cm), bi & mp_mask(am))

                mp_cond_add_into(cm, am, bm, 0)
                self.assertEqual(int(cm), ai & mp_mask(am))
                mp_cond_add_into(cm, am, bm, 1)
                self.assertEqual(int(cm), (ai+bi) & mp_mask(am))

                mp_cond_sub_into(cm, am, bm, 0)
                self.assertEqual(int(cm), ai & mp_mask(am))
                mp_cond_sub_into(cm, am, bm, 1)
                self.assertEqual(int(cm), (ai-bi) & mp_mask(am))

                maxbits = max(mp_max_bits(am), mp_max_bits(bm))
                cm = mp_new(maxbits)
                dm = mp_new(maxbits)
                mp_copy_into(cm, am)
                mp_copy_into(dm, bm)

                self.assertEqual(int(cm), ai)
                self.assertEqual(int(dm), bi)
                mp_cond_swap(cm, dm, 0)
                self.assertEqual(int(cm), ai)
                self.assertEqual(int(dm), bi)
                mp_cond_swap(cm, dm, 1)
                self.assertEqual(int(cm), bi)
                self.assertEqual(int(dm), ai)

                if bi != 0:
                    mp_cond_clear(cm, 0)
                    self.assertEqual(int(cm), bi)
                    mp_cond_clear(cm, 1)
                    self.assertEqual(int(cm), 0)

    def testBasicArithmetic(self):
        testnumbers = list(fibonacci_scattered(5))
        testnumbers.extend([1 << (1 << i) for i in range(3,10)])
        testnumbers.extend([(1 << (1 << i)) - 1 for i in range(3,10)])

        testnumbers = [(mp_copy(n),n) for n in testnumbers]

        for am, ai in testnumbers:
            for bm, bi in testnumbers:
                self.assertEqual(int(mp_add(am, bm)), ai + bi)
                self.assertEqual(int(mp_mul(am, bm)), ai * bi)
                # Cope with underflow in subtraction
                diff = mp_sub(am, bm)
                self.assertEqual(int(diff), (ai - bi) & mp_mask(diff))

                for bits in range(64, 512, 64):
                    cm = mp_new(bits)
                    mp_add_into(cm, am, bm)
                    self.assertEqual(int(cm), (ai + bi) & mp_mask(cm))
                    mp_mul_into(cm, am, bm)
                    self.assertEqual(int(cm), (ai * bi) & mp_mask(cm))
                    mp_sub_into(cm, am, bm)
                    self.assertEqual(int(cm), (ai - bi) & mp_mask(cm))

        # A test cherry-picked from the old bignum test script,
        # involving two numbers whose product has a single 1 bit miles
        # in the air and then all 0s until a bunch of cruft at the
        # bottom, the aim being to test that carry propagation works
        # all the way up.
        ai, bi = 0xb4ff6ed2c633847562087ed9354c5c17be212ac83b59c10c316250f50b7889e5b058bf6bfafd12825225ba225ede0cba583ffbd0882de88c9e62677385a6dbdedaf81959a273eb7909ebde21ae5d12e2a584501a6756fe50ccb93b93f0d6ee721b6052a0d88431e62f410d608532868cdf3a6de26886559e94cc2677eea9bd797918b70e2717e95b45918bd1f86530cb9989e68b632c496becff848aa1956cd57ed46676a65ce6dd9783f230c8796909eef5583fcfe4acbf9c8b4ea33a08ec3fd417cf7175f434025d032567a00fc329aee154ca20f799b961fbab8f841cb7351f561a44aea45746ceaf56874dad99b63a7d7af2769d2f185e2d1c656cc6630b5aba98399fa57, 0xb50a77c03ac195225021dc18d930a352f27c0404742f961ca828c972737bad3ada74b1144657ab1d15fe1b8aefde8784ad61783f3c8d4584aa5f22a4eeca619f90563ae351b5da46770df182cf348d8e23b25fda07670c6609118e916a57ce4043608752c91515708327e36f5bb5ebd92cd4cfb39424167a679870202b23593aa524bac541a3ad322c38102a01e9659b06a4335c78d50739a51027954ac2bf03e500f975c2fa4d0ab5dd84cc9334f219d2ae933946583e384ed5dbf6498f214480ca66987b867df0f69d92e4e14071e4b8545212dd5e29ff0248ed751e168d78934da7930bcbe10e9a212128a68de5d749c61f5e424cf8cf6aa329674de0cf49c6f9b4c8b8cc3
        am = mp_copy(ai)
        bm = mp_copy(bi)
        self.assertEqual(int(mp_mul(am, bm)), ai * bi)

        # A regression test for a bug that came up during development
        # of mpint.c, relating to an intermediate value overflowing
        # its container.
        ai, bi = (2**8512 * 2 // 3), (2**4224 * 11 // 15)
        am = mp_copy(ai)
        bm = mp_copy(bi)
        self.assertEqual(int(mp_mul(am, bm)), ai * bi)

    def testAddInteger(self):
        initial = mp_copy(4444444444444444444444444)

        x = mp_new(mp_max_bits(initial) + 64)

        # mp_{add,sub,copy}_integer_into should be able to cope with
        # any uintmax_t. Test a number that requires more than 32 bits.
        mp_add_integer_into(x, initial, 123123123123123)
        self.assertEqual(int(x), 4444444444567567567567567)
        mp_sub_integer_into(x, initial, 123123123123123)
        self.assertEqual(int(x), 4444444444321321321321321)
        mp_copy_integer_into(x, 123123123123123)
        self.assertEqual(int(x), 123123123123123)

        # mp_mul_integer_into only takes a uint16_t integer input
        mp_mul_integer_into(x, initial, 10001)
        self.assertEqual(int(x), 44448888888888888888888884444)

    def testDivision(self):
        divisors = [1, 2, 3, 2**16+1, 2**32-1, 2**32+1, 2**128-159,
                    141421356237309504880168872420969807856967187537694807]
        quotients = [0, 1, 2, 2**64-1, 2**64, 2**64+1, 17320508075688772935]
        for d in divisors:
            for q in quotients:
                remainders = {0, 1, d-1, 2*d//3}
                for r in sorted(remainders):
                    if r >= d:
                        continue # silly cases with tiny divisors
                    n = q*d + r
                    mq = mp_new(max(nbits(q), 1))
                    mr = mp_new(max(nbits(r), 1))
                    mp_divmod_into(n, d, mq, mr)
                    self.assertEqual(int(mq), q)
                    self.assertEqual(int(mr), r)
                    self.assertEqual(int(mp_div(n, d)), q)
                    self.assertEqual(int(mp_mod(n, d)), r)

                    # Make sure divmod_into can handle not getting one
                    # of its output pointers (or even both).
                    mp_clear(mq)
                    mp_divmod_into(n, d, mq, None)
                    self.assertEqual(int(mq), q)
                    mp_clear(mr)
                    mp_divmod_into(n, d, None, mr)
                    self.assertEqual(int(mr), r)
                    mp_divmod_into(n, d, None, None)
                    # No tests we can do after that last one - we just
                    # insist that it isn't allowed to have crashed!

    def testNthRoot(self):
        roots = [1, 13, 1234567654321,
                 57721566490153286060651209008240243104215933593992]
        tests = []
        tests.append((0, 2, 0, 0))
        tests.append((0, 3, 0, 0))
        for r in roots:
            for n in 2, 3, 5:
                tests.append((r**n, n, r, 0))
                tests.append((r**n+1, n, r, 1))
                tests.append((r**n-1, n, r-1, r**n - (r-1)**n - 1))
        for x, n, eroot, eremainder in tests:
            with self.subTest(x=x):
                mx = mp_copy(x)
                remainder = mp_copy(mx)
                root = mp_nthroot(x, n, remainder)
                self.assertEqual(int(root), eroot)
                self.assertEqual(int(remainder), eremainder)
        self.assertEqual(int(mp_nthroot(2*10**100, 2, None)),
                         141421356237309504880168872420969807856967187537694)
        self.assertEqual(int(mp_nthroot(3*10**150, 3, None)),
                         144224957030740838232163831078010958839186925349935)

    def testBitwise(self):
        p = 0x3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e
        e = 0x2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190
        x = mp_new(nbits(p))

        mp_and_into(x, p, e)
        self.assertEqual(int(x), p & e)

        mp_or_into(x, p, e)
        self.assertEqual(int(x), p | e)

        mp_xor_into(x, p, e)
        self.assertEqual(int(x), p ^ e)

        mp_bic_into(x, p, e)
        self.assertEqual(int(x), p & ~e)

    def testInversion(self):
        # Test mp_invert_mod_2to.
        testnumbers = [(mp_copy(n),n) for n in fibonacci_scattered()
                       if n & 1]
        for power2 in [1, 2, 3, 5, 13, 32, 64, 127, 128, 129]:
            for am, ai in testnumbers:
                bm = mp_invert_mod_2to(am, power2)
                bi = int(bm)
                self.assertEqual(((ai * bi) & ((1 << power2) - 1)), 1)

                # mp_reduce_mod_2to is a much simpler function, but
                # this is as good a place as any to test it.
                rm = mp_copy(am)
                mp_reduce_mod_2to(rm, power2)
                self.assertEqual(int(rm), ai & ((1 << power2) - 1))

        # Test mp_invert proper.
        moduli = [2, 3, 2**16+1, 2**32-1, 2**32+1, 2**128-159,
                  141421356237309504880168872420969807856967187537694807,
                  2**128-1]
        for m in moduli:
            # Prepare a MontyContext for the monty_invert test below
            # (unless m is even, in which case we can't)
            mc = monty_new(m) if m & 1 else None

            to_invert = {1, 2, 3, 7, 19, m-1, 5*m//17, (m-1)//2, (m+1)//2}
            for x in sorted(to_invert):
                if gcd(x, m) != 1:
                    continue # filter out non-invertible cases
                inv = int(mp_invert(x, m))
                assert x * inv % m == 1

                # Test monty_invert too, while we're here
                if mc is not None:
                    self.assertEqual(
                        int(monty_invert(mc, monty_import(mc, x))),
                        int(monty_import(mc, inv)))

    def testGCD(self):
        powerpairs = [(0,0), (1,0), (1,1), (2,1), (2,2), (75,3), (17,23)]
        for a2, b2 in powerpairs:
            for a3, b3 in powerpairs:
                for a5, b5 in powerpairs:
                    a = 2**a2 * 3**a3 * 5**a5 * 17 * 19 * 23
                    b = 2**b2 * 3**b3 * 5**b5 * 65423
                    d = 2**min(a2, b2) * 3**min(a3, b3) * 5**min(a5, b5)

                    ma = mp_copy(a)
                    mb = mp_copy(b)

                    self.assertEqual(int(mp_gcd(ma, mb)), d)

                    md = mp_new(nbits(d))
                    mA = mp_new(nbits(b))
                    mB = mp_new(nbits(a))
                    mp_gcd_into(ma, mb, md, mA, mB)
                    self.assertEqual(int(md), d)
                    A = int(mA)
                    B = int(mB)
                    self.assertEqual(a*A - b*B, d)
                    self.assertTrue(0 <= A < b//d)
                    self.assertTrue(0 <= B < a//d)

                    self.assertEqual(mp_coprime(ma, mb), 1 if d==1 else 0)

                    # Make sure gcd_into can handle not getting some
                    # of its output pointers.
                    mp_clear(md)
                    mp_gcd_into(ma, mb, md, None, None)
                    self.assertEqual(int(md), d)
                    mp_clear(mA)
                    mp_gcd_into(ma, mb, None, mA, None)
                    self.assertEqual(int(mA), A)
                    mp_clear(mB)
                    mp_gcd_into(ma, mb, None, None, mB)
                    self.assertEqual(int(mB), B)
                    mp_gcd_into(ma, mb, None, None, None)
                    # No tests we can do after that last one - we just
                    # insist that it isn't allowed to have crashed!

    def testMonty(self):
        moduli = [5, 19, 2**16+1, 2**31-1, 2**128-159, 2**255-19,
                  293828847201107461142630006802421204703,
                  113064788724832491560079164581712332614996441637880086878209969852674997069759]

        for m in moduli:
            mc = monty_new(m)

            # Import some numbers
            inputs = [(monty_import(mc, n), n)
                      for n in sorted({0, 1, 2, 3, 2*m//3, m-1})]

            # Check modulus and identity
            self.assertEqual(int(monty_modulus(mc)), m)
            self.assertEqual(int(monty_identity(mc)), int(inputs[1][0]))

            # Check that all those numbers export OK
            for mn, n in inputs:
                self.assertEqual(int(monty_export(mc, mn)), n)

            for ma, a in inputs:
                for mb, b in inputs:
                    xprod = int(monty_export(mc, monty_mul(mc, ma, mb)))
                    self.assertEqual(xprod, a*b % m)

                    xsum = int(monty_export(mc, monty_add(mc, ma, mb)))
                    self.assertEqual(xsum, (a+b) % m)

                    xdiff = int(monty_export(mc, monty_sub(mc, ma, mb)))
                    self.assertEqual(xdiff, (a-b) % m)

                    # Test the ordinary mp_mod{add,sub,mul} at the
                    # same time, even though those don't do any
                    # montying at all

                    xprod = int(mp_modmul(a, b, m))
                    self.assertEqual(xprod, a*b % m)

                    xsum = int(mp_modadd(a, b, m))
                    self.assertEqual(xsum, (a+b) % m)

                    xdiff = int(mp_modsub(a, b, m))
                    self.assertEqual(xdiff, (a-b) % m)

            for ma, a in inputs:
                # Compute a^0, a^1, a^1, a^2, a^3, a^5, ...
                indices = list(fibonacci())
                powers = [int(monty_export(mc, monty_pow(mc, ma, power)))
                          for power in indices]
                # Check the first two make sense
                self.assertEqual(powers[0], 1)
                self.assertEqual(powers[1], a)
                # Check the others using the Fibonacci identity:
                # F_n + F_{n+1} = F_{n+2}, so a^{F_n} a^{F_{n+1}} = a^{F_{n+2}}
                for p0, p1, p2 in adjtuples(powers, 3):
                    self.assertEqual(p2, p0 * p1 % m)

                # Test the ordinary mp_modpow here as well, while
                # we've got the machinery available
                for index, power in zip(indices, powers):
                    self.assertEqual(int(mp_modpow(a, index, m)), power)

        # A regression test for a bug I encountered during initial
        # development of mpint.c, in which an incomplete reduction
        # happened somewhere in an intermediate value.
        b, e, m = 0x2B5B93812F253FF91F56B3B4DAD01CA2884B6A80719B0DA4E2159A230C6009EDA97C5C8FD4636B324F9594706EE3AD444831571BA5E17B1B2DFA92DEA8B7E, 0x25, 0xC8FCFD0FD7371F4FE8D0150EFC124E220581569587CCD8E50423FA8D41E0B2A0127E100E92501E5EE3228D12EA422A568C17E0AD2E5C5FCC2AE9159D2B7FB8CB
        assert(int(mp_modpow(b, e, m)) == pow(b, e, m))

        # Make sure mp_modpow can handle a base larger than the
        # modulus, by pre-reducing it
        assert(int(mp_modpow(1<<877, 907, 999979)) == pow(2, 877*907, 999979))

    def testModsqrt(self):
        moduli = [
            5, 19, 2**16+1, 2**31-1, 2**128-159, 2**255-19,
            293828847201107461142630006802421204703,
            113064788724832491560079164581712332614996441637880086878209969852674997069759,
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6FFFFFFFF00000001]
        for p in moduli:
            # Count the factors of 2 in the group. (That is, we want
            # p-1 to be an odd multiple of 2^{factors_of_2}.)
            factors_of_2 = nbits((p-1) & (1-p)) - 1
            assert (p & ((2 << factors_of_2)-1)) == ((1 << factors_of_2)+1)

            z = find_non_square_mod(p)

            sc = modsqrt_new(p, z)

            def ptest(x):
                root, success = mp_modsqrt(sc, x)
                r = int(root)
                self.assertTrue(success)
                self.assertEqual((r * r - x) % p, 0)

            def ntest(x):
                root, success = mp_modsqrt(sc, x)
                self.assertFalse(success)

            # Make up some more or less random values mod p to square
            v1 = pow(3, nbits(p), p)
            v2 = pow(5, v1, p)
            test_roots = [0, 1, 2, 3, 4, 3*p//4, v1, v2, v1+1, 12873*v1, v1*v2]
            known_squares = {r*r % p for r in test_roots}
            for s in known_squares:
                ptest(s)
                if s != 0:
                    ntest(z*s % p)

            # Make sure we've tested a value that is in each of the
            # subgroups of order (p-1)/2^k but not in the next one
            # (with the exception of k=0, which just means 'have we
            # tested a non-square?', which we have in the above loop).
            #
            # We do this by starting with a known non-square; then
            # squaring it (factors_of_2) times will return values
            # nested deeper and deeper in those subgroups.
            vbase = z
            for k in range(factors_of_2):
                # Adjust vbase by an arbitrary odd power of
                # z, so that it won't look too much like the previous
                # value.
                vbase = vbase * pow(z, (vbase + v1 + v2) | 1, p) % p

                # Move vbase into the next smaller group by squaring
                # it.
                vbase = pow(vbase, 2, p)

                ptest(vbase)

    def testShifts(self):
        x = ((1<<900) // 9949) | 1
        for i in range(2049):
            mp = mp_copy(x)

            mp_lshift_fixed_into(mp, mp, i)
            self.assertEqual(int(mp), (x << i) & mp_mask(mp))

            mp_copy_into(mp, x)
            mp_lshift_safe_into(mp, mp, i)
            self.assertEqual(int(mp), (x << i) & mp_mask(mp))

            mp_copy_into(mp, x)
            mp_rshift_fixed_into(mp, mp, i)
            self.assertEqual(int(mp), x >> i)

            mp_copy_into(mp, x)
            mp_rshift_safe_into(mp, mp, i)
            self.assertEqual(int(mp), x >> i)

            self.assertEqual(int(mp_rshift_fixed(x, i)), x >> i)

            self.assertEqual(int(mp_rshift_safe(x, i)), x >> i)

    def testRandom(self):
        # Test random_bits to ensure it correctly masks the return
        # value, and uses exactly as many random bytes as we expect it
        # to.
        for bits in range(512):
            bytes_needed = (bits + 7) // 8
            with queued_random_data(bytes_needed, "random_bits test"):
                mp = mp_random_bits(bits)
                self.assertTrue(int(mp) < (1 << bits))
                self.assertEqual(random_queue_len(), 0)

        # Test mp_random_in_range to ensure it returns things in the
        # right range.
        for rangesize in [2, 3, 19, 35]:
            for lo in [0, 1, 0x10001, 1<<512]:
                hi = lo + rangesize
                bytes_needed = mp_max_bytes(hi) + 16
                for trial in range(rangesize*3):
                    with queued_random_data(
                            bytes_needed,
                            "random_in_range {:d}".format(trial)):
                        v = int(mp_random_in_range(lo, hi))
                        self.assertTrue(lo <= v < hi)

class ecc(MyTestBase):
    def testWeierstrassSimple(self):
        # Simple tests using a Weierstrass curve I made up myself,
        # which (unlike the ones used for serious crypto) is small
        # enough that you can fit all the coordinates for a curve on
        # to your retina in one go.

        p = 3141592661
        a, b = -3 % p, 12345
        rc = WeierstrassCurve(p, a, b)
        wc = ecc_weierstrass_curve(p, a, b, None)

        def check_point(wp, rp):
            self.assertTrue(ecc_weierstrass_point_valid(wp))
            is_id = ecc_weierstrass_is_identity(wp)
            x, y = ecc_weierstrass_get_affine(wp)
            if rp.infinite:
                self.assertEqual(is_id, 1)
            else:
                self.assertEqual(is_id, 0)
                self.assertEqual(int(x), int(rp.x))
                self.assertEqual(int(y), int(rp.y))

        def make_point(x, y):
            wp = ecc_weierstrass_point_new(wc, x, y)
            rp = rc.point(x, y)
            check_point(wp, rp)
            return wp, rp

        # Some sample points, including the identity and also a pair
        # of mutual inverses.
        wI, rI = ecc_weierstrass_point_new_identity(wc), rc.point()
        wP, rP = make_point(102, 387427089)
        wQ, rQ = make_point(1000, 546126574)
        wmP, rmP = make_point(102, p - 387427089)

        # Check the simple arithmetic functions.
        check_point(ecc_weierstrass_add(wP, wQ), rP + rQ)
        check_point(ecc_weierstrass_add(wQ, wP), rP + rQ)
        check_point(ecc_weierstrass_double(wP), rP + rP)
        check_point(ecc_weierstrass_double(wQ), rQ + rQ)

        # Check all the special cases with add_general:
        # Adding two finite unequal non-mutually-inverse points
        check_point(ecc_weierstrass_add_general(wP, wQ), rP + rQ)
        # Doubling a finite point
        check_point(ecc_weierstrass_add_general(wP, wP), rP + rP)
        check_point(ecc_weierstrass_add_general(wQ, wQ), rQ + rQ)
        # Adding the identity to a point (both ways round)
        check_point(ecc_weierstrass_add_general(wI, wP), rP)
        check_point(ecc_weierstrass_add_general(wI, wQ), rQ)
        check_point(ecc_weierstrass_add_general(wP, wI), rP)
        check_point(ecc_weierstrass_add_general(wQ, wI), rQ)
        # Doubling the identity
        check_point(ecc_weierstrass_add_general(wI, wI), rI)
        # Adding a point to its own inverse, giving the identity.
        check_point(ecc_weierstrass_add_general(wmP, wP), rI)
        check_point(ecc_weierstrass_add_general(wP, wmP), rI)

        # Verify that point_valid fails if we pass it nonsense.
        bogus = ecc_weierstrass_point_new(wc, int(rP.x), int(rP.y * 3))
        self.assertFalse(ecc_weierstrass_point_valid(bogus))

        # Make sure add_general still correctly doubles a point if we
        # add two _different_ representations of the same point to
        # each other.
        wP2 = ecc_weierstrass_point_change_denominator(wP, 2)
        self.assertTrue(ecc_weierstrass_point_valid(wP2))
        check_point(ecc_weierstrass_add_general(wP, wP2), rP + rP)

        # Re-instantiate the curve with the ability to take square
        # roots, and check that we can reconstruct P and Q from their
        # x coordinate and y parity only.
        wc = ecc_weierstrass_curve(p, a, b, find_non_square_mod(p))

        x, yp = int(rP.x), (int(rP.y) & 1)
        check_point(ecc_weierstrass_point_new_from_x(wc, x, yp), rP)
        check_point(ecc_weierstrass_point_new_from_x(wc, x, yp ^ 1), rmP)
        x, yp = int(rQ.x), (int(rQ.y) & 1)
        check_point(ecc_weierstrass_point_new_from_x(wc, x, yp), rQ)

    def testMontgomerySimple(self):
        p, a, b = 3141592661, 0xabc, 0xde

        rc = MontgomeryCurve(p, a, b)
        mc = ecc_montgomery_curve(p, a, b)

        rP = rc.cpoint(0x1001)
        rQ = rc.cpoint(0x20001)
        rdiff = rP - rQ
        rsum = rP + rQ

        def make_mpoint(rp):
            return ecc_montgomery_point_new(mc, int(rp.x))

        mP = make_mpoint(rP)
        mQ = make_mpoint(rQ)
        mdiff = make_mpoint(rdiff)
        msum = make_mpoint(rsum)

        def check_point(mp, rp):
            x = ecc_montgomery_get_affine(mp)
            self.assertEqual(int(x), int(rp.x))

        check_point(ecc_montgomery_diff_add(mP, mQ, mdiff), rsum)
        check_point(ecc_montgomery_diff_add(mQ, mP, mdiff), rsum)
        check_point(ecc_montgomery_diff_add(mP, mQ, msum), rdiff)
        check_point(ecc_montgomery_diff_add(mQ, mP, msum), rdiff)
        check_point(ecc_montgomery_double(mP), rP + rP)
        check_point(ecc_montgomery_double(mQ), rQ + rQ)

        zero = ecc_montgomery_point_new(mc, 0)
        self.assertEqual(ecc_montgomery_is_identity(zero), False)
        identity = ecc_montgomery_double(zero)
        ecc_montgomery_get_affine(identity)
        self.assertEqual(ecc_montgomery_is_identity(identity), True)

    def testEdwardsSimple(self):
        p, d, a = 3141592661, 2688750488, 367934288

        rc = TwistedEdwardsCurve(p, d, a)
        ec = ecc_edwards_curve(p, d, a, None)

        def check_point(ep, rp):
            x, y = ecc_edwards_get_affine(ep)
            self.assertEqual(int(x), int(rp.x))
            self.assertEqual(int(y), int(rp.y))

        def make_point(x, y):
            ep = ecc_edwards_point_new(ec, x, y)
            rp = rc.point(x, y)
            check_point(ep, rp)
            return ep, rp

        # Some sample points, including the identity and also a pair
        # of mutual inverses.
        eI, rI = make_point(0, 1)
        eP, rP = make_point(196270812, 1576162644)
        eQ, rQ = make_point(1777630975, 2717453445)
        emP, rmP = make_point(p - 196270812, 1576162644)

        # Check that the ordinary add function handles all the special
        # cases.

        # Adding two finite unequal non-mutually-inverse points
        check_point(ecc_edwards_add(eP, eQ), rP + rQ)
        check_point(ecc_edwards_add(eQ, eP), rP + rQ)
        # Doubling a finite point
        check_point(ecc_edwards_add(eP, eP), rP + rP)
        check_point(ecc_edwards_add(eQ, eQ), rQ + rQ)
        # Adding the identity to a point (both ways round)
        check_point(ecc_edwards_add(eI, eP), rP)
        check_point(ecc_edwards_add(eI, eQ), rQ)
        check_point(ecc_edwards_add(eP, eI), rP)
        check_point(ecc_edwards_add(eQ, eI), rQ)
        # Doubling the identity
        check_point(ecc_edwards_add(eI, eI), rI)
        # Adding a point to its own inverse, giving the identity.
        check_point(ecc_edwards_add(emP, eP), rI)
        check_point(ecc_edwards_add(eP, emP), rI)

        # Re-instantiate the curve with the ability to take square
        # roots, and check that we can reconstruct P and Q from their
        # y coordinate and x parity only.
        ec = ecc_edwards_curve(p, d, a, find_non_square_mod(p))

        y, xp = int(rP.y), (int(rP.x) & 1)
        check_point(ecc_edwards_point_new_from_y(ec, y, xp), rP)
        check_point(ecc_edwards_point_new_from_y(ec, y, xp ^ 1), rmP)
        y, xp = int(rQ.y), (int(rQ.x) & 1)
        check_point(ecc_edwards_point_new_from_y(ec, y, xp), rQ)

    # For testing point multiplication, let's switch to the full-sized
    # standard curves, because I want to have tested those a bit too.

    def testWeierstrassMultiply(self):
        curve = p256
        wc = ecc_weierstrass_curve(curve.p, int(curve.a), int(curve.b), None)
        wG = ecc_weierstrass_point_new(wc, int(curve.G.x), int(curve.G.y))
        self.assertTrue(ecc_weierstrass_point_valid(wG))

        ints = set(i % curve.G_order for i in fibonacci_scattered(10))
        ints.remove(0) # the zero multiple isn't expected to work
        ints.add(curve.G_order - 1)
        for i in sorted(ints):
            wGi = ecc_weierstrass_multiply(wG, i)
            x, y = ecc_weierstrass_get_affine(wGi)
            rGi = curve.G * i
            self.assertEqual(int(x), int(rGi.x))
            self.assertEqual(int(y), int(rGi.y))

    def testMontgomeryMultiply(self):
        curve = curve25519
        mc = ecc_montgomery_curve(
            curve.p, int(curve.a), int(curve.b))
        mG = ecc_montgomery_point_new(mc, int(curve.G.x))

        ints = set(i % curve.G_order for i in fibonacci_scattered(10))
        ints.remove(0) # the zero multiple isn't expected to work
        ints.add(curve.G_order - 1)
        for i in sorted(ints):
            mGi = ecc_montgomery_multiply(mG, i)
            x = ecc_montgomery_get_affine(mGi)
            rGi = curve.G * i
            self.assertEqual(int(x), int(rGi.x))

    def testEdwardsMultiply(self):
        curve = ed25519
        ec = ecc_edwards_curve(curve.p, int(curve.d), int(curve.a), None)
        eG = ecc_edwards_point_new(ec, int(curve.G.x), int(curve.G.y))

        ints = set(i % curve.G_order for i in fibonacci_scattered(10))
        ints.remove(0) # the zero multiple isn't expected to work
        ints.add(curve.G_order - 1)
        for i in sorted(ints):
            eGi = ecc_edwards_multiply(eG, i)
            x, y = ecc_edwards_get_affine(eGi)
            rGi = curve.G * i
            self.assertEqual(int(x), int(rGi.x))
            self.assertEqual(int(y), int(rGi.y))

    def testWeierstrassBogusAssertionRegression(self):
        curve = p256
        wc = ecc_weierstrass_curve(curve.p, int(curve.a), int(curve.b), None)
        # The point described by these coordinates has the property
        # that 10*P and 11*P have the same affine y-coordinate. So
        # when the Montgomery-ladder based multiply routine wants to
        # make 21*P, it must add those two points, triggering a bug in
        # which it failed an assertion if the two inputs to an
        # addition were on the same horizontal line.
        tx = 0x858d6d6329394a7720d4c9cb4dbcb38ccff10ef6faa9fc45fc0067a5021ff53e
        ty = 0x32e9d51b7216745493e8ddc0d67fe15d6e39fa0e71cfc82e00045ca2763e0d74
        rP = curve.point(tx, ty)
        assert (10*rP).y == (11*rP).y

        wP = ecc_weierstrass_point_new(wc, tx, ty)
        self.assertTrue(ecc_weierstrass_point_valid(wP))

        i = 21
        wPi = ecc_weierstrass_multiply(wP, i)
        x, y = ecc_weierstrass_get_affine(wPi)
        rPi = rP * i
        self.assertEqual(int(x), int(rPi.x))
        self.assertEqual(int(y), int(rPi.y))

class keygen(MyTestBase):
    def testPrimeCandidateSource(self):
        def inspect(pcs):
            # Returns (pcs->limit, pcs->factor, pcs->addend) as Python integers
            return tuple(map(int, pcs_inspect(pcs)))

        # Test accumulating modular congruence requirements, by
        # inspecting the internal values computed during
        # require_residue. We ensure that the addend satisfies all our
        # congruences and the factor is the lcm of all the moduli
        # (hence, the arithmetic progression defined by those
        # parameters is precisely the set of integers satisfying the
        # requirements); we also ensure that the limiting values
        # (addend itself at the low end, and addend + (limit-1) *
        # factor at the high end) are the maximal subsequence of that
        # progression that are within the originally specified range.

        def check(pcs, lo, hi, mod_res_pairs):
            limit, factor, addend = inspect(pcs)

            for mod, res in mod_res_pairs:
                self.assertEqual(addend % mod, res % mod)

            self.assertEqual(factor, functools.reduce(
                lcm, [mod for mod, res in mod_res_pairs]))

            self.assertFalse(lo <= addend +      (-1) * factor < hi)
            self.assertTrue (lo <= addend                      < hi)
            self.assertTrue (lo <= addend + (limit-1) * factor < hi)
            self.assertFalse(lo <= addend +  limit    * factor < hi)

        pcs = pcs_new(64)
        check(pcs, 2**63, 2**64, [(2, 1)])
        pcs_require_residue(pcs, 3, 2)
        check(pcs, 2**63, 2**64, [(2, 1), (3, 2)])
        pcs_require_residue_1(pcs, 7)
        check(pcs, 2**63, 2**64, [(2, 1), (3, 2), (7, 1)])
        pcs_require_residue(pcs, 16, 7)
        check(pcs, 2**63, 2**64, [(2, 1), (3, 2), (7, 1), (16, 7)])
        pcs_require_residue(pcs, 49, 8)
        check(pcs, 2**63, 2**64, [(2, 1), (3, 2), (7, 1), (16, 7), (49, 8)])

        # Now test-generate some actual values, and ensure they
        # satisfy all the congruences, and also avoid one residue mod
        # 5 that we told them to. Also, give a nontrivial range.
        pcs = pcs_new_with_firstbits(64, 0xAB, 8)
        pcs_require_residue(pcs, 0x100, 0xCD)
        pcs_require_residue_1(pcs, 65537)
        pcs_avoid_residue_small(pcs, 5, 3)
        pcs_ready(pcs)
        with random_prng("test seed"):
            for i in range(100):
                n = int(pcs_generate(pcs))
                self.assertTrue((0xAB<<56) < n < (0xAC<<56))
                self.assertEqual(n % 0x100, 0xCD)
                self.assertEqual(n % 65537, 1)
                self.assertNotEqual(n % 5, 3)

                # I'm not actually testing here that the outputs of
                # pcs_generate are non-multiples of _all_ primes up to
                # 2^16. But checking this many for 100 turns is enough
                # to be pretty sure. (If you take the product of
                # (1-1/p) over all p in the list below, you find that
                # a given random number has about a 13% chance of
                # avoiding being a multiple of any of them. So 100
                # trials without a mistake gives you 0.13^100 < 10^-88
                # as the probability of it happening by chance. More
                # likely the code is actually working :-)

                for p in [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61]:
                    self.assertNotEqual(n % p, 0)

    def testPocklePositive(self):
        def add_small(po, *ps):
            for p in ps:
                self.assertEqual(pockle_add_small_prime(po, p), 'POCKLE_OK')
        def add(po, *args):
            self.assertEqual(pockle_add_prime(po, *args), 'POCKLE_OK')

        # Transcription of the proof that 2^130-5 is prime from
        # Theorem 3.1 from http://cr.yp.to/mac/poly1305-20050329.pdf
        po = pockle_new()
        p1 = (2**130 - 6) // 1517314646
        p2 = (p1 - 1) // 222890620702
        add_small(po, 37003, 221101)
        add(po, p2, [37003, 221101], 2)
        add(po, p1, [p2], 2)
        add(po, 2**130 - 5, [p1], 2)

        # My own proof that 2^255-19 is prime
        po = pockle_new()
        p1 = 8574133
        p2 = 1919519569386763
        p3 = 75445702479781427272750846543864801
        p4 = (2**255 - 20) // (65147*12)
        p = 2**255 - 19
        add_small(po, p1)
        add(po, p2, [p1], 2)
        add(po, p3, [p2], 2)
        add(po, p4, [p3], 2)
        add(po, p, [p4], 2)

        # And the prime used in Ed448, while I'm here
        po = pockle_new()
        p1 = 379979
        p2 = 1764234391
        p3 = 97859369123353
        p4 = 34741861125639557
        p5 = 36131535570665139281
        p6 = 167773885276849215533569
        p7 = 596242599987116128415063
        p = 2**448 - 2**224 - 1
        add_small(po, p1, p2)
        add(po, p3, [p1], 2)
        add(po, p4, [p2], 2)
        add(po, p5, [p4], 2)
        add(po, p6, [p3], 3)
        add(po, p7, [p5], 3)
        add(po, p, [p6, p7], 2)

        p = 4095744004479977
        factors = [2, 79999] # just enough factors to exceed cbrt(p)
        po = pockle_new()
        for q in factors:
            add_small(po, q)
        add(po, p, factors, 3)

        # The order of the generator in Ed25519
        po = pockle_new()
        p1a, p1b = 132667, 137849
        p2 = 3044861653679985063343
        p3 = 198211423230930754013084525763697
        p = 2**252 + 0x14def9dea2f79cd65812631a5cf5d3ed
        add_small(po, p1a, p1b)
        add(po, p2, [p1a, p1b], 2)
        add(po, p3, [p2], 2)
        add(po, p, [p3], 2)

        # And the one in Ed448
        po = pockle_new()
        p1 = 766223
        p2 = 3009341
        p3 = 7156907
        p4 = 671065561
        p5 = 342682509629
        p6 = 6730519843040614479184435237013
        p = 2**446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d
        add_small(po, p1, p2, p3, p4)
        add(po, p5, [p1], 2)
        add(po, p6, [p3,p4], 2)
        add(po, p, [p2,p5,p6], 2)

        # Combined certificate for the moduli and generator orders of
        # the three NIST curves, generated by contrib/proveprime.py
        # (with some cosmetic tidying)
        p256 = 2**256 - 2**224 + 2**192 + 2**96 - 1
        p384 = 2**384 - 2**128 - 2**96 + 2**32 - 1
        p521 = 2**521 - 1
        order256 = p256 - 0x4319055358e8617b0c46353d039cdaae
        order384 = p384 - 0x389cb27e0bc8d21fa7e5f24cb74f58851313e696333ad68c
        t = 0x5ae79787c40d069948033feb708f65a2fc44a36477663b851449048e16ec79bf6
        order521 = p521 - t
        p0 = order384 // 12895580879789762060783039592702
        p1 = 1059392654943455286185473617842338478315215895509773412096307
        p2 = 55942463741690639
        p3 = 37344768852931
        p4 = order521 // 1898873518475180724503002533770555108536
        p5 = p4 // 994165722
        p6 = 144471089338257942164514676806340723
        p7 = p384 // 2054993070433694
        p8 = 1357291859799823621
        po = pockle_new()
        add_small(po, 2, 3, 5, 11, 17, 19, 31, 41, 53, 67, 71, 109, 131, 149,
                  157, 257, 521, 641, 1613, 2731, 3407, 6317, 8191, 8389,
                  14461, 17449, 38189, 38557, 42641, 51481, 61681, 65537,
                  133279, 248431, 312289, 409891, 490463, 858001, 6700417,
                  187019741)
        add(po, p3, [149, 11, 5, 3, 2], 3)
        add(po, p2, [p3], 2)
        add(po, p8, [6317, 67, 2, 2], 2)
        add(po, p6, [133279, 14461, 109, 3], 7)
        add(po, p1, [p2, 248431], 2)
        add(po, order256, [187019741, 38189, 17449, 3407, 131, 71, 2, 2, 2, 2],
            7)
        add(po, p256, [6700417, 490463, 65537, 641, 257, 17, 5, 5, 3, 2], 6)
        add(po, p0, [p1], 2)
        add(po, p7, [p8, 312289, 38557, 8389, 11, 2], 3)
        add(po, p5, [p6, 19], 2)
        add(po, order384, [p0], 2)
        add(po, p384, [p7], 2)
        add(po, p4, [p5], 2)
        add(po, order521, [p4], 2)
        add(po, p521, [858001, 409891, 61681, 51481, 42641, 8191, 2731, 1613,
                       521, 157, 131, 53, 41, 31, 17, 11, 5, 5, 3, 2], 3)

    def testPockleNegative(self):
        def add_small(po, p):
            self.assertEqual(pockle_add_small_prime(po, p), 'POCKLE_OK')

        po = pockle_new()
        self.assertEqual(pockle_add_small_prime(po, 0),
                         'POCKLE_PRIME_SMALLER_THAN_2')
        self.assertEqual(pockle_add_small_prime(po, 1),
                         'POCKLE_PRIME_SMALLER_THAN_2')
        self.assertEqual(pockle_add_small_prime(po, 2**61 - 1),
                         'POCKLE_SMALL_PRIME_NOT_SMALL')
        self.assertEqual(pockle_add_small_prime(po, 4),
                         'POCKLE_SMALL_PRIME_NOT_PRIME')

        po = pockle_new()
        self.assertEqual(pockle_add_prime(po, 1919519569386763, [8574133], 2),
                         'POCKLE_FACTOR_NOT_KNOWN_PRIME')

        po = pockle_new()
        add_small(po, 8574133)
        self.assertEqual(pockle_add_prime(po, 1919519569386765, [8574133], 2),
                         'POCKLE_FACTOR_NOT_A_FACTOR')

        p = 4095744004479977
        factors = [2, 79997] # not quite enough factors to reach cbrt(p)
        po = pockle_new()
        for q in factors:
            add_small(po, q)
        self.assertEqual(pockle_add_prime(po, p, factors, 3),
                         'POCKLE_PRODUCT_OF_FACTORS_TOO_SMALL')

        p = 1999527 * 3999053
        factors = [999763]
        po = pockle_new()
        for q in factors:
            add_small(po, q)
        self.assertEqual(pockle_add_prime(po, p, factors, 3),
                         'POCKLE_DISCRIMINANT_IS_SQUARE')

        p = 9999929 * 9999931
        factors = [257, 2593]
        po = pockle_new()
        for q in factors:
            add_small(po, q)
        self.assertEqual(pockle_add_prime(po, p, factors, 3),
                         'POCKLE_FERMAT_TEST_FAILED')

        p = 1713000920401 # a Carmichael number
        po = pockle_new()
        add_small(po, 561787)
        self.assertEqual(pockle_add_prime(po, p, [561787], 2),
                         'POCKLE_WITNESS_POWER_IS_1')

        p = 4294971121
        factors = [3, 5, 11, 17]
        po = pockle_new()
        for q in factors:
            add_small(po, q)
        self.assertEqual(pockle_add_prime(po, p, factors, 17),
                         'POCKLE_WITNESS_POWER_NOT_COPRIME')

        po = pockle_new()
        add_small(po, 2)
        self.assertEqual(pockle_add_prime(po, 1, [2], 1),
                         'POCKLE_PRIME_SMALLER_THAN_2')

    def testMillerRabin(self):
        # A prime congruent to 3 mod 4, so M-R can only do one
        # iteration: either a^{(p-1)/2} == +1, or -1. Either counts as
        # a pass; the latter also means the number is potentially a
        # primitive root.
        n = 0xe76e6aaa42b5d7423aa4da5613eb21c3
        mr = miller_rabin_new(n)
        self.assertEqual(miller_rabin_test(mr, 2), "passed+ppr")
        self.assertEqual(miller_rabin_test(mr, 4), "passed")

        # The 'potential primitive root' test only means that M-R
        # didn't _rule out_ the number being a primitive root, by
        # finding that any of the powers _it tested_ less than n-1
        # came out to be 1. In this case, 2 really is a primitive
        # root, but since 13 | n-1, the 13th powers mod n form a
        # multiplicative subgroup. So 2^13 is not a primitive root,
        # and yet, M-R can't tell the difference, because it only
        # tried the exponent (n-1)/2, not the actual counterexample
        # (n-1)/13.
        self.assertEqual(miller_rabin_test(mr, 2**13), "passed+ppr")

        # A prime congruent to 1 mod a reasonably large power of 2, so
        # M-R has lots of scope to have different things happen. 3 is
        # a primitive root, so we expect that 3, 3^2, 3^4, ..., 3^256
        # should all pass for different reasons, with only the first
        # of them returning passed+ppr.
        n = 0xb1b65ebe489ff0ab4597bb67c3d22d01
        mr = miller_rabin_new(n)
        w = 3
        self.assertEqual(miller_rabin_test(mr, w), "passed+ppr")
        for i in range(1, 10):
            w = w * w % n
            self.assertEqual(miller_rabin_test(mr, w), "passed")

        # A prime with an _absurdly_ large power-of-2 factor in its
        # multiplicative group.
        n = 0x600000000000000000000000000000000000000000000001
        mr = miller_rabin_new(n)
        w = 10
        self.assertEqual(miller_rabin_test(mr, w), "passed+ppr")
        for i in range(1, 200):
            w = w * w % n
            self.assertEqual(miller_rabin_test(mr, w), "passed")

        # A blatantly composite number. But we still expect to see a
        # pass if we give the witness 1 (which will give a maximal
        # trailing string of 1s), or -1 (which will give -1 when
        # raised to the maximal odd factor of n-1, or indeed any other
        # odd power).
        n = 0x1010101010101010101010101010101
        mr = miller_rabin_new(n)
        self.assertEqual(miller_rabin_test(mr, 1), "passed")
        self.assertEqual(miller_rabin_test(mr, n-1), "passed")
        self.assertEqual(miller_rabin_test(mr, 2), "failed")

        # A Carmichael number, as a proper test that M-R detects
        # things the Fermat test would not.
        #
        # (Its prime factorisation is 26823115100268314289505807 *
        # 53646230200536628579011613 * 80469345300804942868517419,
        # which is enough to re-check its Carmichaelness.)
        n = 0xffffffffffffffffcf8032f3e044b4a8b1b1bf0b526538eae953d90f44d65511
        mr = miller_rabin_new(n)
        self.assertEqual(miller_rabin_test(mr, 16), "passed")
        assert(pow(2, n-1, n) == 1) # Fermat test would pass, but ...
        self.assertEqual(miller_rabin_test(mr, 2), "failed") # ... this fails

        # A white-box test for the side-channel-safe M-R
        # implementation, which has to check a^e against +-1 for every
        # exponent e of the form floor((n-1) / power of 2), so as to
        # avoid giving away exactly how many of the trailing values of
        # that sequence are significant to the test.
        #
        # When the power of 2 is large enough that the division was
        # not exact, the results of these comparisons are _not_
        # significant to the test, and we're required to ignore them!
        #
        # This pair of values has the property that none of the values
        # legitimately computed by M-R is either +1 _or_ -1, but if
        # you shift n-1 right by one too many bits (losing the lowest
        # set bit of 0x6d00 to get 0x36), then _that_ power of the
        # witness integer is -1. This should not cause a spurious pass.
        n = 0x6d01
        mr = miller_rabin_new(n)
        self.assertEqual(miller_rabin_test(mr, 0x251), "failed")

class ntru(MyTestBase):
    def testMultiply(self):
        self.assertEqual(
            ntru_ring_multiply([1,1,1,1,1,1], [1,1,1,1,1,1], 11, 59),
            [1,2,3,4,5,6,5,4,3,2,1])
        self.assertEqual(ntru_ring_multiply(
            [1,0,1,2,0,0,1,2,0,1,2], [2,0,0,1,0,1,2,2,2,0,2], 11, 3),
                         [1,0,0,0,0,0,0,0,0,0,0])

    def testInvert(self):
        # Over GF(3), x^11-x-1 factorises as
        # (x^3+x^2+2) * (x^8+2*x^7+x^6+2*x^4+2*x^3+x^2+x+1)
        # so we expect that 2,0,1,1 has no inverse, being one of those factors.
        self.assertEqual(ntru_ring_invert([0], 11, 3), None)
        self.assertEqual(ntru_ring_invert([1], 11, 3),
                         [1,0,0,0,0,0,0,0,0,0,0])
        self.assertEqual(ntru_ring_invert([2,0,1,1], 11, 3), None)
        self.assertEqual(ntru_ring_invert([1,0,1,2,0,0,1,2,0,1,2], 11, 3),
                         [2,0,0,1,0,1,2,2,2,0,2])

        self.assertEqual(ntru_ring_invert([1,0,1,2,0,0,1,2,0,1,2], 11, 59),
                         [1,26,10,1,38,48,34,37,53,3,53])

    def testMod3Round3(self):
        # Try a prime congruent to 1 mod 3
        self.assertEqual(ntru_mod3([4,5,6,0,1,2,3], 7, 7),
                         [0,1,-1,0,1,-1,0])
        self.assertEqual(ntru_round3([4,5,6,0,1,2,3], 7, 7),
                         [-3,-3,0,0,0,3,3])

        # And one congruent to 2 mod 3
        self.assertEqual(ntru_mod3([6,7,8,9,10,0,1,2,3,4,5], 11, 11),
                         [1,-1,0,1,-1,0,1,-1,0,1,-1])
        self.assertEqual(ntru_round3([6,7,8,9,10,0,1,2,3,4,5], 11, 11),
                         [-6,-3,-3,-3,0,0,0,3,3,3,6])

    def testBiasScale(self):
        self.assertEqual(ntru_bias([0,1,2,3,4,5,6,7,8,9,10], 4, 11, 11),
                         [4,5,6,7,8,9,10,0,1,2,3])
        self.assertEqual(ntru_scale([0,1,2,3,4,5,6,7,8,9,10], 4, 11, 11),
                         [0,4,8,1,5,9,2,6,10,3,7])

    def testEncode(self):
        # Test a small case. Worked through in detail:
        #
        # Pass 1:
        #   Input list is (89:123, 90:234, 344:345, 432:456, 222:567)
        #   (89:123, 90:234) -> (89+123*90 : 123*234) = (11159:28782)
        #   Emit low byte of 11159 = 0x97, and get (43:113)
        #   (344:345, 432:456) -> (344+345*432 : 345*456) = (149384:157320)
        #   Emit low byte of 149384 = 0x88, and get (583:615)
        #   Odd pair (222:567) is copied to end of new list
        #   Final list is (43:113, 583:615, 222:567)
        # Pass 2:
        #   Input list is (43:113, 583:615, 222:567)
        #   (43:113, 583:615) -> (43+113*583, 113*615) = (65922:69495)
        #   Emit low byte of 65922 = 0x82, and get (257:272)
        #   Odd pair (222:567) is copied to end of new list
        #   Final list is (257:272, 222:567)
        # Pass 3:
        #   Input list is (257:272, 222:567)
        #   (257:272, 222:567) -> (257+272*222, 272*567) = (60641:154224)
        #   Emit low byte of 60641 = 0xe1, and get (236:603)
        #   Final list is (236:603)
        # Cleanup:
        #   Emit low byte of 236 = 0xec, and get (0:3)
        #   Emit low byte of 0 = 0x00, and get (0:1)

        ms = [123,234,345,456,567]
        rs = [89,90,344,432,222]
        encoding = unhex('978882e1ec00')
        sched = ntru_encode_schedule(ms)
        self.assertEqual(sched.encode(rs), encoding)
        self.assertEqual(sched.decode(encoding), rs)

        # Encode schedules for sntrup761 public keys and ciphertexts
        pubsched = ntru_encode_schedule([4591]*761)
        self.assertEqual(pubsched.length(), 1158)
        ciphersched = ntru_encode_schedule([1531]*761)
        self.assertEqual(ciphersched.length(), 1007)

        # Test round-trip encoding using those schedules
        testlist = list(range(761))
        pubtext = pubsched.encode(testlist)
        self.assertEqual(pubsched.decode(pubtext), testlist)
        ciphertext = ciphersched.encode(testlist)
        self.assertEqual(ciphersched.decode(ciphertext), testlist)

    def testCore(self):
        # My own set of NTRU Prime parameters, satisfying all the
        # requirements and tiny enough for convenient testing
        p, q, w = 11, 59, 3

        with random_prng('ntru keygen seed'):
            keypair = ntru_keygen(p, q, w)
            plaintext = ntru_gen_short(p, w)

        ciphertext = ntru_encrypt(plaintext, ntru_pubkey(keypair), p, q)
        recovered = ntru_decrypt(ciphertext, keypair)
        self.assertEqual(plaintext, recovered)

class mldsa(MyTestBase):
    def testHintEncoding(self):
        def makevec(k, *positions):
            a = [0] * (256*k)
            for pos in positions:
                a[pos] = 1
            return a

        # A real-world example from one of the ML-DSA test vectors
        enc = unhex("080A2EA2D8D9EDF696C2F1FF707186D7E71011577FA1AFB6BC1F3D5F7EA1C0E1E2021A1D3C3D51B1F30000000000000000000000000000080C11192129")
        vec = makevec(6, 0x008, 0x00A, 0x02E, 0x0A2, 0x0D8, 0x0D9, 0x0ED, 0x0F6, 0x196, 0x1C2, 0x1F1, 0x1FF, 0x270, 0x271, 0x286, 0x2D7, 0x2E7, 0x310, 0x311, 0x357, 0x37F, 0x3A1, 0x3AF, 0x3B6, 0x3BC, 0x41F, 0x43D, 0x45F, 0x47E, 0x4A1, 0x4C0, 0x4E1, 0x4E2, 0x502, 0x51A, 0x51D, 0x53C, 0x53D, 0x551, 0x5B1, 0x5F3)
        self.assertEqual(mldsa_hint_encode('mldsa65', vec), enc)
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), vec)

        # Non-canonical encodings that would decode to the same vector
        # but fail the "is it identical when re-encoded?" test. First,
        # swap two values in the list of low-order indices.
        enc = unhex("080A2EA2D9D8EDF696C2F1FF707186D7E71011577FA1AFB6BC1F3D5F7EA1C0E1E2021A1D3C3D51B1F30000000000000000000000000000080C11192129")
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), None)
        # Then swap two values in the list of vector element end positions.
        enc = unhex("080A2EA2D8D9EDF696C2F1FF707186D7E71011577FA1AFB6BC1F3D5F7EA1C0E1E2021A1D3C3D51B1F30000000000000000000000000000080C11211929")
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), None)
        # Now put an unexpected item in the padding area.
        enc = unhex("080A2EA2D8D9EDF696C2F1FF707186D7E71011577FA1AFB6BC1F3D5F7EA1C0E1E2021A1D3C3D51B1F30000000000000000000000000001080C11211929")
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), None)

        # Extreme example of no 1 bits at all
        enc = bytes([0] * 61)
        vec = makevec(6)
        self.assertEqual(mldsa_hint_encode('mldsa65', vec), enc)
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), vec)

        # Marginally less extreme example of a single 1 bit
        enc = bytes([0x34] + [0] * 54 + [0,0,1,1,1,1])
        vec = makevec(6, 0x234)
        self.assertEqual(mldsa_hint_encode('mldsa65', vec), enc)
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), vec)

        # Check that we can encode omega values but not omega+1
        vec = makevec(6, *[i*25 for i in range(55)])
        enc = mldsa_hint_encode('mldsa65', vec)
        self.assertNotEqual(enc, None)
        self.assertEqual(mldsa_hint_decode('mldsa65', enc), vec)

        vec = makevec(6, *[i*25 for i in range(56)])
        self.assertEqual(mldsa_hint_encode('mldsa65', vec), None)

    def testFisherYates(self):
        # Unit tests of the constant-time implementation of the
        # Fisher-Yates shuffle in gen_challenge.

        header = bytes([0] * 8) # signs (usually we make them all positive)

        # A simple case to start with: put all the nonzero entries at
        # the beginning.
        self.assertEqual(mldsa_gen_challenge_internal(
            'mldsa44', header + bytes(range(64))),
                         [1] * 39 + [0] * (256-39))

        # Set each position byte to the largest acceptable value,
        # which should put all the nonzero entries at the end with no
        # sampling rejections.
        self.assertEqual(mldsa_gen_challenge_internal(
            'mldsa44', header + bytes(range(256-39, 256))),
                         [0] * (256-39) + [1] * 39)

        # Now for an interesting case. Put all the nonzero entries
        # almost at the beginning (avoiding entry 0 to prove we didn't
        # run off the end of the input data), but each acceptable byte
        # from the stream is preceded with a full list of _all_ the
        # unacceptable ones.
        #
        # For good measure, we do this test with the largest ML-DSA
        # variant, so that we're making 60 rather than 39 nonzero
        # entries. Then the total length of the input data (being
        # quadratic in the number of nonzero entries we're after) is
        # way bigger than twice the size of the algorithm's internal
        # buffer, so it's a good test of the loop that detects
        # non-termination and tries again.
        inputs = []
        for i in range(60):
            for j in range(256 - 60 + i + 1, 256):
                inputs.append(j)
            inputs.append(i + 1)
        self.assertEqual(mldsa_gen_challenge_internal(
            'mldsa87', header + bytes(inputs)),
                         [0] * 1 + [1] * 60 + [0] * (256-60-1))

        # Now do the same with a nontrivial sign sequence, just to
        # prove we wrote those entries in the correct order.
        signs = [0] * 8
        primes_up_to_60 = {2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59}
        for p in primes_up_to_60:
            signs[(p-1) // 8] |= 1 << ((p-1) % 8)
        self.assertEqual(mldsa_gen_challenge_internal(
            'mldsa87', bytes(signs) + bytes(inputs)),
                         [-1 if i in primes_up_to_60
                          else +1 if 1 <= i <= 60
                          else 0
                          for i in range(256)])

    def testSigningBoundsChecks(self):
        # Some ML-DSA test vectors of my own, designed to exercise the
        # bounds checks during signing, either by generating a
        # successful signature using the maximum or minimum acceptable
        # value for a field, or by generating a candidate signature
        # using a value _just_ outside the acceptable range and
        # correctly rejecting it and trying again.
        #
        # I generated these by test-signing with the same secret key
        # and message (themselves taken from the standard test
        # vectors), varying the random-seed input (simply a 256-bit
        # integer counting up) and tracking which borderline cases
        # were hit. Then I fed the same inputs to the reference ML-DSA
        # implementation (including my custom random seeds) and
        # confirmed that that code and my code generate a matching set
        # of signatures, i.e. we agree that all those
        # just-out-of-range candidate values should be rejected and
        # all the just-in-range ones should be accepted.
        #
        # You might notice that this test only covers three of the
        # four validity checks during signing. The missing one is
        # testing that the product c . t_0 (of the challenge with the
        # vector of low-order bits of t = As_1+s_2) has no elements
        # with absolute value >= gamma_2. My random search for
        # borderline values didn't turn up any cases near _that_
        # borderline - and no wonder, because it's actually hard:
        #
        #  - the challenge c has tau nonzero coefficients, all ±1
        #
        #  - a component of the vector t_0 has coefficients in the
        #    range (-2^12,+2^12]
        #
        #  - for ML-DSA-65 and ML-DSA-87, gamma_2 = (q-1)/32 = 261888
        #    which is greater than the largest _possible_ product of
        #    tau <= 60 values each of size at most 4096. So, unless
        #    I've made a mistake, the bounds check on c.t_0 shouldn't
        #    be able to fail _at all_ in those parameter sets.
        #
        #  - for ML-DSA-44, gamma_2 = (q-1)/88 = 95232, so you can
        #    reach the bound in principle if you add together 24
        #    coefficients all of large size. But it's still very
        #    unlikely to come up by chance, since you only have tau=39
        #    in total, and although it's not hopelessly improbable for
        #    24 of the 39 summands to have the right sign, they'd also
        #    _all_ need to be close to their maximum absolute value,
        #    while the coefficients with the wrong sign have much
        #    smaller absolute values to zero them out.
        #
        # What about hand-constructing a test case? Even that is hard.
        # The nature of the signature algorithm is such that you can't
        # prevent c from being pseudo-random; if you knew c in advance
        # you could _maybe_ generate a custom private key in which a
        # set of values of t_0 were large with the right signs or
        # small with the wrong ones (though even that seems like a
        # difficult lattice problem at first glance); but the whole
        # point is that you _don't_ know c in advance, because it has
        # the public key in its preimage, so if you make a keypair to
        # defeat a given c, you don't get that c in any case.

        params = 'mldsa44'
        sk = unhex("3edb47ddbb39117a4e5cbbe3d24306fc65933c3f50af588d0bea8f73161f4e213b3733a74280a7ba1402e9b1bb4ec65fe9e70478f0769a799e950e070b364e4b8f1d6ac279b50fdd0da3d62c23bb4429dca1ba32f029b2adb8339d52b18e3dbf23c59fc0efeac52e8f505d7261188608a9f8f0359066bbac4418dd376cc99ed19b188e140381112030dc44220a40508016059338401a264000284c4c248080b830c02809d8304064a86d48222ce0c8315b8470e34011c484711326251929910a24701cb38544142210a16d21c25001a51194448d14961009c4905c408422853059360c0b2922cc1009080568d9148c0390056290240a9945a1082e59306c20006e24408a13109112123141b41021374e58288e9208525a04840a270c4b446d9c0225d19280d4048d24415222420090128a42288a8b203014948c50b669dc980120150c4b286a031770019125d33222d4044264428c51289148004e5412621948301a434909156e12c064204205cc94241b251288261101b26d18978000c7859c16085b346d91a8301ca371a42625d99024211002da3409031771e0c40c02b36813b00023422ad3363158820d1a280401160004a62919c0640b096521446e21a8809c0826a11086db2291d2b85164169014854c8b34644b408ce3282ada206203829089284d1a490ac2946d14c6418004301a388099b201012206c8324aa1344e088864c43681d8060d5bc865d0286e14b9050a230ed3043159128e12b27011257203b120e42010402845db982923346c0015694b00460c3641e2b851211080842070db102d09b868004682d13268148661820649c2928d8c9071d4b281443852cc440a881631d3122ada02811829459a0248234028d2a80c092142838661e386691142111cb704c416420c3192c0a40493882c23c97091023143b82154a82489842dd194081a150622824014c28151c4319a3809cc36868b3201932848533480e2120cd80825d8324659c200419648e0a62109a471898049d94620934201c8044121832824a3841aa24c1c0471daa845a144819a148ccbb220a2b64d4980482014319bb2255a2012db386a2248640ca309c0b04998164123170c10a8608bb64009206a1b1531089064d4a8210a09649c162a9336696414420b8048c014245c9804c9220a80a26589264291b00c5416409c380e48246613c5704c04240a24621b94501041259298714c444463123148c04190228ca4a60d411842c3a470011909bba86c4a837eb68c5b0ffbda68ce3511ee090cb3ca31f4e88ca8fd583347ad9e7cc32255fe6a97e7a8aa09ff0865028eaf70e43ef861e42c9749c45e19f8dc8441bebcc80d7f6440a1f0c299d63a5686aff5d40bef573935a07844d45bc5f954d68a20b7ee632ff878938249d329799a7b55cdc64163587df078a87be8af7234a9d6f1694a7c7269e7f11f23b74de1a9d2871f60604c0ccab2e31c62d4cd253b2525ca43e1f66c5e8d9ccc64cf4a31c51a75b10b99f7f04a144008fb83543a5fcccadf4b4fe3aac5e569e0c6e4e6c12cffce9ca8d407ae7569f9ce84f03b401084e8250a470b97223b1fa9baf00339599ad848b6d44630d8b331bc12a0737577daf9bae75a2d0bd88547b74314c0a6ec5e857c1bbd82f58197a9d5279b3a737961cd5cc8940a75874f6beb405ea87287dd35ef8589e36733abfe2e66fd447d286a1407f056d183556a589e8f30d19033f409d12dae7fbcc4c487f9be17fb146cb897604a7882b1e070354212321dc9574cc64b2775a5a6ace0198356196c122bfcd0e1f11a1118658164f05a39d23b4d5c02b0ff65b21a922c63a0e933d3bb717fac5e29dcb9a6ebbe3593db60894eeee81122b891b53e28b2d1fd7d3e44822926b856196dafe294fdb0b63598dc20a4ff174681c6a508061bcb57e05c4bdf504a862127873b4f3f1c7d0dcaad970d97ac14d97e6cb2e5e3f8ea4f6dc2fb20e46467f36ae90922e6ded70303101d6ac95bc0c59897dc79b4efb612c0917dbdc7918abf0cd8c136db35ed860e79f0981b197b3bdc2561ad22d6e7dc0a10057512b449f96857e2a9b4a0df1f8e74000c662c8b7150c32c4a14a8bcf92345522b0c67c98263b83c6bec3f4655512ac91c18ef455b1fa751fb049b6e19158542f531c2cf1498e42e88dc1b03511ad58b42b2f6e9e74895c4ea7d10ceadc7ca82f8bcba0567edc6d42112ecfa0009d7211cae621303f8a3f45d84818b73b465990f51de23970a40bfca68cb0ef005fb34afbaddb2bd966d252116ea6d41bb6209e01cade079513afee66868a889bd7559916230ef6421416770f98816f862e7c05ddae07ced8f39b54fc225f1337cad1f31d04913ac154e01e1ffda72a1cabdd31b12483a225b06d138d2c24d51fef59cd4cf17f8cb67fcce5642eace09320d3d297a82c5bc9b9d273c51302eb551d7a7f2fe06e71a5bdbf7476fb1f91c8f19f4bcc89d2fbd5964bb89ae8501c23803e64f4a298d60fdeb5f083b59b93e5bfe3fa8e0bbb63792524c55fc11b4a953fe873999828c808069c9219deef8d392db9930dd874798bd43255bc9cafcebeef7b0774e9932d7996dd107c93e01199716a671e140c1732ee924441faf26d69958cd8cbec515310f3cecf8fe1b3797002eb9cebba125ee24c9f90d549bc069c9720147e65b7e6050549e6cc9696f782d721b6a99691383537fdd1d72389bf261a34da4953455d1beacef924682abda140d140752e540eff302914721c88bfede7a40ff29938710d10f8bfcbd63372d8eb12b2e42bb698341bd80908064d7c57e5c2dfce96300a57f4399b31f7ba458ec24f67450e90b760b22dd6f464edf2b849eec0d185ea38668e978848965851331b4f712c4692b754469d7bf352ae6cec3f0bc237fbc05746d7b480117da632096f22d8a520f6797fccbf0fe531acc15d831e6eb5cd9dc2d1803777f96fdf29c32d100e79ef6fa8de2d40fe7e1d6bc39b7bd8de04a5984ab29991f6229a70ebedd7c45d0c79ed94e770bb91298d8292e0e5c8c581d1ec13f4abc69dce9e8ed77662dd78c97dce1047d12e4a99d09ef2dc69c4422a0cca604343889ef3282b135bf93baf4a5b6a1dbd872acea8651e7d222f8663dba8301098134fa066ee0339148f02edf9cba2e06a3a577c0fb5c4f9bad0d29cd4e0cc1f56cd5fb70cebff44ea58cf6ea2c76283c87655e34530fa0682d0e38a9eceb99e810bd6b0407731bafcdf934d9364183e9a0fee9cfac8032b08e455165806e7b359a0b75572d731de1be826fa3cb4255a52352fce9f515b15dc439a1a0611bfecd8c7bde8bd3f46904406ae1a3b30f93430a1f867260279b3a76aef1bf76a2d2cdd1f4c242bd41e5abce07394c60d51bcda89747b37d5f348f651a6f14c4c4dec85ee2fe051714d8ede92c9c7da40dc186e0b769994b85c7b65bb02cf815c7d069562623b1b2453f90778e80ec06aa7ea86ac17d551c269e714e941323dbcfa7927570af759b08ff2fcfd0b32de8910b038421988f4f82034824e8fdc695d2d641e89a691a66fe7498e33faea113057e841c0b1ed896e43cf3d696e8faab56ace0a0ce61fcf5ab647286324b1871")
        mu = unhex("8e887988b17442551d5e54ffc2a528e582866e76696e6e3dab627c890ef2eb63c80d6f76dcd4616db94c8ceec3bcc7518ddbd40278d8cdfefe555c12e2fba1a9")

        def check(rnd, sig_expected):
            ok, sig_got = mldsa_sign_internal_mu(
                'mldsa44', sk, mu, be_integer(rnd, 256))
            self.assertTrue(ok)
            self.assertEqualBin(sig_expected, sig_got)

        # The successful signature includes a value in r0 taking the
        # minimum value of -(gamma_2 - beta - 1)
        check(0x18, unhex("4585a5adb1b4ab0b28908ddb8ef190b660b2ec3738f70b27fbd27db1260c4ab191b73f1dc0fa5d7b9533a79f34570b15f8c2f2660c293471ffdb6e061fa47d992c945407991b68adc701bbc03a42e507f94418185e7bf91c10221941bf1eb4d32ad7e06c42fc227c8d85ad5ada3e6a6b24cc103de0edb93dd6705773c130bad36a7c887911caabb6e33f149b04d21562f55787fed09d3f098054af3843537dbb1afa7a746c0502e8ac9e99dbfbb2481bbf8b6521bb607e422ee25b824631f9387aff09edc9f19c7f63e9bdf3c9b87573e67c4eec8a8eb861d4d91f5378273778123ac52656c5d4e604fc882e6f9568b9f23ee9da485416108395850fb1566beffb121735dabd4bb8d458e8ed270f7ffaa7894dc4a5b8baeda7ef7713fcba7fd69d0155178025ad28d591a5615f02a54438fcbccffe1e486d6dd7c66b7625259b010e75242ff96691084a186a19dcbd0eed21a7911ab9471f9eb9a8b01da46384eb445711c2f2440f41eeb22e671f146df3547481b4ef6268c83a4331e4c8430b6993be83c03d482dc11c273682f6b15f90d46968db575276d5613c8323986c836243b7bf906e8d91cf6baaff67c9c1fd9812b658fa41f155110707354a5fbdb2abdcc76b8944074d0e011ca67dc5a5d9fbab1db9411a317151d647724e8f33062aab91e75bcefe51401e21460f4d99b9da82fe9e79803dbf6d27edb10c7437b06e264fe1a27f238540911566cd848077644708c48500db34fc6b26795ad85a2c1dd45d3b4bfa19ad9534a081623330b68b8b921b54093295cd40189768fbb73b58fd8d1abf16944771879f0ca6d122bf43d1e6b62064f4466a03f30fd117d63f21c1a8dcdac586cb8968378b88275f58c42ed06083d160035253d43c293000b9f1c24ec40ca183862972e4051a54c43ce072cc40c4a54e7a3c53db005ca84edf7f0ff3836705e6651b73b009e54626354507a312873172d6f8d6150ce2782ebeafdf148e311073f8c99348e2330aff79377e6145b056b37d5dbc4ac7bfb5bf070eb2a547b5d2107e92d9d676d3fb7a70cfa77e70d46d2ea0d07f24dcbdabb0c6a9a96ab018918ac53e7220a45711bc7ced8fc10dc1e4c6dc8b4d1c6cbb21d8659d1b86685fb5e46ff0664d9259cfcfb0383eb0bbc42e4c7c7a79dbdc3a04a313dc4f4fd9f6a345b1f9f5ff9a21d952bfac215fee7e5c2edbc3d69a62210310613ebbbe9f70781c0cc3a6b8ddde4c7d77b4489d103222fd584c93de09c6e643c6b6a14d20e5c150f3faf70ec5dcd89aa115c05b638122dd9ed3b2e5aebe3f13c48d7dddd210b0698b660a3eb0912ae85c317c54f13da8b044df1a1a975f799785d83bc4f3dd3abbb0f7f9e74266383bef94600d6bd592281064b0e4877a9b8c786e5b53343350b60aae80650e0621a80c4204d2589e9eccbda58b45dd9ca7d862166d728a9f72dd16afc159f54557bcc58935568f642884684750b1c133794d21752f750ef959ec867396728a5c401b6f3f2822822063cb014b6db427ed49337cf0ea8e8712f89e402302eba30129b7669144994741987fe4b06578a5a3a8d6183d54611d837d8bd152933779a91ab3be0ebd86cfa23845987ffe345dcd334d85fda7b41ad63ab0aa1b77905901b05d8fb8722dda5c707612cfb32dfce0cfd6ca33255393a5390c323a8858d4f956a09f2c577d78308479b71b59866ae9e4d0eff9b95afd983ad1da907cc21bd1d66000ccc0b1bb3ce8857fff53a7708983526a0f4e784f2c244f572e2c9ec4eb4c346d74d71a5904b8735d8830db1f0590c220c5527f2f489fbd83931c9edc8dba4f7b262f7082dfef6b3cdb8cee6fa2e43340416a3218fea6cb4aef3016236a83cbcbd71cea6947bff3e5e247e114f9c503ce60d2b1c61d1f5c3594e6520c5710454366b04b438020b3b6f3c205736c4687b9f705d0b5de63ed998dda357cc04026fec22897aec69b8bfe1a6398669dfd332283868aa51d7d546afce2bcc9b990362dcb9aeae9295c9c81d72974d1ac557e51d11fc893cf5720bac79423dd55ec50a7f691809ddbe9f2de60358f8b6df9448411a0b327546bcf18e1ae14004fc0e7b6dbe73c140a0773e31ec57b3d60cc8e60fe4e3ff0cadd680ed5728102725da25a2301b87d03aca0f50da28affc8a70d8440df25a214b27389b3aa4eddc5e7bcf7ae80c2043c1502aa8eef8bd0f22b6c10f2786915597501707acb6650b14a533b695396dc8322873efdce31941251ad7b1c9756447004038b59dc2590daf60262a45e40405106f94d055eb15af6db4bbba68faaaa93c78adb713ba5a52a909ab284be706dbdbc815e02db4ff960aed3a9c5128920ab361ffeaff60cd3c14e475d078dfbdfc49180a124c0179eb969f65176a1b79c21a8bcd6c72c8414d5bed0ded9d4f40d776e94dfd760587c9fbf2cbc669ee3370ad27ad129142ae523f1f8ee2c8f5bb3b5eb1f59857abecae764166b8b129daed1cd62c99ab029409ea3673fa7a1f7a941d9a0f48de61a55d7727c5ff9b921d66917d59e355476002c5e9e19d1a96eed0c47b7158a5b2ac5faed14869acced8aa0d44818313f2742a44641864996c6f876cd2e9ca54950d7de1e7e3508cac28565158bb9166ec7769bcf1f3ef0a294ff1467a8d8e2691a3d2668ae422e247f3c647fbbdccfa83ff86a648e59ea018d8bacb1bb48faa4d53ccb3f9e25b4b43bb7957d24a1ecb1217c8989a328db080ae14f2cacba375be544baa90d5153bd1afbe1797b77f37410323c304929e33279a43fc1309334fa43eb020b3ff10bd710a2455971088f1336932d70fc018195d04d0d9410d4c2c1e9a52765a19a74e9bf484e0ff86d73d1632a792a3993bb2dfcc804c1c46c0cd2fdb9f2de1d7be9a26ed208d57af4f53910089bb1fc9b6189a0b56752da76be4c3dc32caf2bb349f104f0083dfdc79cc4bd38ed76b62c1d76aa1fe5d91f5a5fc566afa403ecbf7c8bb573d6b6600ce31e8e512a9807fa472a84d45a6b74053e2036435ab9952eac795339643cb4b622e29587e113ba3c441ec3a9f5b3b5f40cc3e0b39c4fa5f05e24695b96d5809427269fd3133c65438d6f1d725105dda6654d51b1eead369e4a1d0dd5bd4d9f1ab77617062eead37ba84c9422a419a95093857257e2a3c95b8a51d5f25d5a3edd94864e98a6e12ab7c134c3f64d67a1e98ed968cd160ae3ad225aebf61f0ebf91311379b1568a9a98ce9e14be95f845ced2d1d9c0f7d5540962ec9b23ff3f6441466a694923d3c797729fe69db103e80954fdba4d9b5511482236696f797ca1a5a9d012191a2d4f7375769b9ca2b4ccd1eafa03063540676f7374808597bfcdd8dce1131a263d818da9d3d5d9e4fa00000000000000000000000000000000000000000000000000000a1a2a36"))
        # The successful signature includes a value in r0 taking the
        # maximum value of +(gamma_2 - beta - 1)
        check(0x62, unhex("8af53d3911a6834af80f5720f73f874d76c0c4b1e0b15daca900aa1eeed00a9f2a2b033c1fe44889c3266c942a683c2abd507d259e66045a00b30302b3f19b2144587fa7b0b57b881f90462f87dc65a1d06d9804bf0edd341b7353a51ff9b6c60789271f2ce66de3e57d44ed8cbfe59d1eb648bb3acbbfb7efefe445499a16b5153ebb825737ceb2071668736910122dfcf339d518ee948148463eec73881f0e61b59a45b48d930337ab8107a8563c881d7096b0ca3b9dad086ea016f40428596f616593d8318f352ab687aa5946fa65fc317fabcf96f4793ed5297c4f27bfbb6268b29dd30cb06d1f59e2729576c67cf0b2ac19ab4b38dcaad1e1237a0efc4ecac11e01455c4758e713b8d6915c3ed317e53082f1d98bf6d8f003c0f83fa2555c77f5a66537894827514139b50c2fafdce59d2c36cf1f4800357c2dab42402eadbb5f6de7613b4f2741960c3653b8ddf91a82a8e9d3da5b765f57c88d46f09dfabdb1ec2a5b2aec60ac3b56391d5b8fd46e47229bb2215d50a4e1f33c3bc76e93de26aa3d4deba47fc66c37e17dc99683ac3e9a635eb5fff3167585fc1347af66aab2f7690d55454538dcbff9eb59ff270a58906bd6523f1ae9dae9c7a453ee42d95d7d1c398d5774c9d3fa055e8f7b78b23dbcf38e5502931c027a2b4b716300cc4b8fa7e0aa63b78e4f572c2bc7701ffbdbf5ebd7ca6c14cbce562e207761a25d4caf3b2c7a458f5d8e5bc73489018ddbdc27918276004e0fba7886463794159da23821fc1c5cefb683f4be5eb67327828bdbcac179aaf3e00c983e66172c8146bbc22e42b64c9815fdbcca8089ca443a5f751e1f3068bfa1eb84b7f9a852e7ffd67119e688070fe810623890dc2af5cc1d61f0dd5bb084f2a2549aba55be02fd93df16a1dc9687d00b42d6831fcbf4698131272517e79db394209a0b874f06cbacb8f2f4ee34900dfe9222a0c4ab8f72e93c2dd7e33f0f241ff716b4ed9f051dadde4248ca42db6a48f071cbe5ef5d34b406fa2a811951402f5b5e331e77795ac664150dbd3c63a301369441d52796b1b19dbe03bddd7c9443cd9d44ee2597f94356ac399b3a549a75189b334ce3862ae5f156d3093039a93a636bf46620a6281ad04a4ff71e4e02e14271c4e4a60d5268eb1933e3c47e61f9fab091335dd9dc5fe124d5e5252247590c8bd5281936294c46c482905d6e0d22b6178b5ed50c9959b0a5cf92480f78ab9ca832474bc36de029c7c06ee3fc9cb16175870eed91eaae73c5e6796517d3953aa8730eca4d2b277d78e67f200280ddb4d9baa08706e3d77589aea912f808cc83fbe023f8dce8a3bf60c00b3969111cce4a1b676ff0ddc3ead7549f1cd6933bba17ce0f42f6857274e33586f55d481671b92f62875d29510827550ebd442f551439a647581ab73f2007abb521caeed5fa4fac0199450b6bbd5f490179ad202e91df5e3261f15ac1308fa22cd3860112c719e6f38a7ec0cda5b44678008505f41467a642405f92d099c24ab4780f592d948d0ce3eaf67bc379517a2844ae18c6deb3610685b431a9bd1547ef8fc7179c2a156f978f7d98d46527faebf22e37122373ed2f058533d725709c9ec164582ff566fa16d89a90e71f5c35cdafd86178dfd0177eb5e3970953527182943a82eec0f5d6af9165b7f1e9f2a1c9168d9d68e210a8a5b1f956ad2fa3f044ef8ca529fc3285379a03428f01e3ab96c25be34614799c5a9a488135583673e1e06442d2543d65be6ee6067809cd0318b66ce5b9a98b263928ec66eb4bf16c710ec834001f05c8938f788c68175c80e34524e013bc33a0c2b119ba22c4c9d37c73707d25f1828cd9ca9ab509b8a6dece1901e9760d05427d70284764a28f0d230a6a5c38edde1e40f0be69c745cc6a5272d83b8e2934a9d93ef59008ff16c6e15095f86e763ed2a2ec6a1ee1c0e214d144995b1b466110c6645a74922146fe421f5c895303885a44352fe9330c4ef96800b9650c2c1feec70ade20d0cffc5ff2683f7b27b366381474361946d4e4ab3d117fb9805144fe159ddd7bf1a6a5737eeb1acdffa9581a19d6a4c92cff3aa5a2a631acc183b551d5f93d7546f643e37d278ff34a960ae8300c4c6db908df399dd092633fb376b869ff96a6216ac3a6902991488907a6f4f006f50742fc93b0b24fbb38315193a6f96a545977772ae6598db949de2e28e54613235a5191dae7af011a26f88b6b0a6c6fb130aac4c181e203c6bf63973ceab3db5c49120355e9b79cafe7e8d6eb005e4671b174c706b98cd80763101b227f0c7e6f88b928e6ae4935d7d269297b6fccb8a61399f9d3f9acc6e97017d3f02b4a5b3690deaf4af4434c74d3237bf573fde4becd3687b6c8b4ddb8af3bf365d1541f4ce4b81484b5aa8e59c5217e104fde70614946c97b06070dfd98fb3f473bd13840604e00b255a8bf4cc2969e8c91ebdcdd355fa6741473d17882146e065b16cb71c5e19a95b0f047c45fde1f42d490101177aa7e3c164cf7f199e12bb1eb62d8dd864e87a1241df2e43d6822625c1ad43d4ca5fe31cc75d44a9a5453d8a9f166cad222a7e288b6bb6d9e1a99326428f23cecd8572685ab6cb2f214933dfbbc186b1e35089be2d1f40302abf07d2f2862ebdf81a59c30e7f67cd33720e29a9f4b331d7cc55328c065c8d861dd66f02a5c8552d21d389c815893de856c5f494ddfb0bf0443a211976ff0bc7035e5099bd0a25094bc8986c6f4d4c3718eaa700f2d9cb806fdd560b41699ded980e28c24fb159ddfd8a6d8ca5bd00df13687d14be2d617d51ea08e307cf09fcb9e1ada1d389cb09b20e104e05703ea7314000b6ec27b0ba077b9c019eda27c52d81be9c349f302468ff0313c843f3aad4cf2500a9093af405d9799a89d3327197a725cc12e8f653960243f45ee8c582ed512c6a74b00ef5189615f6c3c911e09fc8e9a4827599539f6a96be12c0db95d3e8988d9ffae2991a16d92667831967b7a94e4d6caf973c26ea44e0be984ecc35515b053a5b4855d8edf2037aa2ec3a06e279184552b09d61459e57e83223cb48b61c949a23bd3ca53ac6b44be35803fa24dc533dd1f74698f5ad52acc77f2b803dbb4763fa3692726de7f0bc6cf7c512a2c8575f9d327b70f47544537f97c27bf20668cfc0875599439a03cb200be4cd232f8ed9166813da26c7eb36324090fbb71a7c7a22ba7cb1511543d3b21f90e635a354c59ddb90a83366724f21a906d4aec16cda2b4eabb4a931ff3181e43e16c106cba887a6d3fbb88d04ced14e7ea26f9cc089c0c0f28292e47496167698495a6a7cdcfd3dae4e9f9031e214a5059626e7099a5aaaeb1b9bac4d5eff2191f222a3d686b7a879fc8cdd9e5e7f1fe1c212849636a6d787c7e9eb6bae7000000000000000015293a48"))
        # The successful signature includes a value in z taking the
        # minimum value of -(gamma_1 - beta - 1)
        check(0x24b, unhex("33d6a41e20e6ea1289ea00a8a0039f1d7aaf237d34f9d647b8f75e40386b9bf4d45692f411973bd30f69b1749408fe2c70f01943862d5f8b7c1424e1bad374add4fb1bb685fea521fca08b166f15359b0ca03f58bf73d5cf9213a28a42822d80c9398e7d6913b9feac6f4e4f5130b806a9a32885c7349b99d256347ae4a03b8518afa99b437a2c02f83f53b0a8bd1b900e9e545f1d0e52cb4ce9a84d976ee2e0641bd13b514e752dd53c07d1223000e6380ad87a9b556b0c611c1eb062ea2e4d028e5baea7e2517ad1c8b4f33762c64e1b5e3344e9b35fb36940ab617d9ad90ed24d292eda0aacaef3fa2bd5d0e945be26437c49d7a17687a27a48b6ec38df69e6a208794356ee492ab6567878f89332421026b9f43c6a118ece8579693a8f8701736eb352d6b41ee94258295fed3b31e3b231eeb59bf6cd6a89cfc84d7bf01a55608714982989414fb59eefd6d4c87f2b8d2396fe26631063ea41b6249babb460c911193cc999c3f97282ae04cfe19a2c68ee075252eb635d0d60e48db548ed4e37cdca228e2e39c8949441e3ead61f612322d16accb5625bf91426b3f49016a4bc14af41f0e0ad411d8f276c668c974551ba7c5c0335607de77da14118a27722e1a0538245d5b4346ba2c70f2ccd4e7ad7bb8c59425ce78f18de9b716b7b84bf7b7bb17bf4f2e1a1616c2f4cb7d38b8aa94e2def8ab57318035e881d541fe6b87bb9a68ce3f1f102e2f0a847a9e55655dce22ae6237ba00953ca9323729a91558935828258256401e7e16056a521c4b6ccaf3039b2fbc91c3e0a5fc62c4cf321dfdba7092da1cd1f15937ad733099a34e0bde18d1f11b10cdec18d2e17e766d6df4e0aac3fa51fb7b8bf83b0844e42f9308155d6cccb05d6643f13024be53d1246243fbb855db6762e5d0248a5d22f1aee7e1ac63de9b1e40e11b6dc5fdf85b5e00742a5f947150ac481eff732bdf8ec364ebe1c6845f4421a255c52ec02ddb284bff208cc3bb41b6dee0c54b9206268b2d92cdb2c9b44ab7db3925c97075b3f5b52027f009526c67b5a1a6cea5d21d36f97ee4438d4b93003884fa665d2da5317121c2372e6abe54136aa43961e759e1ca229fc980868960c2a41daedd36083bfc8341c93e0c8f59180a3bb1b878a6b25b1bf29389ff904fbef0a232b34836ffa6cc34f2cb6e56d0c3117b8fa49efedcd5b5a2534ee59c2e85809cc484c484ed5f42b276d3b9acf9445d98adb28ad3d81337fa9d5dab005dae63669640986c98e5267f9d1ef0bad04ca21247f10443a52ad4b6f2c849158d5c6336e0942156706c1b8d1990d230ca960ce050756b09c3ca1ba2adf4216d82d0ff4383d0bc3dc422009724e099ce40fac4d636ffa031f630b3d67fc0a8d634da71a3b4c61b58acb0a91f042f2964b12bc84881669543087efd14e61b51a12b9ff51f3a8449558cf9a5b8dd828c95112852a515c147c683f1afeee2a703ed5e829277508be38609d074e11345eb806791fbbb64fff2408ec0e4f919789b447e462cdd7289e5f64779f86c51726cae63ef4202aa2a599591f5180fc34d09144112716fc34f0df74bce848833554e3a61d57dd62439a9ecb1c92fa1c108b69302f4624914a03d9b4e671dae55e42aabd5042f7c8078cccfe3cf3b9f8c844ba85d5499d69bad8ae28db9726310b6c913531192a6c0d5a67ecff636a7109163ad8d6e25f064edecd75718e10077d847c867934dad8dc46dccb74f0ae147045fd875efacd5f69ef89a268617fc2a7df5600a69dae8ffd9538cb86169fba4c0a0bd06a63e2bd833b1fc3baf70fa6a018d3c313c1261c22a6c09767b7a80c51ec29fd4941f993854c0bd0f8e9543788c019fd8f915e641607e596df8bd1d62702270d58d1d387eeb70fcc09ae176c2388a75c02a5eea20c3f6297f729ed8e01e6bfef64348b26103fe7161563b0dcde07d0163d7bf7d5e2b2f661c97c90df7ec217fd3463582826823061fe567dcc39dd39a6059250afee5d00a4384a55dbfe44614cd741a7d39b52fe126382b4a3d0b462228ea94235958c3f5ea36d921ec3fbacea44d1590002b0e6c66898740dd3479be59c561b27df462bf973b54d690f5813f0ed373a1f243d010759f37e228e05946f2b6b66b9803f6add83690cea9c7c3f594407b583d828275d5f443e4aa6a2028d0ca1ac3d7b9f4ef005ee9aff62479dc8e341aeb6ed0812901b870a9bb608a8a2809dc4d6652fc128016c8181132606b8a7abd2418a70e31933831476ef30a8df059df92147f08cab92b8bfc774e3a93de17baea37c8405a4d3962287621438075654120a926d1178e604a3d4bd91662aa00a07390bafa4b3c2723e6dc66c7867d2f36abc9a393281eee52e2927eb44171d0c460a2ca631fe222df9f271e4d228d9b843eaf0421d5dd5bfe15f5eb70db5031a7681ee01a68dad13e90834fd9afd2eacc2b312b332e8d594e75c69626202ac54409eb05f3f4421c0a3eccced26b6dbc415c0fe14dc6684db6277d777e3ee87d25ae0ac90d126c502e8e92b026eaaee0d538dddaef1c46472af20d8d50fb493bc07f22e22d1cd6a2d705ecce2f132abd5032e587f50a50d78cf26669b09eefef5b5f4279c903f69917b05be85806f7e0ef5b2514769850973f58ca7440de44c112c93865eb7ccedd355662919e7ab8cfa115875b62040a45198e4e75e948cbcc88b18817c73b593f4a13efac38d5e42831581e3e88b2bebfa3c88155c3df2f2327ed958e763e6dfe31b66fa418eea7150a819d4c4135aaaf75b83755c5b227f87f16a42ee897f4aabc5c25db74757740f3de3f20ca238480a2f1393ef3a18bef671379dbffb66aec9ef4821f6a8124af1f1cb998ebc2c07e3891330f063fb08662d74197fc469e3fc04c826e512171aefc4fe9e17972e261edb051d1ae4744186151bb8fa115e6a1a826ca18eaad9e2170989171a97c11c0efea082ca6088edc7ce28c4240291edda1c6b99fabb32679a171b1e4231ec9a924fa13e275aeaed49866ee1bf903569290165f4d9a6117499f894119cfd320c1dedbe6b93bc96e1cb2d0316e47d18abd9a4c5350d5101eb22bdfb57a284b6e2ba95434107d3de7116350bf9d70d9eb40196a69aa53b7bcc81d93490616fa5af546f355ddc4da1c4f50a9025a300a38e1f839a1ac641e87e9d009fd0cdd4c6ca8ec0ccf14c972344d00d1fe12f39a26f58c75b2a53e98e5cb83abae1eb2a486032cdcf27546f89935c4fdd42425f5b966606ecb859dc65c821e2eb163a41c92dd850b39a177d3cfb4edf3e7fe0560a171a3476b1b4c4d7e3ff071322252d2e6b7a7d9697acadaeb2b6b8bcc4d9daeaf0f2f3fa020a0b0e1618292a2f343a3c454e67719294979ab0d6ecf50c0f1d252c45474f686b6e738a9dc7d6ed00000b253d4e"))
        # The successful signature includes a value in z taking the
        # maximum value of +(gamma_1 - beta - 1)
        check(0x158, unhex("58208208e0f9ea8ae69e4705a3abc3f0a0aaf26271f71969b9e06a8f30ef74f146c925958ff5469d14a0fef28aa15af3e4590626d3380a8162877c9fa074c36f24cde3aae7f4cebf416ec1dc198b3f9cb3520d45a30cece7e8c650fa423002980c07392399815e7a5a6be84442cb927145d44395bb78057d54f310dd3445a062e4fbf2249d32677413916ef4f0ba098cab323ef3791a8f436ee3bd48ba4be1abbe182bc43b75fc28d0ddd288ee62b71f5cabf08b3fc257e4cd14dd7e5974624f357c00794867d28d934d7f3627ef3baba0ce1300fcd42dc533e659ecb8d6bd062538b62505bf726ab80b036e0b59b42eb35eb41631757310e1e4590e3fab49f3604513fca8be75b4b48e35550e6a90095dbd3b6a367887b2e17e708ecb9fae66e303765c567a540c961e6b8880cbfd2555052a478958b935be1d424cf5981bfda294877e266bc4f9ae94dc3ad9dae4290274234ea713d08dbd317df73929cb997b7c7f2743a29275fd31c976cbdb14c69d2cb3c0534dfbc7389acd982e000353a9d11d1109121503ef36bc22edf31edf516259ff26fd41a94aa3951bd2247d605540ca4f62a596e60c733d631eff730f2a5ccd66f074af9c972ff3a735132490494b3d5b770d08b3f5777c8e6abc39d8fc86de75b5dce1e4573beeaa14340e8c9d4ba7cdb046791558bcf9450d98e261f59cb702e653eea72db9df41b5cbd4a03bb83a1a93030902927b3d4e2d457aa039ac67cd2d9d04f41bf4ed90b659e29a8bb2303464d2967a78537a4d548980802b6bb2accde6d3a9768fc4aae1e7e4cd1e16d20189fec4ae044bbadc69f769d611f5ebe6ac2cb5c07207d6d7bdb18e4994003502bb8d0e4ed97c2826955a0a63eb62cd0dd046e7cc483d4e1b2f21e3496ea797b7dda8ee2c570bd6e1374605fbe3eb3529c0c36514f21c3baad47f1b30ad9740b645c0aada74380511fd69d6ca5d3d573462e4685fae7def561ac986593c00876fa67533ea7139a8c441443263b08f3084184d1be54d7a493aa4275bd21e35f0cd0128e9f31e1fb35fa29e77ee00db0d2e574ea8b5be76dde1730e41504602624444eb87ed24766e6c636dcd0100ec7f370a98e90aeaaf5b361f19fd64fa27cf3a09c9cd36b7dfedf43d1616219829ec2ac4f585fa4a224bfa8124864ac8a29c8908b750bbeb2cec216a66fb0ecb1984a0ccbd591f7866644c904b57748bec7601f368f94bd07f081a7f4e5bae93b78df4f13001fb85b0e8e450a8b292defabf88a0a213f951d1e3d61bc21ba8fbba46674526aba9a86c7256578dce73f215034711e070a7bfcaefd9e5f43424bfe4169f11e9025d5bcc76f175de64341dd6f650487f23649cbc802d30cf4ee18dc09bc252fd98ff8099c795308219995dadcb87060acc1f322cef87b8e729c63f90ba8676008e2148aea0b16bb73bacec344ac50d696f27ff612bd7cd97951d4f7cdf7c10b657409004a91a2c3d48977940a4976728cf6f3056a2f5083c42f96fcef2dac2d0cef1a85465ac2cd977099a528cbf1c06165af653d6f8743867289c1af9407ed58f75e785b264e39792a10baf66dcf6cd91fe9bc24fd25727d477a6a8d30d878c3588700a9c4e9d695e6198b081f8132d7f6638e9bf11ea257104fe3b51b01e327b6aa94950be40cbeca49f4034a1ca4bc80f670fbb71f3ee43d4f1ee2205839743358f409c6c6979ccf4ee9f11433fb523aba5810daaf1669444713186037e8226be43b1e403f3703f3f20745b4b3099c050c5afd498382e992897298e790dd0a8adc7d03069a636eb2f2cc43e4eee9659a34fc3fac8cfd350825c41babed60439c47cca5d0702f31e6f444de9401024b3f6cc4f2826851df55decd2bf4a1742261180cfb552bd2c791e54959824156f73d059045c07600c75bb1339f3e6734b025fcdeb2788fbf879c431b52d81f8c60bb2e5816ab053c3acd531864d925e724b24c94bc30ebef82f9e7fe510fe9b9aee71b0fb35adc1300d97aa6f1eb6015e26a16e08dc8e1f85cd8748654349c9202555c72f0d61b71c70aab9f8a2c8e06f8ab8ca87c4b62f1a287568dc471bde4a35c9d3dd0efa11d4c22bb0862251c5e7f3077f71e82e0a4c5cfb20d0f13b719204afa597a1d8603505ad813e4edd1549c8ee2a2a7dea48d3d8f2b430b5b5a673dd41646f11100b512bf6f56c96958923dadfe7dfc05567d53f435302048707512e3d8f85f11c2e2d6eb26b79af9bcf01b1833459949a9a4b8a8fb1318f7c0e8587afc6f8ce27d007008cdd40e55100189edd01edcf873ff18ef8f5e3be216e33dc9f07294133d4edf980624f8643700969525887d0e36a55bb10a946e63a4171c18310a7949cbeddc7f764d47bcff1c2a7967102f3d87803f04744d52a8623ec98f2436f47b562f936a416bdf3ecf2986aecec595ca4e71517fa22a6e65cfd8b68163f94b7d777bfac197e8c529bc24b54e792c4ccb3865b583e2b23033547dd6663892674260bcc86746a817f897d559ec9d53db55cd1535239ccdfbb16d62376d89d6407535537fb57b4171d18199a91c5756bf9bf57f3ee64ec50b01f234324978b4f8b60d95eceb77953818e3e183cb35ac10cdfe0708b43a8c190ceb7b6cef7454a3164b44b4784a95d49c02f77b8855c6ada731ef61a434b45dc21faf25c9ac6d36cd7fb3b2710002fcfa4a42bc92a8f3a94c5d5f62c2a759f60645c03c5e1162fe2dacc2248b7ed0a92313ce804cba0a1e168209b1a7c931f780dc489e83b0711e087f4cf503caeac7ef76d00bb138f196b17c9dec1625e5d1c1580c694b10d4f0b68b05f2a6abe2ca8fa72c5f1ff485f7447ca9d24506be8e63a26b6538a0b755d844be7d7e66e98631e0f9da0da204d1ca81631270699716af82eb65abcaf9858d394658005955188c2f90cf3872fec1382fbcf90e7ef80662f86c8fe89fbc3491a719170451d8407c8a6e731e648049ae74bb001fcadd086661791ad4754038ed55d6afe05c53159a8d2e83e4e06cce24616e6a40d275eb487746e22da7e96c796a3d283261783a34f1462077e7e9c385d99b2aa5bc5aff3cff95ee815c53d039f8bd20070c1d6fa775211a1b3b324d1fbab1a7667c466c75eb7b765793c5d01e8c3994e09b785c75fa8d0c251e68678db346c5cf1ba91bb755e1dfb8e9d895af0301105cde58364c6961028cad597c4d42cf7fc6a09feb54cf051c552edb668e0e843bd818bc86ff2e8b7c6a2e4c56127edf5036a699be8eb6f4a759af2e552a54e7924c91c7da535d97b059ca66ff6577c25f98c333f4d8c949597cfe2ebfd242f5a95a5cccdd9e2e3e6f334363b606b7278848fa0c1c505090a0d1f3a3b435486939b9cd6eff3f8fd0000000000000000000000000000000000000000000000000000000b172335"))
        # The successful signature has exactly omega set bits in the hint
        check(0x78, unhex("8092247e7a6167459ac4f9f4dcbb382a8f0dc78aea136a86b455e0da576b8be6ae7522b9c31236c8931773a0e0d5e3ec335fd3ab45606af0891c145e5152a2cb8edf00a2d175127bc556c4b75f828f333620c5f83abf4d41401f28b9b0f7cbab93d09effef7810affecf3d106fb22e4ff55634655e6d467ddc529953ce6fc63986e08cbf6212437c26a568c3ed9df2f67fc928faa6a7aa95a49d10d2b04b018fadfb4716ae40f6ce180ab6e05200ff407de79fe6652414f2e194e22343cc4b5b5c9ac92b1ff4b3aa17f46d3e46e5416ebd1f15a2454c6f5aa033c60b0582b9357253b7cb2cf68fc1c54cc79ae362b1c08e42712cabce695f6d98d1b47637ad7167a42ae3887e6f9a6ae8b72bab819ac270698933952614580f4175b136b378d87c0824d78108524a05fde5be67b403b7a56d939a6905c6b43340a7e78a0beda3338e4794dd5f2b74877f79a750b36ad949bf4bf4170d4315ab1ebdc90a170cfd2256df93daa72c419b607024327fc003d94eca9100e2eb56834afdcdc70a7e97c450b887f4a1879085e6c09cff5b8bc51b7e261c06655e9c095ce8e9e39ae265b6126d7d3569fae6b82f22970484585ff60259f5b7665a5cee69a6578fe00485f391a27d5d97a107b043eda359b6119c823e58ce4965465ec054e86f1bb9ad4c2f339ff456bd07e44439afa64b653ebd75dad3ae439393865f373a6e47a58d558288d22f7a13138f7984fa4c7fad6cefbceb077abeb46fb1a1a96dd356a452af72912ac7040cdf327a787a2b1a0f28a4c243383aca4af8764bca701e8ea0047b27dc98d0c3eb8206b186104cec2d859b2428a0d96a6084cf82ff32cf941101bc688338d191303cf73989b07dcf0f7454b31e7566a1f50bf0c0e4127eb5d21f8eee52d0eed1d626e1aef6d76779cc9bcafb7dd1984d7c0d44d2e0697c41e1b1a95d520c5b9ff9ebb788abb1761c769e7650f524cd959dfe6a3fee41180c542697f1065c4c2dee8c344a6dec2d26f9b7aa28dca8a46c90cea0bb9cf49985ca8f2990555457e606fbcbc86012796f7f7d6c5dc13018b790d8b9f45bc3f8added1c3513c241a26b7dabf64e42e276a2c888c993c0b91b045e2e9c4cd16deb68d8cd54ebe7802adc393da1dd4e789f81e8db4d7d17f69a8451cb2f374ed0f078240cdddc02b4554c39167c640263686fb18ac808c325051547ff23abfcfbdf685a639363b782d29327a78c6b174b032008a3afee7962d80a564f18ede5a08fee0e8976e77ac3ec9b46a6c3dcf3dd7922d8226125b0d5c1430bea26fe75a366b1910e99529c2f96cb03e498ba52c3d05a54a812cbf145d37831d5b1446d00b50a4ca86ef2b6cf9b617b648f55ded90a13122a07b4d87d2990fedf2d49a0aecf399a255f71014773c2d6055f02bbcdaf83127da3df737f64e7fdf7c7829c3b357a60375fd56e6de96044839778f4c4b413b0120c386db8d8d706235c78c2b27c8e02fb2d7c958d34a55c3f15c1bdfd43776762e1ee7c9f4dfc612086a0e87858f9c464d6718293230579d460cdbe6a474447b431788103b0769969d4d252add5550dcf18a988098268c7580c152b5d5b239f1d2cec074687b0639bab3439b23623730a5317eeac84cbe1f6143cebddd3c55bfc3ad15db4a6f3c8ec7e8822f054d5fd02c5a8fc3e2c28a56b0ed79e758188e060df5355ee17a9424390431e5d58f68a9b2f7e6a1c2aa1901e75941cc03bbfbaebf5405c902fd9cc23bba42839cd1165b0ecc77dd4b254cfe5efdb922b36820a4e9ddaa973caf22e8418950c5d6fee2ceaa879a595fc665ca7aff05ec85f37aa179e896047e7233f569b4d46d34eeb17c207f7e01d0a056f56e41bb6a295d74449e4391e17306bf987696e93c4c3e15fb0ca9648d3d44dd17e408aaf87db86f024b4cd560551c50f029b73cde7be99935a837b44e93214a5d6adc0ccf108075f863a2cd885af44a5f9960e9c1d2d2caeab00d031d5a905a38acd62a95ba6be5046079642e3f5950c8db1d14ea4735e15d3590cd88baeebfa46ed2e455f488b094859c2544ec2777fcdafa84f7139da563f58d480bb99f9e03e4e1d8ef87271249b063ee9d6a2b12a954c963f918f3c79336a702c0cbc2a5f553fe669dd01b8da81471694f15d5f42e02fbcd084833bd8713a8fdf6b4cd9b5d24dff2bdcdc89fe826be10f8d2f98b27a57e078e2bccd16fb53494e0709b382124ba7573084a8c77a808012ed4f3b82f298bb3d5c7d83b93543f594cb887f7ab54d821cb2609e48fffbd8e7b42908c2268eadd3a2270729f1d7192f1a772a860aba9d75914234e180ebdcd5acab16d718fadad0e826dba7d6775ecebea4c5ea17e6af96343299b6462b3c963424154434603be6216ad38adb2002e40d57837484c672452422b545393f9696662b272e4106ceea4d4194c148b455b791120568c248d8b7a6ff4fbb2dd2e3dd8025c7da2286541c4261927ccbc8fd1c51de02ffc0243c29688bff4e5656a588ed88145e5e074315a3cf8885a57cce64d1d5c99b1004ab343dac4563e04361ba77e9d293f71340ec3d425567a992c3b5c100f5c03ae68d52878ede85b7a4475d9f2afb07462311200f54a2abe775996274f55fa9e344602db9258622692574b21959ad54936603f1d6aad7bc0a5a3a00b55448f894ca18b97ed2a30b61ba4f37cb01b499f38cbd5b33fa094011d301eb6abaf2f3a97c1b67af61416964db0e148ba173b14d7289def9af844ab286678caf1a4b97e7f64b0a0a9fd344c8cb3008a4e6bc56491e59b88045130bd465cc5f76b3711d6877ef66128d9cda3287dce8032c744e4a613e72a5e91e497db67499f96175928cde355b225ac09a56e4ffbfd313d05531b651292c958a123279e67f68a922475a354eedf8ca96a67f33d340ba90b30acd648f59244161b393bfeec37723ab375619b7b5792bbf2247bb2f18237381a66004c8548584d226930204bc6b568487328dc296f51edd6e161495a3bb1d4a65f06ac115cf374ae76b19318bb7d37dbd1088e3f76b0ad5b430cd5079b6913b51cc472c3172441c13554e0ae41c8a0f3e91ccea83de081d23ed10141aff23cce0d7de2a05dd29a0eccee6d1625baef4e067386dfa05facb5996b593ec3fd41b224c3963ca1c2821b98df4df54692f5ee0d734cb65835ead0763dfca9e36aaca4fd7c19cb3b7347b475169027016257c26a7b8dda609f80218346baa2a974f080649ec8c5efbdf7c343369b336f6133a1caec6ad095a72c9fbda4a8255eb2a08ca257e55d0852f41358581a1b30353e425f85868998a1b8cee3edeef0f2f6fa0b11121a244e536d727b7c84979fb8d2d7e3fbfc111a1d2a33374452768796989ca2a4acb1b6bfccd0d6d7e2eef30e1d31323f595e6296a1a9caf415294350"))

        # A failed attempt included a value in r0 taking the
        # just-too-low value of -(gamma_2 - beta)
        check(0x23, unhex("5b51f5edf6e0464922e47a4c1da359aa5beaaf1ded7fa7598a9d705adf9dc1b682cbfa21138290e3ec5844526fc8d6fa3ffc0339453ca8a0b91bb93d9b8f02dd0325fc70d0539deb08c178bd60fd2645fc1329285ac753af45e8dfa6af4aec54a8a61207cedc38eb4139c7e3e2ae4f1253cca14d521d173c6fd26e6d8f526bd40228bbe098e2388f03f69dab07115028f93e256a70b34d5d60e325d7b62a6aefe0c5fcf4721463716c2d607400a6ecdc69a7ab4e91a81e3fe57b1bc489fdf7141a870e122830a39736e39ef8dad4b12ab7b68ce5bdceab59304d51739a1f0dd0cb9140c378f19b946954676a279f0fe884f9fd9cb59195f51d6d807854abedc2783253773b9469f5f4052659f7468d78e8792153320f19d049106c412d40e2251447d09721253ccd9942bca0b5be35efc3ac16ac828ec995dd93a1595b370b86f8db9c49adca5e4cfbf86affbd1d0fbcdfc5d9e6f70f024ed5d2af458a4cc21133ff51a582225b3ee4a5b0cfa39987fe9ebd2e6c72417dc75925101bad81a208cfc97146c08a6d0d8911380d007e7c25cbd777990accbaf3f03ceb7507f219e0c140a60b90b98915ec2e06812647421eb78f06f70d79fea30abe8914c3c384355f033f10726565e9059ea3e5add07446eee4707da1e30aa8d6d93ddd3289a1920deff5bf38760a2809e7df369078a51a8a27172ed3999793153c62db1cfa4efa58f0bfcb58e3ea51ab36db12fde84c3003b454b5728417aa6846f6d9749f18a58dc0d4463e992ca7207a6c8c6f186811ef308e7b082ebeb2a32f07beda0e6b12b864c4606029dacee522c4787e8f5000d8912c429d87007e7651f16a2f8b120f9029e25d61472edd9c1f366637bb5c6bc71360c80917fec492e7ad4217143a635c02d6a85781c2f8ab92d0a6ef64521e3b325c4f8191ce227ee657b6b508a7e48c9e9ecd58be0e9ca5912732991d3bc31476ea2e7ecf9ccba3fb34c60176b931be4b23843893f6ea55a6a5baa397cdb7eb324ec0943135be04afd6abbe923cdcb31aac8905e66ac0cb4a60db8f67b0ecc28ef534f5d7d02fc922ddd0341ca4a26ec54856f0e799dc8465e6bdae1b1960901780ef8181c1b01fc31eaef63bb5790541ee485965bffecbe7c69d599bdac305a843e144769e84df90c8608c56307c41ca4e01c7b8efd49f01ee14639e3dc564b124adee6d5827efb55d0f3ce017665d7cf09e32bff4440fcfcc9c0b796b7f4803180faaa5f1115a4500a4de302c28b848392b137c0bfd6f38c0a7aa00f587690b2c869303a071f99231ecde231d0420bfc3708f021bb70f91bd77384a44feb8135cd7c3b1021f7d70d83ff8ae9f592abde685ae96fbc2deaf845110454cd8d3324af1e942958457c3ea051f7c0f1e050e3ca75d46b0aba1b1c5535c50cd21198183fef53c56e57b76bbe6f8ca988cabe41b90000e28cdf946ec55db2715eb13fba8a08826d64ed80958fe2e927a4092025da594b455bff8515f5f79b35674d601c9ebef46a1b9fb75d3dd651bce3d577a02317a89f3c7a9c0512bc6ff77ad1f2aa3f726681309e317cdea2312767132eb430046e85257b51adc796e54340fbc40f7e7cf8c2a413ad25029f85a36024d0694a8c68d94b8d4d3cc6857dd91e3ee64851c7bca893e73bf5d61251e8908c63d4f418a50f6c302af6744c31c152863578a2c66d3bc3f79416ce52a9a25e1a39e3aae4bd74a7e03f8a8612cd57bc30c50022a45d34714214015b257947d0bb6fa567d0fe9ef783eb07b6deb82bd6cc0e42fb968763ecbaaec2baf819dd637032a1267a83e77cddcebdf5c25b005223e3e76e5d8288a39cce15fe1fb290308af68080f20c73a7751c04b853ce4cb3c8d9d0e71ab9872aa49e51a500f3780f65147e7303fcce938ce4874e9d5708c555cf4e1c66885f88303508b844ab76e60474f2fc2c33e44898640cbf06bac6b627693cccc2995014526e8230a13d3ff19e72ad86d426b5f0b02334577decbf9f1428097d51bdf87b23191f0011158527a6dd2102ee079b9dedada67fb79070827e084fe5b22bb3aba5161e6cfb2ba2251c59604dced87f95e8cf64c37589e69ba1e3e14d002473e90a980e6bc1be2f9f50c8a74f21c35b0907d0f9609faf135e2d2dd416a36507283157996716c5b75ab1bc1986e83d542e54618b315970e807f93fc48c554eee792fc3be5dc1c555bc990e986023bb1db1a5666fbcaa783a3a69fa5fe3f325a09fa978388ab7f658bb5540cf748bc7d98402338240be88d5dcea03bff19006440b3e58aa0b7e49ff147b7d2b65999b396cecca0b80d7255642a55654564b916bbb9a85536ba9dd68a8107619474f0643a62853b9fa81f8e0ceff847f468953dbd61a1e71674606b4ac1f0a57c1845248cdde8268901415e8cf282cb4cce4d5d9fae69713e324bac132e8cc44d29ee545c6796e5aa1495539a1447a09faf6c71d09781ed735e40a73fb4d3ecfec0f453b4965d9f6a512c3a38a13d225ea1ba3669535d05539c787dd6b8e5438a97b8d2e9e0d91de5ab5e837c94a392b2d964a3dd6fb65311aba6e9c42d45f81d096eccc787706b157c59bcac0cbd5bf3200a53804aea75da5590735dc63de4cad5484b47fb78499d60b9bbb61db4c4106bc194933ad433c215c3738d93c7a3d2979e74d23faaaa91fb89e5e3c73d82b6a15c6e298b3234a30091dd47d8f4bc4eb2b6a0baa04e5119348e3a8f6f3186b6a812c97f7ad5630470e320360f01c6ec077361547f59aa0e22d176627ba6f2195fa8d94e96f32f61a5efde6abdf7312963b014b893c5f3e3bf95b812a19f218678b01572274c867191efbfc26fce4c823513af761af5014a305b6f64d5ad902f94b7c41131d91c080c86811fdf86558c58ba73ae97b25db44352e82e11d6a49e9c14aea6513f5b21be75ffa778bb04696fe13f17200cec13e28996437f3a98ac4cb58560d37e205529f7f5420db5dafabf4afd0a6cad023e4c80db14012d237c9edf5607bdc956bab9d8c175372099dc0461557802d435f68b285e33e29b81b2f7b969953ef5e31cdce960414b47c4c93f4ffe68bfd3e0bb348b91728abd5453d9261e940da0521857d584e86ef6309122efc5e56405feaddd112a271d9c5bafa2b21c93d74b9e9211230271c9784bba095385eac23c8deb8364a3bef19c3204344efb3805c651f07086a277c3f768d6432fb74d4b95e3d401247ae38dabf77aaae9a2202dc4fa93491d40ae7e1675679639267ca666ee10ec4ba3be3766a4cc8c5f21043a646a5d9048a7489f0655565b5e7a7d848fa2a8b2c5c9d6dafb03081a234f5876999da0bac8cbdb0c1a2d353742484b555a7b898aa2a5adb0b1b3b8c1cccecfd5d6d8f1f2f30c0e1c1e242643abc5d7dcf500000000000000111f3d49"))
        # A failed attempt included a value in r0 taking the
        # just-too-high value of +(gamma_2 - beta - 1)
        check(0x14, unhex("77709111c2aad2f6d6bbf8f1e41edf1fc35c30f1bf1d9cd605426e17cab111ab55feea7b3c6d6b489cf67e299dda1fe4875f57dc1d7273188ae3f553adda844afddb336367768f8ba0b1a2338007198038c12f50dab79d7d8719b537e212cc5f6d885b5ab1fa83c32d8f94b9c83e1f4de0a9f4b1a3e622778032b43c3b3a948c68a3033a5a1b9dea4fc88d9f26a3865161e544424f5d0109d10bead5d76876ffc3cf0430974d9d22289d08fad4676b7e7dcebe62bdc2e01dbad7b7b6c01c49b82d27818df2c0c157c4f290689afa48a5338d6ee4792589904f1e1ae009b35de6b49b71690b7f22afb80a594d54b46e6ab1c53bcaa8c72ac80e77c9a93dc57462017adaaf52a4cae2253139443f4abf3141c661cce9fdfde80c4a0395fdf43cd8776c7fbe6539861b36d2bc73358fdc9ca619eada1426e8ec51ba9e0aa5a51fb1c73005e38e9b3b6a389fe368dbe69be6ba8fe9c8b7018c09bc4722df5b4065df3d2ead2a6d56d0cb7628e536f752956017e191fd4c3c1251d24671e75ba1fb8b7a0288649a2e721a1e8fd2635f8f9228ee8281515dcdbbb0344e975ff3ceeedf497831f4addfdde936018099e2fec14cc6c862f67d4bc35c53e596cd3675882818d72229244a0220a226437acda8a35808321c7a5a86232ea907d70ad1c092c9ee68f89e2adbbc33117b06b608028951da8b9148d17c3a7f6e9313ccfa60d1e092b70a5000f84a58b68404de3bea04710130024e0f0171f1f97562f378bc04cd7393899b63ef4ea7e62d69e9aa486603119b1efffac7511236b8a58093fff70df9a710901f1ad0145dd9b7ae917f3ee4d70ba5acb565c670653a71e6324754f2ebe454780d8964fe36562b163195bf00faf4b45596624d65f7aea2c591f44a1a1c9fa928e69ed4b6fc9a65a3f3da2c890c3d477441b28003e17d4fc3e2d39a199f8c10b3816c28fb964a20541efb3e819452877cdfbe7dabdda869dffa86a84a35f0c586cb5963b5606215659d61d6edc520a10f839fb6d476ee399ec2011f167cc7a8ceb91eb8f485eb9a0f9a3614bd1deef08283b4def331c71293a5d345f5f042a2440d4eebf3804de95d3158e997d688024472889dd27b5747705decc99b8aff4a2b3c37eb9271695335f42d69eeb25d739c2a45316a3d18cb242735367209750faa8c8581508daa73fff318eff156a7e419a8034fd4d7c3abe01e56e7c9935739db542e4ad88fe9afa26d410b79f6f5aa5984006499b4f176a8262bcd3023166bb29a97a7df3034d622268251fda693a9b6c865098b95761214c0de1a1e4e33fc0bc294223e1fb5c3517ef0e4da492a18b0c74a66a073b34107b042d523b1c4bb45ea432218db41fd912713a1c3e9f51b98c937b3d29a8bf02db2f1a82ce215008e5fe0da174718e68f4ca16800cf8f728559bd72562bdd4f9e5e5b4d604978610bf662848090f2b217ace30a7ec0f9b88467b3650472d1a11e6561ca83c5165ceb73c71e677d6037ebb007cdb4546af75da80656b5c9d41989a24be30d22f6dc3c8196466fa50e0e8598e2ae41b5b6127ed029a38d17516c16d14b0b4903367b780a5361d49bd91ceef9e0809e45e8bab4055eaec1ecf1d2ef5f9697c5e968a5245674d95118e03aa57b4ab57145dcfd3e5ac8cb31ec986cf165d1cdc1735eccf5bf46eed88dbebc21f59bb345cbab5f038945dafbbd4462ef2ae54ac09ae0d756cafdbbe3e748e282fc4585c5558514f3c1e88bcd0298aad58013caa59b811a592c102c007433d97f663ae59836d7ee0431970b5748e374ad60966101908b0b7e780806025f30d754981250ffc87f8a657651afae6bb6ebd68a5b5d2f3807036cd7c8c00597d4529888231a88bd33ba9a5efe62244285608b025d52837ba6c48e0d969d8895854f51ed8448f87034ec50c817da3a01274a6b231df66d199c6adf269d54d78cf6efa5839a4d60e2c740c7b1251546002dc7ee3c61bcb836c47155bd57cf8dc2b1770af83fff27b7dc090ed5bad2f276066b0fea713ea5a8a02554d67dea2396d4b6ae71aa234eaf448be4295b45b0c9bc09e01fffec60629acaccb3202aba3065489a4721fc9eee187440434affd03ccf283bb176b89831bf0ae4deffbecda39b278875ab2ef703e90b4261608a6c0640da4d34c09efbd538d4a541e40a51f01876727fd21729d10f340cd4c1fdeb970d217e01d7e8e9db0b26f3c7b0507514b0cd2508e4cdb5341a2929226b9ec5321c1e6ffe5920d809fbf7f279e1ef8472f73e36d8b4d2a6dbd68247eba6f7284957daae65e3ecad0aede9d0e70e9bfb979284c779c8e481b663e6adc155d0bde19acfd5daf7038f00caa79fe048c3fcf21ff781b8491b9e0a7b33b924a5e8db3fd644d094ea795fe34897a407985d6ceab8888ac2b90d4a1730e682d2f21244adadad3844cc3244146f1c7e303d2dc0d236e42174c0788068147516e06580b6ab651086f7a16d14c25b74ec792762b61fc4e4c8fb2fc2e82e245b91cabc340930be1fbc6980865d2b1525b3324f92ec1649870770dc90bd4fa8cd686984a72a0ec0c7de671fdf2fc14473076200e77555ba2cf0801196caa82d318aed16f7871d19a75726b9faa1e87a6247f5c370b821864fe539539eb7427546006aeab2ba067453c9b125c4a2881186e42b14d3dc35d051b28f2a50c2309b31f7705c33237cb71c1bbcaf3aeab5d200f62371e5ada27e078d3797e7983693cdcc7c47f1bb1d21afa63440a868ba820ed575b3b0fb55acc9f5c56add86373017c5d02d04f5cb7b0e246447f12f7ed8dd31d2f1de5d509e73c3f1301cbce943c10e9d9dfd1bd011b19dff4c3a9677a865d34a05aa0b8b547b137ab37f821b9db2ac474ffb34604f1b7800d4a366f85f9eb2854b7b633ccdeb0bacdae584d2c1708144c6884087ec75cd89ae8c7831474ac9efa0036a55a4dd05c30ff76b516f050c7c5d7e5a2599179e8b95546098c525b47cc0f1b5406496c7b352a263ba9670d3213318dd9d1d2c076c83e0178b95f6102e0552dd1d92ebbd0ebb84ce2a9a22d7ded1296ca0245071f211f32c5be1d118d557af7aae449d7dbe980e807f151f24f2d436d87bb3e8658ce2ae773abac3617b5e362e82ebe246b497e9a8a2c007dd7462e1926e227f86f598922c6b3ee205641580f2cae98186496528d1b26f0318e6b18c557065ffde11d31e891c1af8178ce1db1d5f2555d31aba0ec9ca3dec368c27169c063b00312945abb8349c20eceb096cf65890683f58adcaa801cf0a16c7d11a44de901c07dd09256f01183d40464f50515b6d73809193979bb5becfdbfbff0c121429314d5668969a9baccccfd3d4dbe71033384145494b53556b8e929eafbbddf0f9fe0105070e1842437a7f828c9295a3a9afdae4ed000016283b4e"))
        # A failed attempt included a value in z taking the
        # just-too-low value of -(gamma_1 - beta - 1)
        check(0x7c, unhex("03c1e0741fbfed683fc5fe9bd506dd413eec612bf6ad01fadde03eeefc26de712ed91708439068a61fb420998dfa5396ebc7c771434ec6c8f1ea6406e1fcbe689469dd3bc4fef3f1f607636286f2e33b5aabcae000cbd8eb358ff7183b527047c591b39b507c81fc6d732b9ecbe66112c6e56e57f028b14081cf52da114e0e955209e43e845c845c66a5f59798772bee10e462731cb3b97ef5dd6a78b32f19573e15ba3e6142011eac378a1fd3baac7c8d66588dc35269eda224e568c8977ca4bee8cbc23b22e005873416a414868d2145776445a129da62ba833c72f63dce5c92889435d0db33e35944c88f217a9b59311299eaaaded6a5f6977fbcdffed2a5ccd83c086574ad4fb27968c460825c4d322d2363a495993aeb10986f51505c8b22a5d91c8d8befd5e3658cb2439912bd271be8a38d7ae5590f0661e16fcc802b2c162839274dde0b12c108c8747d23a79dc8b9f98b56a34894d4e46a66d85657f98c2d88c3934dbb4b6ba38fddac328420897b0ffbf01d361db63dfecb2af15661213c13f2fd3f5c5dbb69d555c553045d4040a9bc835b72d14ecd01a51d790838bf1dbd24641f322ae0f2c3a3b44db2c684e7212ae764f8be386a91fccb868439164c73a9febc7f94f72907a2f89bf46f72258a1884569b34b97fb1cd5ee6c863b2a10984a4b9a5295a0e26ae6feadf37892d29456a1e9bc7b59850b1f121b697064e2adeacc4bae272fab66717a65566a3230e6502a6c501f8cc665b4bb689e818e9ace33346403d7fc8c12ee9c85238af1b7359e6477adcd96e6e9ea3950440568a21b7fa6b27eafff836057dfb71e87f15df6491eb03c5ec61d2788344be5e44a7fd041d08d9784d39ea8960dd6b2be76199fde26d8b48ef0b92a7d4ee25e86ef0aa05012eebf97c3ef6280c840499662f38519f291c96db29ef6b555f1a6f3ea69a14deac0a8af62204eb92c5ba34887389656241ed1d25ed16bbddd1441b63ac9d1ee45f40419bd2d7071bacb77e1be161e72a9b2bad362ab5737c797f6c70246b28f52051b0f84866244b5ba279c7f570a2e3f38e3850d838349b7a46ee84713992dc77a8f10e9f6981ff108290cbda34f033a2225e481633c277d836abe50ef77430b0cb37512b14ad33225912c1e3e35b7fe0ee1fe9d5fd7a8aa4ac474c2f8e88185e984275743065b9e49cda198914e2c0b0663bf5ee7ab6a9fa1e2e457d59b8706e38d3011a428a41d14d997e411acfe18eb350e77353ef54bd97c3ebe44aa72d35dc5219f6ae08d80a479d73d274a043b0f7ee3b58f236850283885a898da25aa7282992676f0803ab0414f6592391748391e68ffb40c59f4225ee6bec4f7cb433ec6f716c9844e46a0c885f9c40a267f82627caa8f8bb3b65938ff0d2536a30c223264447d8e85b8e949dad81469c0fc37f1a6d373f1616a8b983cc685ea22871c865ff70106a32aaedc826e0438b06cbb977062cfd003967582cde7467ba3403287654063527a4ed9925c5f491caf300d2e19f89c7468fab0938b9595de338c020e48807eb3082b51f17b247459b5b66dce974dfb0d539a578e0d6a38d965425efd1e76788ff9f09a1094123268816b9e8ce909c22103defd52397a94ef3520f249606aaba4c9e561574b18e7b10be76491a7086e5397fb3f7487da28b00596e305d364bf5d9ba72ebda490bc8238b0e610c4c7fc2eedbb0854a3df6e7ca747afaef79497ba9cff8077ab3291673c8b0635b17006dabe6bade4752ccac856d249848bba2bd518f89980eb7e5010dfae843b3e1a2c58a95b9de1771209bbb2e432d4e1b7ef86c1e8dea2a7ce6747ab5edffc345a7c6598cf3ce5a609486fa22e42af263872d06168343481b53c140ebbb6b0780186806dbe14bf738b4bb0c0f748f09946f1e1393cb2081000df281a954c4f7339b18d305e828278a85d3de76e511b47cee249d56226d6c79c3087504a37e501db58c056b1849954b276b3278eb0f68427c48623aa3782a03013e83cc4eb8b2640029f5750ee17892d535f5f171699cdcdc6c5ad516f10d00e83611b0aa7e71d35b80b37afd27900665dab9f5620fec78257bfc47e5899c8ba6b9a29b862ddb5dba0e75bceebe525603f809770ba7b3396da0c07b43b389c0dd49fdfeb46919b5251ccc59766d925ab698c05758fd89bf3f891a70b23ccf76ac60435843bad1233de22c65f5e8189974c08d4999877950fff0f5878d36b4a270222a44ed82de8c0aa4459a332362948f5850cb52a7e0be07e05a7b4d6971e1990fc56ae3940eed2bfd03b58e61715892545c052929b33cd1ae581fadceafe35f96ecc25c90ad9e18d7f3be3b4af22e4007f2c305532dfce8922d29043a4358d4a1b58cc19a92ce7fdf7a0621e4e00d21b1e42688563473f63045e14d9181e03bde4d50e4526c843d8b013f8baaf43afab762c102ccc41ef6e0c7e7f75084e69a90ed62a9e2744c6e85e39f52c028200f2a6238378e23949203f1ecb0c4ed4a55e99d2bf3088a097a8131c8ff8a04b93884003d67434c7c9dab31ce4bb97dbc58637efbcc2cc428fbf6d319e0e1d3eb7ef614fdbb30682d76d05aa17164ad06fdb847da65858cc3760d2854118f0e4e9d32525d2e79889f0b8bdf0ab82fd03db839075a848a149da86721f4245fd0f74fabfe053c9409341b4a422f9c6510ab66045ae4f40b4f5eb405cd22a5d36caabf97059e9168624a9ddd7fb8a267f2444ea84b1796964d7e9267bcb45f0bcbab06f1fe2ca3d2d94f0d269f99c6c35e5c5630ea598b514cf9ba30ae1cac776d3864fc1be261057cefc0f69471fe4a4bf1c7340cc8881e06f0931cb059f831fa6d733e369072c6be248d2bd1d520153da4e157ca4a41f8864a8a7ea95556fe956b80f02d182eba292831a16077d9fca2e20d21612bc61109a0fbe0524f05f55ebdbfe64de4cd606ef295bbb287a502163c8eda85e05d556f010e31b38b6b20e555a582682c5ba9adc6f7fff15fe69873123395dfe6f17c089d305d0f3b3091a31c15908adaf00a6e8f624546e69e31145ea4dbe9ca4a08220ad6e73067066ba67fce2a0a51c50c0bc8f0d91c2f9bdf1d2a57a5150ad85c89e5c5a01c18ee99906b7f61eeb73b821528ce2e5dc47b4e0d5d1dfdb48dbdceb226ab105ed8d8bbd091866f5b11ef39b9d0a81de16815ac2e8d7142e82edda5a0be67d5b962ae0d0528f6535a349b115f9443f5e21ec1534065cd28e2b7c4a6d87dd5ad50c474306ecda59cb1c1e1f0ee0e5da33457b1b05ab4bf57767eac33952c492ae62a6a44111f2f38456482a0a5a8b30718232c314f53547585a5b8bdc7cbd0d4fb2a5052606b6e8f9496aeb0d7db15174d5a646891959ec3c4fbfd000000000000000000000000000000000000000000000000000b1d2a37"))
        # A failed attempt included a value in z taking the
        # just-too-high value of +(gamma_1 - beta - 1)
        check(0x1e, unhex("c67c226d32f40e1e2ff1e5afd5ac8f2339a0f58894a9d4f97a4a9e840b5161ef8a9db4f98148efa8c0eb5f9ddd12c113f40c2765743dc90d0cf6c5536b3b20e6f5ac3d78a25efda1db8708f2719966c911271332d75752e97e6e0d14b1ef3407fe13536c5ded3926ca17cf7a5b9c6f01564a13891431b6ee7332dbb41118913aa1f4134ae80460c82759028a8498b85afc48210f62bed11d9db10c39006866ef7647fc8d22ca28ab1a939c4c692d6c6d7ace9dec5d24581ef9d2cb374b0b368b113b18b2f70d5294dfb1bee070dcf935d3c58af79304fc26b4582891e62aee80dc336e2eb3a8208d47e8e93844b8244742d8e9400cd85e727c8a81771883699a653d32457b5544bb0e5eb7eecdfca6039df31dd6d13487b0a15eca76cb9143ee9cac76e7e53fd8529439bddb06d76304e68359df0c74f3681d870c11a637ad818e3ce71b6a9bc422b27d1e6bcafea252f44bf400944ece6a483deaa2fa324bd8ef4aeaff1a5698d75ef81879751bace461b069d000bd0a4c2e9e4d0a546774eb4f9c2dcf7c019942dcafd674879d3df3c92e739af42ee1baedfeccb3fb2ed6278ab73f2059dd62ebd2690b4ebad282d7d1ad8c2f7586f0984486ebc2215bcaa4e1bf2e7693a19ca52fe483983447b0cd66c9138e160df3d30c64e725508544a8bb49237dc4e83897377ac27fd9b6fe110229409080278027c06375e8cf03692072eb76f798716990f200981791119e53a18532c0337a72a03dfdc89a5b16f5ec58d52aceccefd8eac0b0ef995291eaee69e09cfe692576eb6d162940e5f8aa74bff4eb93cfa94054ba4968d1b517bbf7c7f19942063a4b336038b9ee7e98c491201070471a2c3e29dd2e41f2c95ecc210402abfff6a5635e38ada3ca253f87de125e35185264b08d39263ebd3ca25440385880b58267c68da34dd6597e41f6a2096f85da3b415818046b2e7210f18b4e11a91f8061fa70b888a616535d0bb9a830b351eb3e3277f185de546a6e2b4091fd8cb6355994a39c302958e3ffcfc81fe64f9f0be1b36294a304b503943158fbd83b96ba17c746e64f31b0448684cdb2b4e077b4cd2eba5d6f9cf04d559114f21fe505338aec3f6136b4e23721083b7167e9cd0a373bfb5602a47843e34bef0f1931cd33b661d8f29a8d274e869c861f8bd09b493d158b9bbdf1545acb801d9e94ff7ea0f1101f61939dbedbf192aba83219b4c70f74b7624a427c1aa6bebd1f0d765e3e0141c9bd416167f9a6387d873caa9efb66c465e75403199b7341227a32b32c3a4f860662d6cbafd7b19c8b0edd271541970502927b53e27110385c01eb1ee6639d25ab0000869454bb1abeb3ab0051fd4861a208080a18656770dfbccc242538bb03271397671e77d39addd7223c73ec794b85ad0bc51cafd672a9f4bbf026f7085a876fbaf5fdf9ee3fbd9f9d019e9229108e156cba5243fedce562d7d626d588a923eb7fbad466612bdeeea5632261e467a9b9ca9e1e71bae6fb7befd23bbc6ee88f719adb994a2ecc8b04ac03d816ce5b3e8d8a85611e29210003f91234cf3563aa8b818be97ffd78ffcd963615c2fe8290a24614fe260ae84023be71a33f2b539e1bea7325b29580f969a70841579bd3b7e77f5e5577f486acc59178f5fecef00b962df61259d7c7c617d7723c3be58ad6a94fc2bd5366fcdffd2e5e8eff40a021de5bb375f26f8a715e9bccc733e9647332eb796c05210b862be3a045cf6e17785bfb0a3328d0ec7e884e9b5eaa2a7d8ebc9d20324c62af22ae8654843954ec883d2436d20add4e66878d4df76560b762216fc619ef92acacf225ffaf14c050321cf21cf21d16c0bb1751f677278bf3d840bb324c9328121f5b864a8ec29da973567580b8bf3d511f713be19fa04ff82b31d7638a591ab34397a1b7b0f96ae3eb6411c54e2ef866311a5f70a43e10244f816a88eb550a60b6009cedceeb38740276335f56108ef40b3caa2ac5425a546a7eb85022abe8281612cec8ed4a8ad844a46049bfa82890bbde2a7ca90d0402ef4752892cc84154418215cd0ce2f3c11abcee04e5884ef5cb1ccf4b9ebbb7b05a295c3d6f1db9b160e8adfb77bc8bb7564fc4d386ea1a6d27308ec4350bc6acce4a1163ea18024166835d276280edf9a2de736bad32cce7145f0ae13cd1d1709b8cbcbdc5b0521a1b26a1161917e39b08439b0eed9c3645fd8b9707c0df4d3aba77f109feeda14d63d5d0d42a860b3b700e3865765578d6318a3f5bdb0a6bfdd588b60f62f3448f7a0639aeddd897aa7a441a47a7abc912202fa265cbef6d3b3e0e9612365126ec76a77a77f68fd5439fd10e2eb9e3ee9377f52190bc003dc25f33fdd6243b64197be5491a8fc436d1f984eb3dc0312cf6ea596d195366233b657bcee75243c56157007ec8bcf596856afd17d6f8df628fed3a8cbb4a53bd2f63d5cf13394893cafeab22d31c088cd30e53cbf8e3c7d2106eb39eea26999ad46031361177bb23288e627cb59303de6750cfd1dfe78bdeb1041f2556b81c80fbad85fe9ed9372db61e3a6d7bdaa8266cd4b3ddfa7d0e90f93e4c84d97f8bbe93c15f682e817506fe43a60c54f932597d1026531b44eec109ece1451e9f81dde1048622973fabdf13bd6e0d97ece04f4d2514bda6d5f69990b7fcdfd8640f280a62a8ac92c864f9000a653a9cd129f2f0b230042d0240bdd2f62cf0cc9e60d297432734c362c2090a0f3004ae186f085f5b357afaa1eaa43489d8993aecb69d163cb5e260fa105ba5d5807b3d3100bc7cfa9c0a22e4d46632105474076459bc231112f2820dd8871dbf4d5e0d4f3030db259dbd3bf42c43177cc2afa294c77430cb27e73f172604f39d7ad21a865576cb9ef0318b153077a354e3c2daea9ac6ff6fd9f239318abd802d3b7f384ea36e36361cbb5c3f4a657b3f740f52c50ae7ecb64c2ecb4bc4b226cc8ee07e9bb7664409c7713eef2232690de291c4d43db7b93578ec4cac00987080b4ba9e377b16256c436c0624f5ad8cbe282775cd61f1da660e83289b90911536d2966bd5ebb0f987609050622b2bdf8bae0c6e8d75c2b5edd8c6bdf5d531da6b2b50bcd948372b87d97d8668fa947295966a4d85c3a175db3dbb6a6c85e897d3b1cd0e9902ab1703435c66b03de4a5196c1b86b420f13f9e6289138d30d9f54f10375b94bed09dc54caefeb8f8e24bf02e32c2597930966ebcc4be5679be58757425df3323ecb1f17bc4a61d9a072720d0a71fd901b6e5b0e157481e801de75b79b5a672a7caf30fda04a13d265de4de480429304f53656c72787b829fcccdd4fe040b3c4462666b8cbdc4d5dc01080c2930313d4d5d6a7073799ea5c6c7c8d3d5d6f0fe182352616b74828b8f909397cffe000000000000000000000000000000101c3341"))
        # A failed attempt had exactly omega+1 set bits in the hint
        check(0x8, unhex("f8985cea5b736688b058fbe18640d65cd9f90882fe73c9de387b60b372935100c003512e4ab1f92be1e4afc3d13c4afe6d7c350a4fc6c1cffc8d9ab01429143a187cd03beb0ca82d6e8be81dcaf70e37748b249b2704c36f8c7f4d7ebc1c147ddceb560382bb748be582c5fbfc7934738317a7fa28b970c58b125ef970251b60de598d6616e5617c5d7182b1f6ed441c840ca88a7209a579b43f306594d7a36b299963b061602a214c63940adad56e2068e37477846887324d96d97cb233d9bd9e87be71cd4e5f1d4b487982acc6f1a825d0f678ec5d6a9f584cad363a65da86d9ce5a2c85021110406c366fcaeb957af26ed6cb2891a3d88594cb28a434de33effe668a3d27167a0271ae12d0bef92d10cc58ba8ab33a33c2e7a60cbc683f404b142fb2c79269caa5da18f5c98d702c231f0ec3e3a0edd13b6ede867bcbaafa6522df38a9d55f79783213b192dbab64714ed387410d34289e222118769cc4096f983c5f8e33e16640a490fd306f7d98a57e424e8b2efd9dd7e82e1d7ea9f3b0cbcefcbb3000d35753f4fb8a8df158dde5b10eb2dda98d6efafa98eb0903f0b13ad0934106471888e1f5db252df0c857d234dbd9d38dcedfcac4f7a4b187e165c04da119220ead39e25e2df087e5d2c06a10eb653e0f863bba94b36925ee7eb9b8edf48e9d1dedeed63c42f934c5dc8bd5474ad9b2edf84075e217b32410dbc9804a6f19954e276ed7d4d19ab04369c6f59731d586b15e302f84d74f64bbae8897334f661705b54cb16068bb295b4a8c127f29e37f593e993c68d3a1258f8f12811899e5a61aa29f2844857db0562df26a1d0881515f044d7065564b23051af3ca89bca1f74d17071d00c67dbb82fb550f9f5917b2c1f8f3f7b986085cd03292d94d88990c990eb7c15ed5d8adab19e48beedef562e4f7b6552b1ba61e6d64f2eaf1b240430855f7f87aca11a87e97bea7aa8da662b1de7a6d08a8e29169b6c15efbb9c75142db51815e663f6d1ca08d8e6ad7599209c0b53a61fad099849ddbcc5665c3f3ac6b10314b25ff224d76c028dab05c042cb260ba28c3710f0a1aa8a6cb3865969fd24e18e3ba16f7ee4cfe4bbcfec9a0be704c0cfad6158e739e8ac43552d7759471eec8d0701c1eaad950bd9ff1f68fa9eb3a8c7abe6c75e334eb1ec5f5755bef7d670c5efd05def8935912bd99d5e6eb19c27d382885bbe56dd2b688f4221e062cdd720cbb1df8d198fe18853972fb63080df70da0ab72e5b5d3780a222100176225b09a2ebbf8d4a635405638b95fc244ba331a59c99960267b6719b31822b0af5b42749d11186f5ba74c6652bdff3117d4e8771e4733be275f7bed84fd46e6a8634a657c712b681db0838a8fbcef27f4fdb87041c9758adf39c619f0d4572b7b324a798f0f86b1dd29e405c4cfa70f9ccd5160778dd54347d5d15f9e7a9249ce80e7e1eb03eeae83dcf2f8af2287c9a4cc608bdc7c8368bea1cb7691cbde2d75092f0ddb5002ed68c57106311a8d11638960a69acaeb9ce1739d44a9a1a75a8e79f17a474c32477f72e1aa521455cb42098a17d5118ac0ac3dcfab9790cf75b96154224241670b97ae6a50d5531f59e999491c0ba650d6cb6dc3604fa19a8311042ddba37a3218495609a6238d1ce0a0efd93a0238fddb5b0defb5ac69f2106f3403ed9100e2494bc1d647f2a3445483d02c239a005cbbdefd2bcbfeb82e4efd93cc3415be4bdaf4ea6d3e2bc2b3f0e4da38ca2eddd7cb554371e0aaa24be5eb5e44c0a4d32c592a27d99c2bd60a8620fb201a2d099685863c4d0d3c9109fcbcded3db71ad315caef1a8095a95118777b842f77d4af96bfd0b33935f5e37767fe56ea1c1c18b56bcf15fe74d6b3eca48f5cf3a8ad88f7f2f36b5c84ccc6be471c6dae202a51f3b722c9211a4b40be0bd35ae57706fa7e8998998c87c5a8b77dcc842b77c767f5c4f01da43af7d659614eda42697cbfb966d22342b62b507ff5d23e9576810cd00e67021600c1e9b0724e5d0c9a7d1b782a388fb264cba26f173029f6bc0b7bd8ea7ae4a913f0ba1b592df497850f779a51890b98e94a80d072ce850144ef18aa684b6d2d6a7fc95bae0c474fbe4c1dc38dc25be3143b5b4f1e0eb67cc9d70b178ddd2a6b00ea2434bbc022831c70969bf64b4daba7965d5a1e34ad14085762300630af82976a1905164f4ce3cd2b2b9b8fe65fda7dcff7af3c298e09a0e08d266f638a5de8b3bf1db051a04362d850d47db9dc20769c800ae88bb634e95a42985b0fce8ec17f30ff5d7d19babe0df4bb2c34e2a62a0d706e9c821254dcee3518095ba5c68c691b98836284a8b84aff542afa49f3a648b2597b4e527333d5f152387fcdf9d5c76d20dde7b2e033c1d403597a6807a3714270eba1063d657b1fbbc9b9ef76a4d14d0f902b70e0329f8ac8ad942b2b0ac7fb3efb07f717f254b97350a60169de905f641c6d687bf6ac5b2012a8271daa5aa75eb191b00547752bd12d951434195ab0874bdaa7c8f17efbdcd681d73ea5f0a41879f0c240bc8d5651594aa7069725384c4816b3107f3933fa7b66ad92798ebe5a7c0acb1011bcb9126c87b3f6b93de59b883f49ab68999b43c07f2cd3b3f18872bb53601b805eb092b9ef37e5200f6c762742c04090e1e9e431135fa8962144043ef0a78b4e6d7658596a2ed16b23c03f27f1f478253c143a60025e57f5e7a6ff3a6b67ab3bf032457868d46282c867c91220c5e77af4e7398ec9b464b52e87b3e86ee4ebf30f5f95275530287bacd8762f36840c3364c4c7f78b75aae71bd3e3573ba786562eda76982f22fa87190b654a2ffa9fac89d8d91c5e8f254d61b05d743ce7f1c06960e2e977bceadd7d1164a96999654e7c434a3f48cc5d98344c87969b62dbf7da0fb1157aae9a80f0d01d226602cf547d0d8540412a6e067e092469336d1c38df001707a92d1bd51b8f841c2660bd4306a85e0476e90892ecc1d684be8ae18f263955ed0279382bdf565b3e0b5cbbe89023639234c6d69ad573c99f9ee6a3782229689f49ca59a9d7ab847f0c2b5ad382cfba334106f6c1ba288abc74f6a7afa7c6a6c99215e66dac5a8589b0e220c85c0308511da9e2ded9d66b8eb5e86c31c6292707b6f7364167e5ac117bd125d8776bd74ed6c007dc13e368748748962e3a914cf78876c72845bc049afa4d825e4c80a8723cdc03666ce4a600f1e1366a7af2740d51b6c8d33e165d74b72333028ef0f105fe616ba088a44979a1660e8fa5b04c9932c876aa2ad32de2721dc9820ab2834f5620005191a2f515a68909a9ba5b3ee050f686c717e7f96c3c4d5dde6effd2453767f87a1c8c9ced6f1fc04063034657173899091b9d7e5ea000000000000000000000000000000000000000000000000000e1d2937"))

    def testVerificationBoundsChecks(self):
        # Test bounds checks on z values during signature
        # verification. This is much easier, because they're checked
        # during mldsa_sig_decode, so we can simply run that over
        # candidate strings without performing the full verification
        # algorithm, or even having to have a public key or a message.

        # Passing tests: these are two of the perfectly legal
        # signatures from testSigningBoundsChecks, including an
        # extremal coefficient in z.
        self.assertTrue(mldsa_sig_decodes_ok('mldsa44', unhex("33d6a41e20e6ea1289ea00a8a0039f1d7aaf237d34f9d647b8f75e40386b9bf4d45692f411973bd30f69b1749408fe2c70f01943862d5f8b7c1424e1bad374add4fb1bb685fea521fca08b166f15359b0ca03f58bf73d5cf9213a28a42822d80c9398e7d6913b9feac6f4e4f5130b806a9a32885c7349b99d256347ae4a03b8518afa99b437a2c02f83f53b0a8bd1b900e9e545f1d0e52cb4ce9a84d976ee2e0641bd13b514e752dd53c07d1223000e6380ad87a9b556b0c611c1eb062ea2e4d028e5baea7e2517ad1c8b4f33762c64e1b5e3344e9b35fb36940ab617d9ad90ed24d292eda0aacaef3fa2bd5d0e945be26437c49d7a17687a27a48b6ec38df69e6a208794356ee492ab6567878f89332421026b9f43c6a118ece8579693a8f8701736eb352d6b41ee94258295fed3b31e3b231eeb59bf6cd6a89cfc84d7bf01a55608714982989414fb59eefd6d4c87f2b8d2396fe26631063ea41b6249babb460c911193cc999c3f97282ae04cfe19a2c68ee075252eb635d0d60e48db548ed4e37cdca228e2e39c8949441e3ead61f612322d16accb5625bf91426b3f49016a4bc14af41f0e0ad411d8f276c668c974551ba7c5c0335607de77da14118a27722e1a0538245d5b4346ba2c70f2ccd4e7ad7bb8c59425ce78f18de9b716b7b84bf7b7bb17bf4f2e1a1616c2f4cb7d38b8aa94e2def8ab57318035e881d541fe6b87bb9a68ce3f1f102e2f0a847a9e55655dce22ae6237ba00953ca9323729a91558935828258256401e7e16056a521c4b6ccaf3039b2fbc91c3e0a5fc62c4cf321dfdba7092da1cd1f15937ad733099a34e0bde18d1f11b10cdec18d2e17e766d6df4e0aac3fa51fb7b8bf83b0844e42f9308155d6cccb05d6643f13024be53d1246243fbb855db6762e5d0248a5d22f1aee7e1ac63de9b1e40e11b6dc5fdf85b5e00742a5f947150ac481eff732bdf8ec364ebe1c6845f4421a255c52ec02ddb284bff208cc3bb41b6dee0c54b9206268b2d92cdb2c9b44ab7db3925c97075b3f5b52027f009526c67b5a1a6cea5d21d36f97ee4438d4b93003884fa665d2da5317121c2372e6abe54136aa43961e759e1ca229fc980868960c2a41daedd36083bfc8341c93e0c8f59180a3bb1b878a6b25b1bf29389ff904fbef0a232b34836ffa6cc34f2cb6e56d0c3117b8fa49efedcd5b5a2534ee59c2e85809cc484c484ed5f42b276d3b9acf9445d98adb28ad3d81337fa9d5dab005dae63669640986c98e5267f9d1ef0bad04ca21247f10443a52ad4b6f2c849158d5c6336e0942156706c1b8d1990d230ca960ce050756b09c3ca1ba2adf4216d82d0ff4383d0bc3dc422009724e099ce40fac4d636ffa031f630b3d67fc0a8d634da71a3b4c61b58acb0a91f042f2964b12bc84881669543087efd14e61b51a12b9ff51f3a8449558cf9a5b8dd828c95112852a515c147c683f1afeee2a703ed5e829277508be38609d074e11345eb806791fbbb64fff2408ec0e4f919789b447e462cdd7289e5f64779f86c51726cae63ef4202aa2a599591f5180fc34d09144112716fc34f0df74bce848833554e3a61d57dd62439a9ecb1c92fa1c108b69302f4624914a03d9b4e671dae55e42aabd5042f7c8078cccfe3cf3b9f8c844ba85d5499d69bad8ae28db9726310b6c913531192a6c0d5a67ecff636a7109163ad8d6e25f064edecd75718e10077d847c867934dad8dc46dccb74f0ae147045fd875efacd5f69ef89a268617fc2a7df5600a69dae8ffd9538cb86169fba4c0a0bd06a63e2bd833b1fc3baf70fa6a018d3c313c1261c22a6c09767b7a80c51ec29fd4941f993854c0bd0f8e9543788c019fd8f915e641607e596df8bd1d62702270d58d1d387eeb70fcc09ae176c2388a75c02a5eea20c3f6297f729ed8e01e6bfef64348b26103fe7161563b0dcde07d0163d7bf7d5e2b2f661c97c90df7ec217fd3463582826823061fe567dcc39dd39a6059250afee5d00a4384a55dbfe44614cd741a7d39b52fe126382b4a3d0b462228ea94235958c3f5ea36d921ec3fbacea44d1590002b0e6c66898740dd3479be59c561b27df462bf973b54d690f5813f0ed373a1f243d010759f37e228e05946f2b6b66b9803f6add83690cea9c7c3f594407b583d828275d5f443e4aa6a2028d0ca1ac3d7b9f4ef005ee9aff62479dc8e341aeb6ed0812901b870a9bb608a8a2809dc4d6652fc128016c8181132606b8a7abd2418a70e31933831476ef30a8df059df92147f08cab92b8bfc774e3a93de17baea37c8405a4d3962287621438075654120a926d1178e604a3d4bd91662aa00a07390bafa4b3c2723e6dc66c7867d2f36abc9a393281eee52e2927eb44171d0c460a2ca631fe222df9f271e4d228d9b843eaf0421d5dd5bfe15f5eb70db5031a7681ee01a68dad13e90834fd9afd2eacc2b312b332e8d594e75c69626202ac54409eb05f3f4421c0a3eccced26b6dbc415c0fe14dc6684db6277d777e3ee87d25ae0ac90d126c502e8e92b026eaaee0d538dddaef1c46472af20d8d50fb493bc07f22e22d1cd6a2d705ecce2f132abd5032e587f50a50d78cf26669b09eefef5b5f4279c903f69917b05be85806f7e0ef5b2514769850973f58ca7440de44c112c93865eb7ccedd355662919e7ab8cfa115875b62040a45198e4e75e948cbcc88b18817c73b593f4a13efac38d5e42831581e3e88b2bebfa3c88155c3df2f2327ed958e763e6dfe31b66fa418eea7150a819d4c4135aaaf75b83755c5b227f87f16a42ee897f4aabc5c25db74757740f3de3f20ca238480a2f1393ef3a18bef671379dbffb66aec9ef4821f6a8124af1f1cb998ebc2c07e3891330f063fb08662d74197fc469e3fc04c826e512171aefc4fe9e17972e261edb051d1ae4744186151bb8fa115e6a1a826ca18eaad9e2170989171a97c11c0efea082ca6088edc7ce28c4240291edda1c6b99fabb32679a171b1e4231ec9a924fa13e275aeaed49866ee1bf903569290165f4d9a6117499f894119cfd320c1dedbe6b93bc96e1cb2d0316e47d18abd9a4c5350d5101eb22bdfb57a284b6e2ba95434107d3de7116350bf9d70d9eb40196a69aa53b7bcc81d93490616fa5af546f355ddc4da1c4f50a9025a300a38e1f839a1ac641e87e9d009fd0cdd4c6ca8ec0ccf14c972344d00d1fe12f39a26f58c75b2a53e98e5cb83abae1eb2a486032cdcf27546f89935c4fdd42425f5b966606ecb859dc65c821e2eb163a41c92dd850b39a177d3cfb4edf3e7fe0560a171a3476b1b4c4d7e3ff071322252d2e6b7a7d9697acadaeb2b6b8bcc4d9daeaf0f2f3fa020a0b0e1618292a2f343a3c454e67719294979ab0d6ecf50c0f1d252c45474f686b6e738a9dc7d6ed00000b253d4e")))
        self.assertTrue(mldsa_sig_decodes_ok('mldsa44', unhex("58208208e0f9ea8ae69e4705a3abc3f0a0aaf26271f71969b9e06a8f30ef74f146c925958ff5469d14a0fef28aa15af3e4590626d3380a8162877c9fa074c36f24cde3aae7f4cebf416ec1dc198b3f9cb3520d45a30cece7e8c650fa423002980c07392399815e7a5a6be84442cb927145d44395bb78057d54f310dd3445a062e4fbf2249d32677413916ef4f0ba098cab323ef3791a8f436ee3bd48ba4be1abbe182bc43b75fc28d0ddd288ee62b71f5cabf08b3fc257e4cd14dd7e5974624f357c00794867d28d934d7f3627ef3baba0ce1300fcd42dc533e659ecb8d6bd062538b62505bf726ab80b036e0b59b42eb35eb41631757310e1e4590e3fab49f3604513fca8be75b4b48e35550e6a90095dbd3b6a367887b2e17e708ecb9fae66e303765c567a540c961e6b8880cbfd2555052a478958b935be1d424cf5981bfda294877e266bc4f9ae94dc3ad9dae4290274234ea713d08dbd317df73929cb997b7c7f2743a29275fd31c976cbdb14c69d2cb3c0534dfbc7389acd982e000353a9d11d1109121503ef36bc22edf31edf516259ff26fd41a94aa3951bd2247d605540ca4f62a596e60c733d631eff730f2a5ccd66f074af9c972ff3a735132490494b3d5b770d08b3f5777c8e6abc39d8fc86de75b5dce1e4573beeaa14340e8c9d4ba7cdb046791558bcf9450d98e261f59cb702e653eea72db9df41b5cbd4a03bb83a1a93030902927b3d4e2d457aa039ac67cd2d9d04f41bf4ed90b659e29a8bb2303464d2967a78537a4d548980802b6bb2accde6d3a9768fc4aae1e7e4cd1e16d20189fec4ae044bbadc69f769d611f5ebe6ac2cb5c07207d6d7bdb18e4994003502bb8d0e4ed97c2826955a0a63eb62cd0dd046e7cc483d4e1b2f21e3496ea797b7dda8ee2c570bd6e1374605fbe3eb3529c0c36514f21c3baad47f1b30ad9740b645c0aada74380511fd69d6ca5d3d573462e4685fae7def561ac986593c00876fa67533ea7139a8c441443263b08f3084184d1be54d7a493aa4275bd21e35f0cd0128e9f31e1fb35fa29e77ee00db0d2e574ea8b5be76dde1730e41504602624444eb87ed24766e6c636dcd0100ec7f370a98e90aeaaf5b361f19fd64fa27cf3a09c9cd36b7dfedf43d1616219829ec2ac4f585fa4a224bfa8124864ac8a29c8908b750bbeb2cec216a66fb0ecb1984a0ccbd591f7866644c904b57748bec7601f368f94bd07f081a7f4e5bae93b78df4f13001fb85b0e8e450a8b292defabf88a0a213f951d1e3d61bc21ba8fbba46674526aba9a86c7256578dce73f215034711e070a7bfcaefd9e5f43424bfe4169f11e9025d5bcc76f175de64341dd6f650487f23649cbc802d30cf4ee18dc09bc252fd98ff8099c795308219995dadcb87060acc1f322cef87b8e729c63f90ba8676008e2148aea0b16bb73bacec344ac50d696f27ff612bd7cd97951d4f7cdf7c10b657409004a91a2c3d48977940a4976728cf6f3056a2f5083c42f96fcef2dac2d0cef1a85465ac2cd977099a528cbf1c06165af653d6f8743867289c1af9407ed58f75e785b264e39792a10baf66dcf6cd91fe9bc24fd25727d477a6a8d30d878c3588700a9c4e9d695e6198b081f8132d7f6638e9bf11ea257104fe3b51b01e327b6aa94950be40cbeca49f4034a1ca4bc80f670fbb71f3ee43d4f1ee2205839743358f409c6c6979ccf4ee9f11433fb523aba5810daaf1669444713186037e8226be43b1e403f3703f3f20745b4b3099c050c5afd498382e992897298e790dd0a8adc7d03069a636eb2f2cc43e4eee9659a34fc3fac8cfd350825c41babed60439c47cca5d0702f31e6f444de9401024b3f6cc4f2826851df55decd2bf4a1742261180cfb552bd2c791e54959824156f73d059045c07600c75bb1339f3e6734b025fcdeb2788fbf879c431b52d81f8c60bb2e5816ab053c3acd531864d925e724b24c94bc30ebef82f9e7fe510fe9b9aee71b0fb35adc1300d97aa6f1eb6015e26a16e08dc8e1f85cd8748654349c9202555c72f0d61b71c70aab9f8a2c8e06f8ab8ca87c4b62f1a287568dc471bde4a35c9d3dd0efa11d4c22bb0862251c5e7f3077f71e82e0a4c5cfb20d0f13b719204afa597a1d8603505ad813e4edd1549c8ee2a2a7dea48d3d8f2b430b5b5a673dd41646f11100b512bf6f56c96958923dadfe7dfc05567d53f435302048707512e3d8f85f11c2e2d6eb26b79af9bcf01b1833459949a9a4b8a8fb1318f7c0e8587afc6f8ce27d007008cdd40e55100189edd01edcf873ff18ef8f5e3be216e33dc9f07294133d4edf980624f8643700969525887d0e36a55bb10a946e63a4171c18310a7949cbeddc7f764d47bcff1c2a7967102f3d87803f04744d52a8623ec98f2436f47b562f936a416bdf3ecf2986aecec595ca4e71517fa22a6e65cfd8b68163f94b7d777bfac197e8c529bc24b54e792c4ccb3865b583e2b23033547dd6663892674260bcc86746a817f897d559ec9d53db55cd1535239ccdfbb16d62376d89d6407535537fb57b4171d18199a91c5756bf9bf57f3ee64ec50b01f234324978b4f8b60d95eceb77953818e3e183cb35ac10cdfe0708b43a8c190ceb7b6cef7454a3164b44b4784a95d49c02f77b8855c6ada731ef61a434b45dc21faf25c9ac6d36cd7fb3b2710002fcfa4a42bc92a8f3a94c5d5f62c2a759f60645c03c5e1162fe2dacc2248b7ed0a92313ce804cba0a1e168209b1a7c931f780dc489e83b0711e087f4cf503caeac7ef76d00bb138f196b17c9dec1625e5d1c1580c694b10d4f0b68b05f2a6abe2ca8fa72c5f1ff485f7447ca9d24506be8e63a26b6538a0b755d844be7d7e66e98631e0f9da0da204d1ca81631270699716af82eb65abcaf9858d394658005955188c2f90cf3872fec1382fbcf90e7ef80662f86c8fe89fbc3491a719170451d8407c8a6e731e648049ae74bb001fcadd086661791ad4754038ed55d6afe05c53159a8d2e83e4e06cce24616e6a40d275eb487746e22da7e96c796a3d283261783a34f1462077e7e9c385d99b2aa5bc5aff3cff95ee815c53d039f8bd20070c1d6fa775211a1b3b324d1fbab1a7667c466c75eb7b765793c5d01e8c3994e09b785c75fa8d0c251e68678db346c5cf1ba91bb755e1dfb8e9d895af0301105cde58364c6961028cad597c4d42cf7fc6a09feb54cf051c552edb668e0e843bd818bc86ff2e8b7c6a2e4c56127edf5036a699be8eb6f4a759af2e552a54e7924c91c7da535d97b059ca66ff6577c25f98c333f4d8c949597cfe2ebfd242f5a95a5cccdd9e2e3e6f334363b606b7278848fa0c1c505090a0d1f3a3b435486939b9cd6eff3f8fd0000000000000000000000000000000000000000000000000000000b172335")))

        # Failing tests: I've hand-modified each one to have a
        # just-out-of-range coefficient.
        self.assertFalse(mldsa_sig_decodes_ok('mldsa44', unhex("33d6a41e20e6ea1289ea00a8a0039f1d7aaf237d34f9d647b8f75e40386b9bf4d45692f411973bd30f69b1749408fe2c70f01943862d5f8b7c1424e1bad374add4fb1bb685fea521fca08b166f15359b0ca03f58bf73d5cf9213a28a42822d80c9398e7d6913b9feac6f4e4f5130b806a9a32885c7349b99d256347ae4a03b8518afa99b437a2c02f83f53b0a8bd1b900e9e545f1d0e52cb4ce9a84d976ee2e0641bd13b514e752dd53c07d1223000e6380ad87a9b556b0c611c1eb062ea2e4d028e5baea7e2517ad1c8b4f33762c64e1b5e3344e9b35fb36940ab617d9ad90ed24d292eda0aacaef3fa2bd5d0e945be26437c49d7a17687a27a48b6ec38df69e6a208794356ee492ab6567878f89332421026b9f43c6a118ece8579693a8f8701736eb352d6b41ee94258295fed3b31e3b231eeb59bf6cd6a89cfc84d7bf01a55608714982989414fb59eefd6d4c87f2b8d2396fe26631063ea41b6249babb460c911193cc999c3f97282ae04cfe19a2c68ee075252eb635d0d60e48db548ed4e37cdca228e2e39c8949441e3ead61f612322d16accb5625bf91426b3f49016a4bc14af41f0e0ad411d8f276c668c974551ba7c5c0335607de77da14118a27722e1a0538245d5b4346ba2c70f2ccd4e7ad7bb8c59425ce78f18de9b716b7b84bf7b7bb17bf4f2e1a1616c2f4cb7d38b8aa94e2def8ab57318035e881d541fe6b87bb9a68ce3f1f102e2f0a847a9e55655dce22ae6237ba00953ca9323729a91558935828258256401e7e16056a521c4b6ccaf3039b2fbc91c3e0a5fc62c4cf321dfdba7092da1cd1f15937ad733099a34e0bde18d1f11b10cdec18d2e17e766d6df4e0aac3fa51fb7b8bf83b0844e42f9308155d6cccb05d6643f13024be53d1246243fbb855db6762e5d0248a5d22f1aee7e1ac63de9b1e40e11b6dc5fdf85b5e00742a5f947150ac481eff732bdf8ec364ebe1c6845f4421a255c52ec02ddb284bff208cc3bb41b6dee0c54b9206268b2d92cdb2c9b44ab7db3925c97075b3f5b52027f009526c67b5a1a6cea5d21d36f97ee4438d4b93003884fa665d2da5317121c2372e6abe54136aa43961e759e1ca229fc980868960c2a41daedd36083bfc8341c93e0c8f59180a3bb1b878a6b25b1bf29389ff904fbef0a232b34836ffa6cc34f2cb6e56d0c3117b8fa49efedcd5b5a2534ee59c2e85809cc484c484ed5f42b276d3b9acf9445d98adb28ad3d81337fa9d5dab005dae63669640986c98e5267f9d1ef0bad04ca21247f10443a52ad4b6f2c849158d5c6336e0942156706c1b8d1990d230ca960ce050756b09c3ca1ba2adf4216d82d0ff4383d0bc3dc422009724e099ce40fac4d636ffa031f630b3d67fc0a8d634da71a3b4c61b58acb0a91f042f2964b12bc84881669543087efd14e61b51a12b9ff51f3a8449558cf9a5b8dd828c95112852a515c147c683f1afeee2a703ed5e829277508be38609d074e11345eb806791fbbb64fff2408ec0e4f919789b447e462cdd7289e5f64779f86c51726cae63ef4202aa2a599591f5180fc34d09144112716fc34f0df74bce848833554e3a61d57dd62439a9ecb1c92fa1c108b69302f4624914a03d9b4e671dae55e42aabd5042f7c8078cccfe3cf3b9f8c844ba85d5499d69bad8ae28db9726310b6c913531192a6c0d5aa7ecff636a7109163ad8d6e25f064edecd75718e10077d847c867934dad8dc46dccb74f0ae147045fd875efacd5f69ef89a268617fc2a7df5600a69dae8ffd9538cb86169fba4c0a0bd06a63e2bd833b1fc3baf70fa6a018d3c313c1261c22a6c09767b7a80c51ec29fd4941f993854c0bd0f8e9543788c019fd8f915e641607e596df8bd1d62702270d58d1d387eeb70fcc09ae176c2388a75c02a5eea20c3f6297f729ed8e01e6bfef64348b26103fe7161563b0dcde07d0163d7bf7d5e2b2f661c97c90df7ec217fd3463582826823061fe567dcc39dd39a6059250afee5d00a4384a55dbfe44614cd741a7d39b52fe126382b4a3d0b462228ea94235958c3f5ea36d921ec3fbacea44d1590002b0e6c66898740dd3479be59c561b27df462bf973b54d690f5813f0ed373a1f243d010759f37e228e05946f2b6b66b9803f6add83690cea9c7c3f594407b583d828275d5f443e4aa6a2028d0ca1ac3d7b9f4ef005ee9aff62479dc8e341aeb6ed0812901b870a9bb608a8a2809dc4d6652fc128016c8181132606b8a7abd2418a70e31933831476ef30a8df059df92147f08cab92b8bfc774e3a93de17baea37c8405a4d3962287621438075654120a926d1178e604a3d4bd91662aa00a07390bafa4b3c2723e6dc66c7867d2f36abc9a393281eee52e2927eb44171d0c460a2ca631fe222df9f271e4d228d9b843eaf0421d5dd5bfe15f5eb70db5031a7681ee01a68dad13e90834fd9afd2eacc2b312b332e8d594e75c69626202ac54409eb05f3f4421c0a3eccced26b6dbc415c0fe14dc6684db6277d777e3ee87d25ae0ac90d126c502e8e92b026eaaee0d538dddaef1c46472af20d8d50fb493bc07f22e22d1cd6a2d705ecce2f132abd5032e587f50a50d78cf26669b09eefef5b5f4279c903f69917b05be85806f7e0ef5b2514769850973f58ca7440de44c112c93865eb7ccedd355662919e7ab8cfa115875b62040a45198e4e75e948cbcc88b18817c73b593f4a13efac38d5e42831581e3e88b2bebfa3c88155c3df2f2327ed958e763e6dfe31b66fa418eea7150a819d4c4135aaaf75b83755c5b227f87f16a42ee897f4aabc5c25db74757740f3de3f20ca238480a2f1393ef3a18bef671379dbffb66aec9ef4821f6a8124af1f1cb998ebc2c07e3891330f063fb08662d74197fc469e3fc04c826e512171aefc4fe9e17972e261edb051d1ae4744186151bb8fa115e6a1a826ca18eaad9e2170989171a97c11c0efea082ca6088edc7ce28c4240291edda1c6b99fabb32679a171b1e4231ec9a924fa13e275aeaed49866ee1bf903569290165f4d9a6117499f894119cfd320c1dedbe6b93bc96e1cb2d0316e47d18abd9a4c5350d5101eb22bdfb57a284b6e2ba95434107d3de7116350bf9d70d9eb40196a69aa53b7bcc81d93490616fa5af546f355ddc4da1c4f50a9025a300a38e1f839a1ac641e87e9d009fd0cdd4c6ca8ec0ccf14c972344d00d1fe12f39a26f58c75b2a53e98e5cb83abae1eb2a486032cdcf27546f89935c4fdd42425f5b966606ecb859dc65c821e2eb163a41c92dd850b39a177d3cfb4edf3e7fe0560a171a3476b1b4c4d7e3ff071322252d2e6b7a7d9697acadaeb2b6b8bcc4d9daeaf0f2f3fa020a0b0e1618292a2f343a3c454e67719294979ab0d6ecf50c0f1d252c45474f686b6e738a9dc7d6ed00000b253d4e")))
        self.assertFalse(mldsa_sig_decodes_ok('mldsa44', unhex("58208208e0f9ea8ae69e4705a3abc3f0a0aaf26271f71969b9e06a8f30ef74f146c925958ff5469d14a0fef28aa15af3e4590626d3380a8162877c9fa074c36f24cde3aae7f4cebf416ec1dc198b3f9cb3520d45a30cece7e8c650fa423002980c07392399815e7a5a6be84442cb927145d44395bb78057d54f310dd3445a062e4fbf2249d32677413916ef4f0ba098cab323ef3791a8f436ee3bd48ba4be1abbe182bc43b75fc28d0ddd288ee62b71f5cabf08b3fc257e4cd14dd7e5974624f357c00794867d28d934d7f3627ef3baba08e1300fcd42dc533e659ecb8d6bd062538b62505bf726ab80b036e0b59b42eb35eb41631757310e1e4590e3fab49f3604513fca8be75b4b48e35550e6a90095dbd3b6a367887b2e17e708ecb9fae66e303765c567a540c961e6b8880cbfd2555052a478958b935be1d424cf5981bfda294877e266bc4f9ae94dc3ad9dae4290274234ea713d08dbd317df73929cb997b7c7f2743a29275fd31c976cbdb14c69d2cb3c0534dfbc7389acd982e000353a9d11d1109121503ef36bc22edf31edf516259ff26fd41a94aa3951bd2247d605540ca4f62a596e60c733d631eff730f2a5ccd66f074af9c972ff3a735132490494b3d5b770d08b3f5777c8e6abc39d8fc86de75b5dce1e4573beeaa14340e8c9d4ba7cdb046791558bcf9450d98e261f59cb702e653eea72db9df41b5cbd4a03bb83a1a93030902927b3d4e2d457aa039ac67cd2d9d04f41bf4ed90b659e29a8bb2303464d2967a78537a4d548980802b6bb2accde6d3a9768fc4aae1e7e4cd1e16d20189fec4ae044bbadc69f769d611f5ebe6ac2cb5c07207d6d7bdb18e4994003502bb8d0e4ed97c2826955a0a63eb62cd0dd046e7cc483d4e1b2f21e3496ea797b7dda8ee2c570bd6e1374605fbe3eb3529c0c36514f21c3baad47f1b30ad9740b645c0aada74380511fd69d6ca5d3d573462e4685fae7def561ac986593c00876fa67533ea7139a8c441443263b08f3084184d1be54d7a493aa4275bd21e35f0cd0128e9f31e1fb35fa29e77ee00db0d2e574ea8b5be76dde1730e41504602624444eb87ed24766e6c636dcd0100ec7f370a98e90aeaaf5b361f19fd64fa27cf3a09c9cd36b7dfedf43d1616219829ec2ac4f585fa4a224bfa8124864ac8a29c8908b750bbeb2cec216a66fb0ecb1984a0ccbd591f7866644c904b57748bec7601f368f94bd07f081a7f4e5bae93b78df4f13001fb85b0e8e450a8b292defabf88a0a213f951d1e3d61bc21ba8fbba46674526aba9a86c7256578dce73f215034711e070a7bfcaefd9e5f43424bfe4169f11e9025d5bcc76f175de64341dd6f650487f23649cbc802d30cf4ee18dc09bc252fd98ff8099c795308219995dadcb87060acc1f322cef87b8e729c63f90ba8676008e2148aea0b16bb73bacec344ac50d696f27ff612bd7cd97951d4f7cdf7c10b657409004a91a2c3d48977940a4976728cf6f3056a2f5083c42f96fcef2dac2d0cef1a85465ac2cd977099a528cbf1c06165af653d6f8743867289c1af9407ed58f75e785b264e39792a10baf66dcf6cd91fe9bc24fd25727d477a6a8d30d878c3588700a9c4e9d695e6198b081f8132d7f6638e9bf11ea257104fe3b51b01e327b6aa94950be40cbeca49f4034a1ca4bc80f670fbb71f3ee43d4f1ee2205839743358f409c6c6979ccf4ee9f11433fb523aba5810daaf1669444713186037e8226be43b1e403f3703f3f20745b4b3099c050c5afd498382e992897298e790dd0a8adc7d03069a636eb2f2cc43e4eee9659a34fc3fac8cfd350825c41babed60439c47cca5d0702f31e6f444de9401024b3f6cc4f2826851df55decd2bf4a1742261180cfb552bd2c791e54959824156f73d059045c07600c75bb1339f3e6734b025fcdeb2788fbf879c431b52d81f8c60bb2e5816ab053c3acd531864d925e724b24c94bc30ebef82f9e7fe510fe9b9aee71b0fb35adc1300d97aa6f1eb6015e26a16e08dc8e1f85cd8748654349c9202555c72f0d61b71c70aab9f8a2c8e06f8ab8ca87c4b62f1a287568dc471bde4a35c9d3dd0efa11d4c22bb0862251c5e7f3077f71e82e0a4c5cfb20d0f13b719204afa597a1d8603505ad813e4edd1549c8ee2a2a7dea48d3d8f2b430b5b5a673dd41646f11100b512bf6f56c96958923dadfe7dfc05567d53f435302048707512e3d8f85f11c2e2d6eb26b79af9bcf01b1833459949a9a4b8a8fb1318f7c0e8587afc6f8ce27d007008cdd40e55100189edd01edcf873ff18ef8f5e3be216e33dc9f07294133d4edf980624f8643700969525887d0e36a55bb10a946e63a4171c18310a7949cbeddc7f764d47bcff1c2a7967102f3d87803f04744d52a8623ec98f2436f47b562f936a416bdf3ecf2986aecec595ca4e71517fa22a6e65cfd8b68163f94b7d777bfac197e8c529bc24b54e792c4ccb3865b583e2b23033547dd6663892674260bcc86746a817f897d559ec9d53db55cd1535239ccdfbb16d62376d89d6407535537fb57b4171d18199a91c5756bf9bf57f3ee64ec50b01f234324978b4f8b60d95eceb77953818e3e183cb35ac10cdfe0708b43a8c190ceb7b6cef7454a3164b44b4784a95d49c02f77b8855c6ada731ef61a434b45dc21faf25c9ac6d36cd7fb3b2710002fcfa4a42bc92a8f3a94c5d5f62c2a759f60645c03c5e1162fe2dacc2248b7ed0a92313ce804cba0a1e168209b1a7c931f780dc489e83b0711e087f4cf503caeac7ef76d00bb138f196b17c9dec1625e5d1c1580c694b10d4f0b68b05f2a6abe2ca8fa72c5f1ff485f7447ca9d24506be8e63a26b6538a0b755d844be7d7e66e98631e0f9da0da204d1ca81631270699716af82eb65abcaf9858d394658005955188c2f90cf3872fec1382fbcf90e7ef80662f86c8fe89fbc3491a719170451d8407c8a6e731e648049ae74bb001fcadd086661791ad4754038ed55d6afe05c53159a8d2e83e4e06cce24616e6a40d275eb487746e22da7e96c796a3d283261783a34f1462077e7e9c385d99b2aa5bc5aff3cff95ee815c53d039f8bd20070c1d6fa775211a1b3b324d1fbab1a7667c466c75eb7b765793c5d01e8c3994e09b785c75fa8d0c251e68678db346c5cf1ba91bb755e1dfb8e9d895af0301105cde58364c6961028cad597c4d42cf7fc6a09feb54cf051c552edb668e0e843bd818bc86ff2e8b7c6a2e4c56127edf5036a699be8eb6f4a759af2e552a54e7924c91c7da535d97b059ca66ff6577c25f98c333f4d8c949597cfe2ebfd242f5a95a5cccdd9e2e3e6f334363b606b7278848fa0c1c505090a0d1f3a3b435486939b9cd6eff3f8fd0000000000000000000000000000000000000000000000000000000b172335")))

        # Also, double-check the signature I generated above with a
        # completely full hint, to make sure that decodes
        # successfully. (Although the directed tests in
        # testHintEncoding ought to be good for that too.)
        self.assertTrue(mldsa_sig_decodes_ok('mldsa44', unhex("8092247e7a6167459ac4f9f4dcbb382a8f0dc78aea136a86b455e0da576b8be6ae7522b9c31236c8931773a0e0d5e3ec335fd3ab45606af0891c145e5152a2cb8edf00a2d175127bc556c4b75f828f333620c5f83abf4d41401f28b9b0f7cbab93d09effef7810affecf3d106fb22e4ff55634655e6d467ddc529953ce6fc63986e08cbf6212437c26a568c3ed9df2f67fc928faa6a7aa95a49d10d2b04b018fadfb4716ae40f6ce180ab6e05200ff407de79fe6652414f2e194e22343cc4b5b5c9ac92b1ff4b3aa17f46d3e46e5416ebd1f15a2454c6f5aa033c60b0582b9357253b7cb2cf68fc1c54cc79ae362b1c08e42712cabce695f6d98d1b47637ad7167a42ae3887e6f9a6ae8b72bab819ac270698933952614580f4175b136b378d87c0824d78108524a05fde5be67b403b7a56d939a6905c6b43340a7e78a0beda3338e4794dd5f2b74877f79a750b36ad949bf4bf4170d4315ab1ebdc90a170cfd2256df93daa72c419b607024327fc003d94eca9100e2eb56834afdcdc70a7e97c450b887f4a1879085e6c09cff5b8bc51b7e261c06655e9c095ce8e9e39ae265b6126d7d3569fae6b82f22970484585ff60259f5b7665a5cee69a6578fe00485f391a27d5d97a107b043eda359b6119c823e58ce4965465ec054e86f1bb9ad4c2f339ff456bd07e44439afa64b653ebd75dad3ae439393865f373a6e47a58d558288d22f7a13138f7984fa4c7fad6cefbceb077abeb46fb1a1a96dd356a452af72912ac7040cdf327a787a2b1a0f28a4c243383aca4af8764bca701e8ea0047b27dc98d0c3eb8206b186104cec2d859b2428a0d96a6084cf82ff32cf941101bc688338d191303cf73989b07dcf0f7454b31e7566a1f50bf0c0e4127eb5d21f8eee52d0eed1d626e1aef6d76779cc9bcafb7dd1984d7c0d44d2e0697c41e1b1a95d520c5b9ff9ebb788abb1761c769e7650f524cd959dfe6a3fee41180c542697f1065c4c2dee8c344a6dec2d26f9b7aa28dca8a46c90cea0bb9cf49985ca8f2990555457e606fbcbc86012796f7f7d6c5dc13018b790d8b9f45bc3f8added1c3513c241a26b7dabf64e42e276a2c888c993c0b91b045e2e9c4cd16deb68d8cd54ebe7802adc393da1dd4e789f81e8db4d7d17f69a8451cb2f374ed0f078240cdddc02b4554c39167c640263686fb18ac808c325051547ff23abfcfbdf685a639363b782d29327a78c6b174b032008a3afee7962d80a564f18ede5a08fee0e8976e77ac3ec9b46a6c3dcf3dd7922d8226125b0d5c1430bea26fe75a366b1910e99529c2f96cb03e498ba52c3d05a54a812cbf145d37831d5b1446d00b50a4ca86ef2b6cf9b617b648f55ded90a13122a07b4d87d2990fedf2d49a0aecf399a255f71014773c2d6055f02bbcdaf83127da3df737f64e7fdf7c7829c3b357a60375fd56e6de96044839778f4c4b413b0120c386db8d8d706235c78c2b27c8e02fb2d7c958d34a55c3f15c1bdfd43776762e1ee7c9f4dfc612086a0e87858f9c464d6718293230579d460cdbe6a474447b431788103b0769969d4d252add5550dcf18a988098268c7580c152b5d5b239f1d2cec074687b0639bab3439b23623730a5317eeac84cbe1f6143cebddd3c55bfc3ad15db4a6f3c8ec7e8822f054d5fd02c5a8fc3e2c28a56b0ed79e758188e060df5355ee17a9424390431e5d58f68a9b2f7e6a1c2aa1901e75941cc03bbfbaebf5405c902fd9cc23bba42839cd1165b0ecc77dd4b254cfe5efdb922b36820a4e9ddaa973caf22e8418950c5d6fee2ceaa879a595fc665ca7aff05ec85f37aa179e896047e7233f569b4d46d34eeb17c207f7e01d0a056f56e41bb6a295d74449e4391e17306bf987696e93c4c3e15fb0ca9648d3d44dd17e408aaf87db86f024b4cd560551c50f029b73cde7be99935a837b44e93214a5d6adc0ccf108075f863a2cd885af44a5f9960e9c1d2d2caeab00d031d5a905a38acd62a95ba6be5046079642e3f5950c8db1d14ea4735e15d3590cd88baeebfa46ed2e455f488b094859c2544ec2777fcdafa84f7139da563f58d480bb99f9e03e4e1d8ef87271249b063ee9d6a2b12a954c963f918f3c79336a702c0cbc2a5f553fe669dd01b8da81471694f15d5f42e02fbcd084833bd8713a8fdf6b4cd9b5d24dff2bdcdc89fe826be10f8d2f98b27a57e078e2bccd16fb53494e0709b382124ba7573084a8c77a808012ed4f3b82f298bb3d5c7d83b93543f594cb887f7ab54d821cb2609e48fffbd8e7b42908c2268eadd3a2270729f1d7192f1a772a860aba9d75914234e180ebdcd5acab16d718fadad0e826dba7d6775ecebea4c5ea17e6af96343299b6462b3c963424154434603be6216ad38adb2002e40d57837484c672452422b545393f9696662b272e4106ceea4d4194c148b455b791120568c248d8b7a6ff4fbb2dd2e3dd8025c7da2286541c4261927ccbc8fd1c51de02ffc0243c29688bff4e5656a588ed88145e5e074315a3cf8885a57cce64d1d5c99b1004ab343dac4563e04361ba77e9d293f71340ec3d425567a992c3b5c100f5c03ae68d52878ede85b7a4475d9f2afb07462311200f54a2abe775996274f55fa9e344602db9258622692574b21959ad54936603f1d6aad7bc0a5a3a00b55448f894ca18b97ed2a30b61ba4f37cb01b499f38cbd5b33fa094011d301eb6abaf2f3a97c1b67af61416964db0e148ba173b14d7289def9af844ab286678caf1a4b97e7f64b0a0a9fd344c8cb3008a4e6bc56491e59b88045130bd465cc5f76b3711d6877ef66128d9cda3287dce8032c744e4a613e72a5e91e497db67499f96175928cde355b225ac09a56e4ffbfd313d05531b651292c958a123279e67f68a922475a354eedf8ca96a67f33d340ba90b30acd648f59244161b393bfeec37723ab375619b7b5792bbf2247bb2f18237381a66004c8548584d226930204bc6b568487328dc296f51edd6e161495a3bb1d4a65f06ac115cf374ae76b19318bb7d37dbd1088e3f76b0ad5b430cd5079b6913b51cc472c3172441c13554e0ae41c8a0f3e91ccea83de081d23ed10141aff23cce0d7de2a05dd29a0eccee6d1625baef4e067386dfa05facb5996b593ec3fd41b224c3963ca1c2821b98df4df54692f5ee0d734cb65835ead0763dfca9e36aaca4fd7c19cb3b7347b475169027016257c26a7b8dda609f80218346baa2a974f080649ec8c5efbdf7c343369b336f6133a1caec6ad095a72c9fbda4a8255eb2a08ca257e55d0852f41358581a1b30353e425f85868998a1b8cee3edeef0f2f6fa0b11121a244e536d727b7c84979fb8d2d7e3fbfc111a1d2a33374452768796989ca2a4acb1b6bfccd0d6d7e2eef30e1d31323f595e6296a1a9caf415294350")))

class crypt(MyTestBase):
    def testSSH1Fingerprint(self):
        # Example key and reference fingerprint value generated by
        # OpenSSH 6.7 ssh-keygen
        rsa = rsa_bare(65537, 984185866443261798625575612408956568591522723900235822424492423996716524817102482330189709310179009158443944785704183009867662230534501187034891091310377917105259938712348098594526746211645472854839799025154390701673823298369051411)
        fp = rsa_ssh1_fingerprint(rsa)
        self.assertEqual(
            fp, b"768 96:12:c8:bc:e6:03:75:86:e8:c7:b9:af:d8:0c:15:75")

    def testSSH2Fingerprints(self):
        # A sensible key blob that we can make sense of.
        sensible_blob = b64(
            'AAAAC3NzaC1lZDI1NTE5AAAAICWiV0VAD4lQ7taUN7vZ5Rkc'
            'SLJBW5ubn6ZINwCOzpn3')
        self.assertEqual(ssh2_fingerprint_blob(sensible_blob, "sha256"),
                         b'ssh-ed25519 255 SHA256:'
                         b'E4VmaHW0sUF7SUgSEOmMJ8WBtt0e/j3zbsKvyqfFnu4')
        self.assertEqual(ssh2_fingerprint_blob(sensible_blob, "md5"),
                         b'ssh-ed25519 255 '
                         b'35:73:80:df:a3:2c:1a:f2:2c:a6:5c:84:ce:48:6a:7e')

        # A key blob with an unknown algorithm name, so that we can't
        # extract the bit count.
        silly_blob = ssh_string(b'foo') + ssh_string(b'key data')
        self.assertEqual(ssh2_fingerprint_blob(silly_blob, "sha256"),
                         b'foo SHA256:'
                         b'mvfJTB4PaRI7hxYaYwn0sH8G6zW1HbLkbWnZE2YIKc4')
        self.assertEqual(ssh2_fingerprint_blob(silly_blob, "md5"),
                         b'foo '
                         b'5f:5f:97:94:97:be:01:5c:f6:3f:e3:6e:55:46:ea:52')

        # A key blob without even a valid algorithm-name string at the start.
        very_silly_blob = b'foo'
        self.assertEqual(ssh2_fingerprint_blob(very_silly_blob, "sha256"),
                         b'SHA256:'
                         b'LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564')
        self.assertEqual(ssh2_fingerprint_blob(very_silly_blob, "md5"),
                         b'ac:bd:18:db:4c:c2:f8:5c:ed:ef:65:4f:cc:c4:a4:d8')

        # A certified key.
        cert_blob = b64(
            'AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIJ4Ds9YwRHxs'
            'xdtUitRbZGz0MgKGZSBVrTHI1AbvetofAAAAIMt0/CMBL+64GQ/r/JyGxo6oHs86'
            'i9bOHhMJYbDbxEJfAAAAAAAAAG8AAAABAAAAAmlkAAAADAAAAAh1c2VybmFtZQAA'
            'AAAAAAPoAAAAAAAAB9AAAAAAAAAAAAAAAAAAAAE+AAAAIHNzaC1lZDI1NTE5LWNl'
            'cnQtdjAxQG9wZW5zc2guY29tAAAAICl5MiUNt8hoAAHT0v00JYOkWe2UW31+Qq5Q'
            'HYKWGyVjAAAAIMUJEFAmSV/qtoxSmVOHUgTMKYjqkDy8fTfsfCKV+sN7AAAAAAAA'
            'AG8AAAABAAAAAmlkAAAAEgAAAA5kb2Vzbid0IG1hdHRlcgAAAAAAAAPoAAAAAAAA'
            'B9AAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIMUJEFAmSV/qtoxS'
            'mVOHUgTMKYjqkDy8fTfsfCKV+sN7AAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAXbRz3'
            'lBmoU4FVge29jn04MfubF6U0CoPG1nbeZSgDN2iz7qtZ75XIk5O/Z/W9nA8jwsiz'
            'iSEMItjvR7HEN8MIAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECszhkY8bUbSCjmHEMP'
            'LjcOX6OaeBzPIYYYXJzpLn+m+CIwDXRIxyvON5/d/TomgAFNJutfOEsqIzy5OAvl'
            'p5IO')
        self.assertEqual(ssh2_fingerprint_blob(cert_blob, "sha256"),
                         b'ssh-ed25519-cert-v01@openssh.com 255 '
                         b'SHA256:42JaqhHUNa5CoKxGWqtKXF0Awz7b0aPrtgBZ9VLLHfY')
        self.assertEqual(ssh2_fingerprint_blob(cert_blob, "md5"),
                         b'ssh-ed25519-cert-v01@openssh.com 255 '
                         b'8e:40:00:e0:1f:4a:9c:b3:c8:e9:05:59:04:03:44:b3')
        self.assertEqual(ssh2_fingerprint_blob(cert_blob, "sha256-cert"),
                         b'ssh-ed25519-cert-v01@openssh.com 255 '
                         b'SHA256:W/+SDEg7S+/dAn4SrodJ2c8bYvt13XXA7YYlQ6E8R5U')
        self.assertEqual(ssh2_fingerprint_blob(cert_blob, "md5-cert"),
                         b'ssh-ed25519-cert-v01@openssh.com 255 '
                         b'03:cf:aa:8e:aa:c3:a0:97:bb:2e:7e:57:9d:08:b5:be')


    def testAES(self):
        # My own test cases, generated by a mostly independent
        # reference implementation of AES in Python. ('Mostly'
        # independent in that it was written by me.)

        def vector(cipherbase, key, iv, plaintext, ciphertext):
            for cipher in get_implementations(cipherbase):
                c = ssh_cipher_new(cipher)
                if c is None: return # skip test if HW AES not available
                ssh_cipher_setkey(c, key)
                ssh_cipher_setiv(c, iv)
                self.assertEqualBin(
                    ssh_cipher_encrypt(c, plaintext), ciphertext)
                ssh_cipher_setiv(c, iv)
                self.assertEqualBin(
                    ssh_cipher_decrypt(c, ciphertext), plaintext)

        # Tests of CBC mode.

        key = unhex(
            '98483c6eb40b6c31a448c22a66ded3b5e5e8d5119cac8327b655c8b5c4836489')
        iv = unhex('38f87b0b9b736160bfc0cbd8447af6ee')
        plaintext = unhex('''
        ee16271827b12d828f61d56fddccc38ccaa69601da2b36d3af1a34c51947b71a
        362f05e07bf5e7766c24599799b252ad2d5954353c0c6ca668c46779c2659c94
        8df04e4179666e335470ff042e213c8bcff57f54842237fbf9f3c7e6111620ac
        1c007180edd25f0e337c2a49d890a7173f6b52d61e3d2a21ddc8e41513a0e825
        afd5932172270940b01014b5b7fb8495946151520a126518946b44ea32f9b2a9
        ''')

        vector('aes128_cbc', key[:16], iv, plaintext, unhex('''
        547ee90514cb6406d5bb00855c8092892c58299646edda0b4e7c044247795c8d
        3c3eb3d91332e401215d4d528b94a691969d27b7890d1ae42fe3421b91c989d5
        113fefa908921a573526259c6b4f8e4d90ea888e1d8b7747457ba3a43b5b79b9
        34873ebf21102d14b51836709ee85ed590b7ca618a1e884f5c57c8ea73fe3d0d
        6bf8c082dd602732bde28131159ed0b6e9cf67c353ffdd010a5a634815aaa963'''))

        vector('aes192_cbc', key[:24], iv, plaintext, unhex('''
        e3dee5122edd3fec5fab95e7db8c784c0cb617103e2a406fba4ae3b4508dd608
        4ff5723a670316cc91ed86e413c11b35557c56a6f5a7a2c660fc6ee603d73814
        73a287645be0f297cdda97aef6c51faeb2392fec9d33adb65138d60f954babd9
        8ee0daab0d1decaa8d1e07007c4a3c7b726948025f9fb72dd7de41f74f2f36b4
        23ac6a5b4b6b39682ec74f57d9d300e547f3c3e467b77f5e4009923b2f94c903'''))

        vector('aes256_cbc', key[:32], iv, plaintext, unhex('''
        088c6d4d41997bea79c408925255266f6c32c03ea465a5f607c2f076ec98e725
        7e0beed79609b3577c16ebdf17d7a63f8865278e72e859e2367de81b3b1fe9ab
        8f045e1d008388a3cfc4ff87daffedbb47807260489ad48566dbe73256ce9dd4
        ae1689770a883b29695928f5983f33e8d7aec4668f64722e943b0b671c365709
        dfa86c648d5fb00544ff11bd29121baf822d867e32da942ba3a0d26299bcee13'''))

        # Tests of SDCTR mode, one with a random IV and one with an IV
        # about to wrap round. More vigorous tests of IV carry and
        # wraparound behaviour are in the testAESSDCTR method.

        sdctrIVs = [
            unhex('38f87b0b9b736160bfc0cbd8447af6ee'),
            unhex('fffffffffffffffffffffffffffffffe'),
        ]

        vector('aes128_ctr', key[:16], sdctrIVs[0], plaintext[:64], unhex('''
        d0061d7b6e8c4ef4fe5614b95683383f46cdd2766e66b6fb0b0f0b3a24520b2d
        15d869b06cbf685ede064bcf8fb5fb6726cfd68de7016696a126e9e84420af38'''))
        vector('aes128_ctr', key[:16], sdctrIVs[1], plaintext[:64], unhex('''
        49ac67164fd9ce8701caddbbc9a2b06ac6524d4aa0fdac95253971974b8f3bc2
        bb8d7c970f6bcd79b25218cc95582edf7711aae2384f6cf91d8d07c9d9b370bc'''))

        vector('aes192_ctr', key[:24], sdctrIVs[0], plaintext[:64], unhex('''
        0baa86acbe8580845f0671b7ebad4856ca11b74e5108f515e34e54fa90f87a9a
        c6eee26686253c19156f9be64957f0dbc4f8ecd7cabb1f4e0afefe33888faeec'''))
        vector('aes192_ctr', key[:24], sdctrIVs[1], plaintext[:64], unhex('''
        2da1791250100dc0d1461afe1bbfad8fa0320253ba5d7905d837386ba0a3a41f
        01965c770fcfe01cf307b5316afb3981e0e4aa59a6e755f0a5784d9accdc52be'''))

        vector('aes256_ctr', key[:32], sdctrIVs[0], plaintext[:64], unhex('''
        49c7b284222d408544c770137b6ef17ef770c47e24f61fa66e7e46cae4888882
        f980a0f2446956bf47d2aed55ebd2e0694bfc46527ed1fd33efe708fec2f8b1f'''))
        vector('aes256_ctr', key[:32], sdctrIVs[1], plaintext[:64], unhex('''
        f1d013c3913ccb4fc0091e25d165804480fb0a1d5c741bf012bba144afda6db2
        c512f3942018574bd7a8fdd88285a73d25ef81e621aebffb6e9b8ecc8e2549d4'''))

    def testAESSDCTR(self):
        # A thorough test of the IV-incrementing component of SDCTR
        # mode. We set up an AES-SDCTR cipher object with the given
        # input IV; we encrypt two all-zero blocks, expecting the
        # return values to be the AES-ECB encryptions of the input IV
        # and the incremented version. Then we decrypt each of them by
        # feeding them to an AES-CBC cipher object with its IV set to
        # zero.

        def increment(keylen, suffix, iv):
            key = b'\xab' * (keylen//8)
            sdctr = ssh_cipher_new("aes{}_ctr_{}".format(keylen, suffix))
            if sdctr is None: return # skip test if HW AES not available
            ssh_cipher_setkey(sdctr, key)
            cbc = ssh_cipher_new("aes{}_cbc_{}".format(keylen, suffix))
            ssh_cipher_setkey(cbc, key)

            ssh_cipher_setiv(sdctr, iv)
            ec0 = ssh_cipher_encrypt(sdctr, b'\x00' * 16)
            ec1 = ssh_cipher_encrypt(sdctr, b'\x00' * 16)
            ssh_cipher_setiv(cbc, b'\x00' * 16)
            dc0 = ssh_cipher_decrypt(cbc, ec0)
            ssh_cipher_setiv(cbc, b'\x00' * 16)
            dc1 = ssh_cipher_decrypt(cbc, ec1)
            self.assertEqualBin(iv, dc0)
            return dc1

        def test(keylen, suffix, ivInteger):
            mask = (1 << 128) - 1
            ivInteger &= mask
            ivBinary = unhex("{:032x}".format(ivInteger))
            ivIntegerInc = (ivInteger + 1) & mask
            ivBinaryInc = unhex("{:032x}".format((ivIntegerInc)))
            actualResult = increment(keylen, suffix, ivBinary)
            if actualResult is not None:
                self.assertEqualBin(actualResult, ivBinaryInc)

        # Check every input IV you can make by gluing together 32-bit
        # pieces of the form 0, 1 or -1. This should test all the
        # places where carry propagation within the 128-bit integer
        # can go wrong.
        #
        # We also test this at all three AES key lengths, in case the
        # core cipher routines are written separately for each one.

        for suffix in get_aes_impls():
            for keylen in [128, 192, 256]:
                hexTestValues = ["00000000", "00000001", "ffffffff"]
                for ivHexBytes in itertools.product(*([hexTestValues] * 4)):
                    ivInteger = int("".join(ivHexBytes), 16)
                    test(keylen, suffix, ivInteger)

    def testAESParallelism(self):
        # Since at least one of our implementations of AES works in
        # parallel, here's a test that CBC decryption works the same
        # way no matter how the input data is divided up.

        # A pile of conveniently available random-looking test data.
        test_ciphertext = ssh2_mpint(last(fibonacci_scattered(14)))
        test_ciphertext += b"x" * (15 & -len(test_ciphertext)) # pad to a block

        # Test key and IV.
        test_key = b"foobarbazquxquuxFooBarBazQuxQuux"
        test_iv = b"FOOBARBAZQUXQUUX"

        for keylen in [128, 192, 256]:
            decryptions = []

            for suffix in get_aes_impls():
                c = ssh_cipher_new("aes{:d}_cbc_{}".format(keylen, suffix))
                if c is None: continue
                ssh_cipher_setkey(c, test_key[:keylen//8])
                for chunklen in range(16, 16*12, 16):
                    ssh_cipher_setiv(c, test_iv)
                    decryption = b""
                    for pos in range(0, len(test_ciphertext), chunklen):
                        chunk = test_ciphertext[pos:pos+chunklen]
                        decryption += ssh_cipher_decrypt(c, chunk)
                    decryptions.append(decryption)

            for d in decryptions:
                self.assertEqualBin(d, decryptions[0])

    def testCRC32(self):
        # Check the effect of every possible single-byte input to
        # crc32_update. In the traditional implementation with a
        # 256-word lookup table, this exercises every table entry; in
        # _any_ implementation which iterates over the input one byte
        # at a time, it should be a similarly exhaustive test. (But if
        # a more optimised implementation absorbed _more_ than 8 bits
        # at a time, then perhaps this test wouldn't be enough...)

        # It would be nice if there was a functools.iterate() which
        # would apply a function n times. Failing that, making shift1
        # accept and ignore a second argument allows me to iterate it
        # 8 times using functools.reduce.
        shift1 = lambda x, dummy=None: (x >> 1) ^ (0xEDB88320 * (x & 1))
        shift8 = lambda x: functools.reduce(shift1, [None]*8, x)

        # A small selection of choices for the other input to
        # crc32_update, just to check linearity.
        test_prior_values = [0, 0xFFFFFFFF, 0x45CC1F6A, 0xA0C4ADCF, 0xD482CDF1]

        for prior in test_prior_values:
            prior_shifted = shift8(prior)
            for i in range(256):
                exp = shift8(i) ^ prior_shifted
                self.assertEqual(crc32_update(prior, struct.pack("B", i)), exp)

                # Check linearity of the _reference_ implementation, while
                # we're at it!
                self.assertEqual(shift8(i ^ prior), exp)

    def testCRCDA(self):
        def pattern(badblk, otherblks, pat):
            # Arrange copies of the bad block in a pattern
            # corresponding to the given bit string.
            retstr = b""
            while pat != 0:
                retstr += (badblk if pat & 1 else next(otherblks))
                pat >>= 1
            return retstr

        def testCases(pat):
            badblock = b'muhahaha' # the block we'll maliciously repeat

            # Various choices of the other blocks, including all the
            # same, all different, and all different but only in the
            # byte at one end.
            for otherblocks in [
                    itertools.repeat(b'GoodData'),
                    (struct.pack('>Q', i) for i in itertools.count()),
                    (struct.pack('<Q', i) for i in itertools.count())]:
                yield pattern(badblock, otherblocks, pat)

        def positiveTest(pat):
            for data in testCases(pat):
                self.assertTrue(crcda_detect(data, ""))
                self.assertTrue(crcda_detect(data[8:], data[:8]))

        def negativeTest(pat):
            for data in testCases(pat):
                self.assertFalse(crcda_detect(data, ""))
                self.assertFalse(crcda_detect(data[8:], data[:8]))

        # Tests of successful attack detection, derived by taking
        # multiples of the CRC polynomial itself.
        #
        # (The CRC32 polynomial is usually written as 0xEDB88320.
        # That's in bit-reversed form, but then, that's the form we
        # need anyway for these patterns. But it's also missing the
        # leading term - really, 0xEDB88320 is the value you get by
        # reducing X^32 modulo the real poly, i.e. the value you put
        # back in to the CRC to compensate for an X^32 that's just
        # been shifted out. If you put that bit back on - at the
        # bottom, because of the bit-reversal - you get the less
        # familiar-looking 0x1db710641.)
        positiveTest(0x1db710641) # the CRC polynomial P itself
        positiveTest(0x26d930ac3) # (X+1) * P
        positiveTest(0xbdbdf21cf) # (X^3+X^2+X+1) * P
        positiveTest(0x3a66a39b653f6889d)
        positiveTest(0x170db3167dd9f782b9765214c03e71a18f685b7f3)
        positiveTest(0x1751997d000000000000000000000000000000001)
        positiveTest(0x800000000000000000000000000000000f128a2d1)

        # Tests of non-detection.
        negativeTest(0x1db711a41)
        negativeTest(0x3a66a39b453f6889d)
        negativeTest(0x170db3167dd9f782b9765214c03e71b18f685b7f3)
        negativeTest(0x1751997d000000000000000000000001000000001)
        negativeTest(0x800000000000002000000000000000000f128a2d1)

    def testAuxEncryptFns(self):
        # Test helper functions such as aes256_encrypt_pubkey. The
        # test cases are all just things I made up at random, and the
        # expected outputs are generated by running PuTTY's own code;
        # this doesn't independently check them against any other
        # implementation, but it at least means we're protected
        # against code reorganisations changing the behaviour from
        # what it was before.

        p = b'three AES blocks, or six DES, of arbitrary input'

        k = b'thirty-two-byte aes-256 test key'
        iv = b'\0' * 16
        c = unhex('7b112d00c0fc95bc13fcdacfd43281bf'
                  'de9389db1bbcfde79d59a303d41fd2eb'
                  '0955c9477ae4ee3a4d6c1fbe474c0ef6')
        self.assertEqualBin(aes256_encrypt_pubkey(k, iv, p), c)
        self.assertEqualBin(aes256_decrypt_pubkey(k, iv, c), p)

        # same k as in the previous case
        iv = unhex('0102030405060708090a0b0c0d0e0f10')
        c = unhex('9e9c8a91b739677b834397bdd8e70c05'
                  'c3e2cf6cce68d376d798a59848621c6d'
                  '42b9e7101260a438daadd7b742875a36')
        self.assertEqualBin(aes256_encrypt_pubkey(k, iv, p), c)
        self.assertEqualBin(aes256_decrypt_pubkey(k, iv, c), p)

        k = b'3des with keys distinct.'
        iv = b'randomIV'
        c = unhex('be81ff840d885869a54d63b03d7cd8db'
                  'd39ab875e5f7b9da1081f8434cb33c47'
                  'dee5bcd530a3f6c13a9fc73e321a843a')
        self.assertEqualBin(des3_encrypt_pubkey_ossh(k, iv, p), c)
        self.assertEqualBin(des3_decrypt_pubkey_ossh(k, iv, c), p)

        k = b'3des, 2keys only'
        c = unhex('0b845650d73f615cf16ee3ed20535b5c'
                  'd2a8866ee628547bbdad916e2b4b9f19'
                  '67c15bde33c5b03ff7f403b4f8cf2364')
        self.assertEqualBin(des3_encrypt_pubkey(k, p), c)
        self.assertEqualBin(des3_decrypt_pubkey(k, c), p)

        k = b'7 bytes'
        c = unhex('5cac9999cffc980a1d1184d84b71c8cb'
                  '313d12a1d25a7831179aeb11edaca5ad'
                  '9482b224105a61c27137587620edcba8')
        self.assertEqualBin(des_encrypt_xdmauth(k, p), c)
        self.assertEqualBin(des_decrypt_xdmauth(k, c), p)

    def testSSHCiphers(self):
        # Test all the SSH ciphers we support, on the same principle
        # as testAuxCryptFns that we should have test cases to verify
        # that things still work the same today as they did yesterday.

        p = b'64 bytes of test input data, enough to check any cipher mode xyz'
        k = b'sixty-four bytes of test key data, enough to key any cipher pqrs'
        iv = b'16 bytes of IV w'

        ciphers = [
            ("3des_ctr",      24,    8, False, unhex('83c17a29250d3d4fa81250fc0362c54e40456936445b77709a30fccf8b983d57129a969c59070d7c2977f3d25dd7d71163687c7b3cd2edb0d07514e6c77479f5')),
            ("3des_ssh2",     24,    8, True,  unhex('d5f1cc25b8fbc62decc74b432344de674f7249b2e38871f764411eaae17a1097396bd97b66a1e4d49f08c219acaef2a483198ce837f75cc1ef67b37c2432da3e')),
            ("3des_ssh1",     24,    8, False, unhex('d5f1cc25b8fbc62de63590b9b92344adf6dd72753273ff0fb32d4dbc6af858529129f34242f3d557eed3a5c84204eb4f868474294964cf70df5d8f45dfccfc45')),
            ("des_cbc",        8,    8, True,  unhex('051524e77fb40e109d9fffeceacf0f28c940e2f8415ddccc117020bdd2612af5036490b12085d0e46129919b8e499f51cb82a4b341d7a1a1ea3e65201ef248f6')),
            ("aes256_ctr",    32,   16, False, unhex('b87b35e819f60f0f398a37b05d7bcf0b04ad4ebe570bd08e8bfa8606bafb0db2cfcd82baf2ccceae5de1a3c1ae08a8b8fdd884fdc5092031ea8ce53333e62976')),
            ("aes256_cbc",    32,   16, True,  unhex('381cbb2fbcc48118d0094540242bd990dd6af5b9a9890edd013d5cad2d904f34b9261c623a452f32ea60e5402919a77165df12862742f1059f8c4a862f0827c5')),
            ("aes192_ctr",    24,   16, False, unhex('06bcfa7ccf075d723e12b724695a571a0fad67c56287ea609c410ac12749c51bb96e27fa7e1c7ea3b14792bbbb8856efb0617ebec24a8e4a87340d820cf347b8')),
            ("aes192_cbc",    24,   16, True,  unhex('ac97f8698170f9c05341214bd7624d5d2efef8311596163dc597d9fe6c868971bd7557389974612cbf49ea4e7cc6cc302d4cc90519478dd88a4f09b530c141f3')),
            ("aes128_ctr",    16,   16, False, unhex('0ad4ddfd2360ec59d77dcb9a981f92109437c68c5e7f02f92017d9f424f89ab7850473ac0e19274125e740f252c84ad1f6ad138b6020a03bdaba2f3a7378ce1e')),
            ("aes128_cbc",    16,   16, True,  unhex('36de36917fb7955a711c8b0bf149b29120a77524f393ae3490f4ce5b1d5ca2a0d7064ce3c38e267807438d12c0e40cd0d84134647f9f4a5b11804a0cc5070e62')),
            ("blowfish_ctr",  32,    8, False, unhex('079daf0f859363ccf72e975764d709232ec48adc74f88ccd1f342683f0bfa89ca0e8dbfccc8d4d99005d6b61e9cc4e6eaa2fd2a8163271b94bf08ef212129f01')),
            ("blowfish_ssh2", 16,    8, True,  unhex('e986b7b01f17dfe80ee34cac81fa029b771ec0f859ae21ae3ec3df1674bc4ceb54a184c6c56c17dd2863c3e9c068e76fd9aef5673465995f0d648b0bb848017f')),
            ("blowfish_ssh1", 32,    8, True,  unhex('d44092a9035d895acf564ba0365d19570fbb4f125d5a4fd2a1812ee6c8a1911a51bb181fbf7d1a261253cab71ee19346eb477b3e7ecf1d95dd941e635c1a4fbf')),
            ("arcfour256",    32, None, False, unhex('db68db4cd9bbc1d302cce5919ff3181659272f5d38753e464b3122fc69518793fe15dd0fbdd9cd742bd86c5e8a3ae126c17ecc420bd2d5204f1a24874d00fda3')),
            ("arcfour128",    16, None, False, unhex('fd4af54c5642cb29629e50a15d22e4944e21ffba77d0543b27590eafffe3886686d1aefae0484afc9e67edc0e67eb176bbb5340af1919ea39adfe866d066dd05')),
        ]

        for algbase, keylen, ivlen, simple_cbc, c in ciphers:
            for alg in get_implementations(algbase):
                cipher = ssh_cipher_new(alg)
                if cipher is None:
                    continue # hardware-accelerated cipher not available

                ssh_cipher_setkey(cipher, k[:keylen])
                if ivlen is not None:
                    ssh_cipher_setiv(cipher, iv[:ivlen])
                self.assertEqualBin(ssh_cipher_encrypt(cipher, p), c)

                ssh_cipher_setkey(cipher, k[:keylen])
                if ivlen is not None:
                    ssh_cipher_setiv(cipher, iv[:ivlen])
                self.assertEqualBin(ssh_cipher_decrypt(cipher, c), p)

                if simple_cbc:
                    # CBC ciphers (other than the three-layered CBC used
                    # by SSH-1 3DES) have more specific semantics for
                    # their IV than 'some kind of starting state for the
                    # cipher mode': the IV is specifically supposed to
                    # represent the previous block of ciphertext. So we
                    # can check that, by supplying the IV _as_ a
                    # ciphertext block via a call to decrypt(), and seeing
                    # if that causes our test ciphertext to decrypt the
                    # same way as when we provided the same IV via
                    # setiv().
                    ssh_cipher_setkey(cipher, k[:keylen])
                    ssh_cipher_decrypt(cipher, iv[:ivlen])
                    self.assertEqualBin(ssh_cipher_decrypt(cipher, c), p)

    def testChaCha20Poly1305(self):
        # A test case of this cipher taken from a real connection to
        # OpenSSH.
        key = unhex('49e67c5ae596ea7f230e266538d0e373'
                    '177cc8fe08ff7b642c22d736ca975655'
                    'c3fb639010fd297ca03c36b20a182ef4'
                    '0e1272f0c54251c175546ee00b150805')
        len_p = unhex('00000128')
        len_c = unhex('3ff3677b')
        msg_p = unhex('0807000000020000000f736572766572'
                      '2d7369672d616c6773000000db737368'
                      '2d656432353531392c736b2d7373682d'
                      '65643235353139406f70656e7373682e'
                      '636f6d2c7373682d7273612c7273612d'
                      '736861322d3235362c7273612d736861'
                      '322d3531322c7373682d6473732c6563'
                      '6473612d736861322d6e697374703235'
                      '362c65636473612d736861322d6e6973'
                      '74703338342c65636473612d73686132'
                      '2d6e697374703532312c736b2d656364'
                      '73612d736861322d6e69737470323536'
                      '406f70656e7373682e636f6d2c776562'
                      '617574686e2d736b2d65636473612d73'
                      '6861322d6e69737470323536406f7065'
                      '6e7373682e636f6d0000001f7075626c'
                      '69636b65792d686f7374626f756e6440'
                      '6f70656e7373682e636f6d0000000130'
                      'c34aaefcafae6fc2')
        msg_c = unhex('bf587eabf385b1281fa9c755d8515dfd'
                      'c40cb5e993b346e722dce48b1741b4e5'
                      'ce9ae075f6df0a1d2f72f94f73570125'
                      '7011630bbb0c7febd767184c0d5aa810'
                      '47cbce82972129a234b8ac5fc5f2b5be'
                      '9264baca6d13ff3c9813a61e1f23468f'
                      '31964b60fc3f0888a227f02c737b2d27'
                      'b7ae3cd60ede17533863a5bb6bb2d60a'
                      'c998ccd27e8ba56259f676ed04749fad'
                      '4114678fb871add3a40625110637947c'
                      'e91459811622fd3d1fa7eb7efad4b1e8'
                      '97f3e860473935d3d8df0679a8b0df85'
                      'aa4124f2d9ac7207abd10719f465c9ed'
                      '859d2b03bde55315b9024f660ba8d63a'
                      '64e0beb81e532201df830a52cf221484'
                      '18d0c4c7da242346161d7320ac534cb5'
                      'c6b6fec905ee5f424becb9f97c3afbc5'
                      '5ef4ba369e61bce847158f0dc5bd7227'
                      '3b8693642db36f87')
        mac = unhex('09757178642dfc9f2c38ac5999e0fcfd')
        seqno = 3
        c = ssh_cipher_new('chacha20_poly1305')
        m = ssh2_mac_new('poly1305', c)
        c.setkey(key)
        self.assertEqualBin(c.encrypt_length(len_p, seqno), len_c)
        self.assertEqualBin(c.encrypt(msg_p), msg_c)
        m.start()
        m.update(ssh_uint32(seqno) + len_c + msg_c)
        self.assertEqualBin(m.genresult(), mac)
        self.assertEqualBin(c.decrypt_length(len_c, seqno), len_p)
        self.assertEqualBin(c.decrypt(msg_c), msg_p)

    def testRSAKex(self):
        # Round-trip test of the RSA key exchange functions, plus a
        # hardcoded plain/ciphertext pair to guard against the
        # behaviour accidentally changing.
        def blobs(n, e, d, p, q, iqmp):
            # For RSA kex, the public blob is formatted exactly like
            # any other SSH-2 RSA public key. But there's no private
            # key blob format defined by the protocol, so for the
            # purposes of making a test RSA private key, we borrow the
            # function we already had that decodes one out of the wire
            # format used in the SSH-1 agent protocol.
            pubblob = ssh_string(b"ssh-rsa") + ssh2_mpint(e) + ssh2_mpint(n)
            privblob = (ssh_uint32(nbits(n)) + ssh1_mpint(n) + ssh1_mpint(e) +
                        ssh1_mpint(d) + ssh1_mpint(iqmp) +
                        ssh1_mpint(q) + ssh1_mpint(p))
            return pubblob, privblob

        # Parameters for a test key.
        p = 0xf49e4d21c1ec3d1c20dc8656cc29aadb2644a12c98ed6c81a6161839d20d398d
        q = 0xa5f0bc464bf23c4c83cf17a2f396b15136fbe205c07cb3bb3bdb7ed357d1cd13
        n = p*q
        e = 37
        d = int(mp_invert(e, (p-1)*(q-1)))
        iqmp = int(mp_invert(q, p))
        assert iqmp * q % p == 1
        assert d * e % (p-1) == 1
        assert d * e % (q-1) == 1

        pubblob, privblob = blobs(n, e, d, p, q, iqmp)

        pubkey = ssh_rsakex_newkey(pubblob)
        privkey = get_rsa_ssh1_priv_agent(privblob)

        plain = 0x123456789abcdef
        hashalg = 'md5'
        with queued_random_data(64, "rsakex encrypt test"):
            cipher = ssh_rsakex_encrypt(pubkey, hashalg, ssh2_mpint(plain))
        decoded = ssh_rsakex_decrypt(privkey, hashalg, cipher)
        self.assertEqual(int(decoded), plain)
        self.assertEqualBin(cipher, unhex(
            '34277d1060dc0a434d98b4239de9cec59902a4a7d17a763587cdf8c25d57f51a'
            '7964541892e7511798e61dd78429358f4d6a887a50d2c5ebccf0e04f48fc665c'
        ))

    def testMontgomeryKexLowOrderPoints(self):
        # List of all the bad input values for Curve25519 which can
        # end up generating a zero output key. You can find the first
        # five (the ones in canonical representation, i.e. in
        # [0,2^255-19)) by running
        # find_montgomery_power2_order_x_values(curve25519.p, curve25519.a)
        # and then encoding the results little-endian.
        bad_keys_25519 = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",

            # Input values less than 2^255 are reduced mod p, so those
            # of the above values which are still in that range when
            # you add 2^255-19 to them should also be caught.
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",

            # Input values are reduced mod 2^255 before reducing mod
            # p. So setting the high-order bit of any of the above 7
            # values should also lead to rejection, because it will be
            # stripped off and then the value will be recognised as
            # one of the above.
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ]

        # Same for Curve448, found by the analogous eccref function call
        # find_montgomery_power2_order_x_values(curve448.p, curve448.a)
        bad_keys_448 = [
            # The first three are the bad values in canonical
            # representationm. In Curve448 these are just 0, 1 and -1.
            '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
            '0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
            'fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff',

            # As with Curve25519, we must also include values in
            # non-canonical representation that reduce to one of the
            # above mod p.
            'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff',
            '00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff'

            # But that's all, because Curve448 fits neatly into a
            # whole number of bytes, so there's no secondary reduction
            # mod a power of 2.
        ]

        with random_prng("doesn't matter"):
            ecdh25519 = ecdh_key_new('curve25519', False)
            ecdh448 = ecdh_key_new('curve448', False)
        for pub in bad_keys_25519:
            key = ecdh_key_getkey(ecdh25519, unhex(pub))
            self.assertEqual(key, None)
        for pub in bad_keys_448:
            key = ecdh_key_getkey(ecdh448, unhex(pub))
            self.assertEqual(key, None)

    def testPRNG(self):
        hashalg = 'sha256'
        seed = b"hello, world"
        entropy = b'1234567890' * 100

        # Replicate the generation of some random numbers. to ensure
        # they really are the hashes of what they're supposed to be.
        pr = prng_new(hashalg)
        prng_seed_begin(pr)
        prng_seed_update(pr, seed)
        prng_seed_finish(pr)
        data1 = prng_read(pr, 128)
        data2 = prng_read(pr, 127) # a short read shouldn't confuse things
        prng_add_entropy(pr, 0, entropy) # forces a reseed
        data3 = prng_read(pr, 128)

        le128 = lambda x: le_integer(x, 128)

        key1 = hash_str(hashalg, b'R' + seed)
        expected_data1 = b''.join(
            hash_str(hashalg, key1 + b'G' + le128(counter))
            for counter in range(4))
        # After prng_read finishes, we expect the PRNG to have
        # automatically reseeded itself, so that if its internal state
        # is revealed then the previous output can't be reconstructed.
        key2 = hash_str(hashalg, key1 + b'R')
        expected_data2 = b''.join(
            hash_str(hashalg, key2 + b'G' + le128(counter))
            for counter in range(4,8))
        # There will have been another reseed after the second
        # prng_read, and then another due to the entropy.
        key3 = hash_str(hashalg, key2 + b'R')
        key4 = hash_str(hashalg, key3 + b'R' + hash_str(hashalg, entropy))
        expected_data3 = b''.join(
            hash_str(hashalg, key4 + b'G' + le128(counter))
            for counter in range(8,12))

        self.assertEqualBin(data1, expected_data1)
        self.assertEqualBin(data2, expected_data2[:127])
        self.assertEqualBin(data3, expected_data3)

    def testHashPadding(self):
        # A consistency test for hashes that use MD5/SHA-1/SHA-2 style
        # padding of the message into a whole number of fixed-size
        # blocks. We test-hash a message of every length up to twice
        # the block length, to make sure there's no off-by-1 error in
        # the code that decides how much padding to put on.

        # Source: generated using Python hashlib as an independent
        # implementation. The function below will do it, called with
        # parameters such as (hashlib.sha256,128).
        #
        # def gen_testcase(hashclass, maxlen):
        #    return hashclass(b''.join(hashclass(text[:i]).digest()
        #             for i in range(maxlen))).hexdigest()

        text = """
Lorem ipsum dolor sit amet, consectetur adipisicing elit, sed do
eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad
minim veniam, quis nostrud exercitation ullamco laboris nisi ut
aliquip ex ea commodo consequat. Duis aute irure dolor in
reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla
pariatur. Excepteur sint occaecat cupidatat non proident, sunt in
culpa qui officia deserunt mollit anim id est laborum.
        """.replace('\n', ' ').strip()

        def test(hashname, maxlen, expected):
            assert len(text) >= maxlen
            buf = b''.join(hash_str(hashname, text[:i])
                           for i in range(maxlen))
            self.assertEqualBin(hash_str(hashname, buf), unhex(expected))

        test('md5', 128, '8169d766cc3b8df182b3ce756ae19a15')
        test('sha1', 128, '3691759577deb3b70f427763a9c15acb9dfc0259')
        test('sha256', 128, 'ec539c4d678412c86c13ee4eb9452232'
             '35d4eed3368d876fdf10c9df27396640')
        test('sha512', 256,
             'cb725b4b4ec0ac1174d69427b4d97848b7db4fc01181f99a8049a4d721862578'
             'f91e026778bb2d389a9dd88153405189e6ba438b213c5387284103d2267fd055'
        )

    def testDSA(self):
        p = 0xe93618c54716992ffd54e79df6e1b0edd517f7bbe4a49d64631eb3efe8105f676e8146248cfb4f05720862533210f0c2ab0f9dd61dbc0e5195200c4ebd95364b
        q = 0xf3533bcece2e164ca7c5ce64bc1e395e9a15bbdd
        g = 0x5ac9d0401c27d7abfbc5c17cdc1dc43323cd0ef18b79e1909bdace6d17af675a10d37dde8bd8b70e72a8666592216ccb00614629c27e870e4fbf393b812a9f05
        y = 0xac3ddeb22d65a5a2ded4a28418b2a748d8e5e544ba5e818c137d7b042ef356b0ef6d66cfca0b3ab5affa2969522e7b07bee60562fa4869829a5afce0ad0c4cd0
        x = 0x664f8250b7f1a5093047fe0c7fe4b58e46b73295
        pubblob = ssh_string(b"ssh-dss") + b"".join(map(ssh2_mpint, [p,q,g,y]))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('dsa', pubblob)
        privkey = ssh_key_new_priv('dsa', pubblob, privblob)

        sig = ssh_key_sign(privkey, b"hello, world", 0)
        self.assertTrue(ssh_key_verify(pubkey, sig, b"hello, world"))
        self.assertFalse(ssh_key_verify(pubkey, sig, b"hello, again"))

        badsig0 = unhex('{:040x}{:040x}'.format(1, 0))
        badsigq = unhex('{:040x}{:040x}'.format(1, q))
        self.assertFalse(ssh_key_verify(pubkey, badsig0, "hello, world"))
        self.assertFalse(ssh_key_verify(pubkey, badsigq, "hello, world"))
        self.assertFalse(ssh_key_verify(pubkey, badsig0, "hello, again"))
        self.assertFalse(ssh_key_verify(pubkey, badsigq, "hello, again"))

    def testDSAEdgeCases(self):
        # Check that we enforce both primes are odd. (It's important
        # for p in particular because that's the modulus used in our
        # modpows, which use the Montgomery strategy, and will fail an
        # assertion if given an even modulus. But it should be true of
        # q as well, and it's as easy to check both.)
        p = 0xe93618c54716992ffd54e79df6e1b0edd517f7bbe4a49d64631eb3efe8105f676e8146248cfb4f05720862533210f0c2ab0f9dd61dbc0e5195200c4ebd95364b
        q = 0xf3533bcece2e164ca7c5ce64bc1e395e9a15bbdd
        g = 0x5ac9d0401c27d7abfbc5c17cdc1dc43323cd0ef18b79e1909bdace6d17af675a10d37dde8bd8b70e72a8666592216ccb00614629c27e870e4fbf393b812a9f05
        y = 0xac3ddeb22d65a5a2ded4a28418b2a748d8e5e544ba5e818c137d7b042ef356b0ef6d66cfca0b3ab5affa2969522e7b07bee60562fa4869829a5afce0ad0c4cd0

        newpub = lambda p,q,g,y: ssh_key_new_pub('dsa', (
            ssh_string(b"ssh-dss") + b"".join(map(ssh2_mpint, [p,q,g,y]))))

        self.assertNotEqual(newpub(p, q, g, y), None)
        self.assertEqual(newpub(p ^ 1, q, g, y), None)
        self.assertEqual(newpub(p, q ^ 1, g, y), None)

    def testRSAEdgeCases(self):
        # Check that a public key with exponent 1 is rejected. It
        # doesn't matter in this case that the modulus is nonsense.
        n = (1<<2048) // 3
        assert n % 2 == 1
        goodblob = ssh_string(b"ssh-rsa") + b"".join(map(ssh2_mpint, [3, n]))
        self.assertNotEqual(ssh_key_new_pub('rsa', goodblob), None)
        badblob = ssh_string(b"ssh-rsa") + b"".join(map(ssh2_mpint, [1, n]))
        self.assertEqual(ssh_key_new_pub('rsa', badblob), None)

        # Similarly for a public key with an even modulus.
        badblob = ssh_string(b"ssh-rsa") + b"".join(map(ssh2_mpint, [3, n^1]))
        self.assertEqual(ssh_key_new_pub('rsa', badblob), None)

    def testRFC6979(self):
        # The test case described in detail in RFC 6979 section A.1.
        # We can't actually do the _signature_ for this, because it's
        # based on ECDSA over a finite field of characteristic 2, and
        # we only support prime-order fields. But we don't need to do
        # full ECDSA, only generate the same deterministic nonce that
        # the test case expects.
        k = rfc6979('sha256',
                    0x4000000000000000000020108A2E0CC0D99F8A5EF,
                    0x09A4D6792295A7F730FC3F2B49CBC0F62E862272F, "sample")
        self.assertEqual(int(k), 0x23AF4074C90A02B3FE61D286D5C87F425E6BDD81B)

        # Selected test cases from the rest of Appendix A.
        #
        # We can only use test cases for which we have the appropriate
        # hash function, so I've left out the test cases based on
        # SHA-224. (We could easily implement that, but I don't think
        # it's worth it just for adding further tests of this one
        # function.) Similarly, I've omitted test cases relating to
        # ECDSA curves we don't implement: P192, P224, and all the
        # curves over power-of-2 finite fields.
        #
        # Where possible, we also test the actual signature algorithm,
        # to make sure it delivers the same entire signature as the
        # test case. This demonstrates that the rfc6979() function is
        # being called in the right way and the results are being used
        # as they should be. Here I've had to cut down the test cases
        # even further, because the RFC specifies test cases with a
        # cross product of DSA group and hash function, whereas we
        # have a fixed hash (specified by SSH) for each signature
        # algorithm. And the RFC is clear that you use the same hash
        # for nonce generation and actual signing.

        # A.2.1: 1024-bit DSA
        q = 0x996F967F6C8E388D9E28D01E205FBA957A5698B1
        x = 0x411602CB19A6CCC34494D79D98EF1E7ED5AF25F7
        k = rfc6979('sha1', q, x, "sample")
        self.assertEqual(int(k), 0x7BDB6B0FF756E1BB5D53583EF979082F9AD5BD5B)
        k = rfc6979('sha256', q, x, "sample")
        self.assertEqual(int(k), 0x519BA0546D0C39202A7D34D7DFA5E760B318BCFB)
        k = rfc6979('sha384', q, x, "sample")
        self.assertEqual(int(k), 0x95897CD7BBB944AA932DBC579C1C09EB6FCFC595)
        k = rfc6979('sha512', q, x, "sample")
        self.assertEqual(int(k), 0x09ECE7CA27D0F5A4DD4E556C9DF1D21D28104F8B)
        k = rfc6979('sha1', q, x, "test")
        self.assertEqual(int(k), 0x5C842DF4F9E344EE09F056838B42C7A17F4A6433)
        k = rfc6979('sha256', q, x, "test")
        self.assertEqual(int(k), 0x5A67592E8128E03A417B0484410FB72C0B630E1A)
        k = rfc6979('sha384', q, x, "test")
        self.assertEqual(int(k), 0x220156B761F6CA5E6C9F1B9CF9C24BE25F98CD89)
        k = rfc6979('sha512', q, x, "test")
        self.assertEqual(int(k), 0x65D2C2EEB175E370F28C75BFCDC028D22C7DBE9C)
        # The rest of the public key, for signature testing
        p = 0x86F5CA03DCFEB225063FF830A0C769B9DD9D6153AD91D7CE27F787C43278B447E6533B86B18BED6E8A48B784A14C252C5BE0DBF60B86D6385BD2F12FB763ED8873ABFD3F5BA2E0A8C0A59082EAC056935E529DAF7C610467899C77ADEDFC846C881870B7B19B2B58F9BE0521A17002E3BDD6B86685EE90B3D9A1B02B782B1779
        g = 0x07B0F92546150B62514BB771E2A0C0CE387F03BDA6C56B505209FF25FD3C133D89BBCD97E904E09114D9A7DEFDEADFC9078EA544D2E401AEECC40BB9FBBF78FD87995A10A1C27CB7789B594BA7EFB5C4326A9FE59A070E136DB77175464ADCA417BE5DCE2F40D10A46A3A3943F26AB7FD9C0398FF8C76EE0A56826A8A88F1DBD
        y = 0x5DF5E01DED31D0297E274E1691C192FE5868FEF9E19A84776454B100CF16F65392195A38B90523E2542EE61871C0440CB87C322FC4B4D2EC5E1E7EC766E1BE8D4CE935437DC11C3C8FD426338933EBFE739CB3465F4D3668C5E473508253B1E682F65CBDC4FAE93C2EA212390E54905A86E2223170B44EAA7DA5DD9FFCFB7F3B
        pubblob = ssh_string(b"ssh-dss") + b"".join(map(ssh2_mpint, [p,q,g,y]))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('dsa', pubblob)
        privkey = ssh_key_new_priv('dsa', pubblob, privblob)
        sig = ssh_key_sign(privkey, b"sample", 0)
        # Expected output using SHA-1 as the hash in nonce
        # construction.
        r = 0x2E1A0C2562B2912CAAF89186FB0F42001585DA55
        s = 0x29EFB6B0AFF2D7A68EB70CA313022253B9A88DF5
        ref_sig = ssh_string(b"ssh-dss") + ssh_string(
            be_integer(r, 160) + be_integer(s, 160))
        self.assertEqual(sig, ref_sig)
        # And the other test string.
        sig = ssh_key_sign(privkey, b"test", 0)
        r = 0x42AB2052FD43E123F0607F115052A67DCD9C5C77
        s = 0x183916B0230D45B9931491D4C6B0BD2FB4AAF088
        ref_sig = ssh_string(b"ssh-dss") + ssh_string(
            be_integer(r, 160) + be_integer(s, 160))
        self.assertEqual(sig, ref_sig)

        # A.2.2: 2048-bit DSA
        q = 0xF2C3119374CE76C9356990B465374A17F23F9ED35089BD969F61C6DDE9998C1F
        x = 0x69C7548C21D0DFEA6B9A51C9EAD4E27C33D3B3F180316E5BCAB92C933F0E4DBC
        k = rfc6979('sha1', q, x, "sample")
        self.assertEqual(int(k), 0x888FA6F7738A41BDC9846466ABDB8174C0338250AE50CE955CA16230F9CBD53E)
        k = rfc6979('sha256', q, x, "sample")
        self.assertEqual(int(k), 0x8926A27C40484216F052F4427CFD5647338B7B3939BC6573AF4333569D597C52)
        k = rfc6979('sha384', q, x, "sample")
        self.assertEqual(int(k), 0xC345D5AB3DA0A5BCB7EC8F8FB7A7E96069E03B206371EF7D83E39068EC564920)
        k = rfc6979('sha512', q, x, "sample")
        self.assertEqual(int(k), 0x5A12994431785485B3F5F067221517791B85A597B7A9436995C89ED0374668FC)
        k = rfc6979('sha1', q, x, "test")
        self.assertEqual(int(k), 0x6EEA486F9D41A037B2C640BC5645694FF8FF4B98D066A25F76BE641CCB24BA4F)
        k = rfc6979('sha256', q, x, "test")
        self.assertEqual(int(k), 0x1D6CE6DDA1C5D37307839CD03AB0A5CBB18E60D800937D67DFB4479AAC8DEAD7)
        k = rfc6979('sha384', q, x, "test")
        self.assertEqual(int(k), 0x206E61F73DBE1B2DC8BE736B22B079E9DACD974DB00EEBBC5B64CAD39CF9F91C)
        k = rfc6979('sha512', q, x, "test")
        self.assertEqual(int(k), 0xAFF1651E4CD6036D57AA8B2A05CCF1A9D5A40166340ECBBDC55BE10B568AA0AA)
        # The rest of the public key, for signature testing
        p = 0x9DB6FB5951B66BB6FE1E140F1D2CE5502374161FD6538DF1648218642F0B5C48C8F7A41AADFA187324B87674FA1822B00F1ECF8136943D7C55757264E5A1A44FFE012E9936E00C1D3E9310B01C7D179805D3058B2A9F4BB6F9716BFE6117C6B5B3CC4D9BE341104AD4A80AD6C94E005F4B993E14F091EB51743BF33050C38DE235567E1B34C3D6A5C0CEAA1A0F368213C3D19843D0B4B09DCB9FC72D39C8DE41F1BF14D4BB4563CA28371621CAD3324B6A2D392145BEBFAC748805236F5CA2FE92B871CD8F9C36D3292B5509CA8CAA77A2ADFC7BFD77DDA6F71125A7456FEA153E433256A2261C6A06ED3693797E7995FAD5AABBCFBE3EDA2741E375404AE25B
        g = 0x5C7FF6B06F8F143FE8288433493E4769C4D988ACE5BE25A0E24809670716C613D7B0CEE6932F8FAA7C44D2CB24523DA53FBE4F6EC3595892D1AA58C4328A06C46A15662E7EAA703A1DECF8BBB2D05DBE2EB956C142A338661D10461C0D135472085057F3494309FFA73C611F78B32ADBB5740C361C9F35BE90997DB2014E2EF5AA61782F52ABEB8BD6432C4DD097BC5423B285DAFB60DC364E8161F4A2A35ACA3A10B1C4D203CC76A470A33AFDCBDD92959859ABD8B56E1725252D78EAC66E71BA9AE3F1DD2487199874393CD4D832186800654760E1E34C09E4D155179F9EC0DC4473F996BDCE6EED1CABED8B6F116F7AD9CF505DF0F998E34AB27514B0FFE7
        y = 0x667098C654426C78D7F8201EAC6C203EF030D43605032C2F1FA937E5237DBD949F34A0A2564FE126DC8B715C5141802CE0979C8246463C40E6B6BDAA2513FA611728716C2E4FD53BC95B89E69949D96512E873B9C8F8DFD499CC312882561ADECB31F658E934C0C197F2C4D96B05CBAD67381E7B768891E4DA3843D24D94CDFB5126E9B8BF21E8358EE0E0A30EF13FD6A664C0DCE3731F7FB49A4845A4FD8254687972A2D382599C9BAC4E0ED7998193078913032558134976410B89D2C171D123AC35FD977219597AA7D15C1A9A428E59194F75C721EBCBCFAE44696A499AFA74E04299F132026601638CB87AB79190D4A0986315DA8EEC6561C938996BEADF
        pubblob = ssh_string(b"ssh-dss") + b"".join(map(ssh2_mpint, [p,q,g,y]))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('dsa', pubblob)
        privkey = ssh_key_new_priv('dsa', pubblob, privblob)
        sig = ssh_key_sign(privkey, b"sample", 0)
        # Expected output using SHA-1 as the hash in nonce
        # construction, which is how SSH does things. RFC6979 lists
        # the following 256-bit values for r and s, but we end up only
        # using the low 160 bits of each.
        r = 0x3A1B2DBD7489D6ED7E608FD036C83AF396E290DBD602408E8677DAABD6E7445A
        s = 0xD26FCBA19FA3E3058FFC02CA1596CDBB6E0D20CB37B06054F7E36DED0CDBBCCF
        ref_sig = ssh_string(b"ssh-dss") + ssh_string(
            be_integer(r, 160) + be_integer(s, 160))
        self.assertEqual(sig, ref_sig)
        # And the other test string.
        sig = ssh_key_sign(privkey, b"test", 0)
        r = 0xC18270A93CFC6063F57A4DFA86024F700D980E4CF4E2CB65A504397273D98EA0
        s = 0x414F22E5F31A8B6D33295C7539C1C1BA3A6160D7D68D50AC0D3A5BEAC2884FAA
        ref_sig = ssh_string(b"ssh-dss") + ssh_string(
            be_integer(r, 160) + be_integer(s, 160))
        self.assertEqual(sig, ref_sig)

        # A.2.5: ECDSA with NIST P256
        q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        k = rfc6979('sha1', q, x, "sample")
        self.assertEqual(int(k), 0x882905F1227FD620FBF2ABF21244F0BA83D0DC3A9103DBBEE43A1FB858109DB4)
        k = rfc6979('sha256', q, x, "sample")
        self.assertEqual(int(k), 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60)
        k = rfc6979('sha384', q, x, "sample")
        self.assertEqual(int(k), 0x09F634B188CEFD98E7EC88B1AA9852D734D0BC272F7D2A47DECC6EBEB375AAD4)
        k = rfc6979('sha512', q, x, "sample")
        self.assertEqual(int(k), 0x5FA81C63109BADB88C1F367B47DA606DA28CAD69AA22C4FE6AD7DF73A7173AA5)
        k = rfc6979('sha1', q, x, "test")
        self.assertEqual(int(k), 0x8C9520267C55D6B980DF741E56B4ADEE114D84FBFA2E62137954164028632A2E)
        k = rfc6979('sha256', q, x, "test")
        self.assertEqual(int(k), 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0)
        k = rfc6979('sha384', q, x, "test")
        self.assertEqual(int(k), 0x16AEFFA357260B04B1DD199693960740066C1A8F3E8EDD79070AA914D361B3B8)
        k = rfc6979('sha512', q, x, "test")
        self.assertEqual(int(k), 0x6915D11632ACA3C40D5D51C08DAF9C555933819548784480E93499000D9F0B7F)
        # The public key, for signature testing
        Ux = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
        Uy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
        pubblob = ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(b"nistp256") + ssh_string(b'\x04' + be_integer(Ux, 256) + be_integer(Uy, 256))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('p256', pubblob)
        privkey = ssh_key_new_priv('p256', pubblob, privblob)
        sig = ssh_key_sign(privkey, b"sample", 0)
        # Expected output using SHA-256
        r = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
        s = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
        ref_sig = ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)
        # And the other test string
        sig = ssh_key_sign(privkey, b"test", 0)
        r = 0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367
        s = 0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083
        ref_sig = ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)

        # A.2.5: ECDSA with NIST P384
        q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
        x = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
        k = rfc6979('sha1', q, x, "sample")
        self.assertEqual(int(k), 0x4471EF7518BB2C7C20F62EAE1C387AD0C5E8E470995DB4ACF694466E6AB096630F29E5938D25106C3C340045A2DB01A7)
        k = rfc6979('sha256', q, x, "sample")
        self.assertEqual(int(k), 0x180AE9F9AEC5438A44BC159A1FCB277C7BE54FA20E7CF404B490650A8ACC414E375572342863C899F9F2EDF9747A9B60)
        k = rfc6979('sha384', q, x, "sample")
        self.assertEqual(int(k), 0x94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9)
        k = rfc6979('sha512', q, x, "sample")
        self.assertEqual(int(k), 0x92FC3C7183A883E24216D1141F1A8976C5B0DD797DFA597E3D7B32198BD35331A4E966532593A52980D0E3AAA5E10EC3)
        k = rfc6979('sha1', q, x, "test")
        self.assertEqual(int(k), 0x66CC2C8F4D303FC962E5FF6A27BD79F84EC812DDAE58CF5243B64A4AD8094D47EC3727F3A3C186C15054492E30698497)
        k = rfc6979('sha256', q, x, "test")
        self.assertEqual(int(k), 0x0CFAC37587532347DC3389FDC98286BBA8C73807285B184C83E62E26C401C0FAA48DD070BA79921A3457ABFF2D630AD7)
        k = rfc6979('sha384', q, x, "test")
        self.assertEqual(int(k), 0x015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092ADA71F4A459BC0DA98ADB95837DB8312EA)
        k = rfc6979('sha512', q, x, "test")
        self.assertEqual(int(k), 0x3780C4F67CB15518B6ACAE34C9F83568D2E12E47DEAB6C50A4E4EE5319D1E8CE0E2CC8A136036DC4B9C00E6888F66B6C)
        # The public key, for signature testing
        Ux = 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13
        Uy = 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720
        pubblob = ssh_string(b"ecdsa-sha2-nistp384") + ssh_string(b"nistp384") + ssh_string(b'\x04' + be_integer(Ux, 384) + be_integer(Uy, 384))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('p384', pubblob)
        privkey = ssh_key_new_priv('p384', pubblob, privblob)
        sig = ssh_key_sign(privkey, b"sample", 0)
        # Expected output using SHA-384
        r = 0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46
        s = 0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8
        ref_sig = ssh_string(b"ecdsa-sha2-nistp384") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)
        # And the other test string
        sig = ssh_key_sign(privkey, b"test", 0)
        r = 0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB
        s = 0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5
        ref_sig = ssh_string(b"ecdsa-sha2-nistp384") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)

        # A.2.6: ECDSA with NIST P521
        q = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
        x = 0x0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538
        k = rfc6979('sha1', q, x, "sample")
        self.assertEqual(int(k), 0x089C071B419E1C2820962321787258469511958E80582E95D8378E0C2CCDB3CB42BEDE42F50E3FA3C71F5A76724281D31D9C89F0F91FC1BE4918DB1C03A5838D0F9)
        k = rfc6979('sha256', q, x, "sample")
        self.assertEqual(int(k), 0x0EDF38AFCAAECAB4383358B34D67C9F2216C8382AAEA44A3DAD5FDC9C32575761793FEF24EB0FC276DFC4F6E3EC476752F043CF01415387470BCBD8678ED2C7E1A0)
        k = rfc6979('sha384', q, x, "sample")
        self.assertEqual(int(k), 0x1546A108BC23A15D6F21872F7DED661FA8431DDBD922D0DCDB77CC878C8553FFAD064C95A920A750AC9137E527390D2D92F153E66196966EA554D9ADFCB109C4211)
        k = rfc6979('sha512', q, x, "sample")
        self.assertEqual(int(k), 0x1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3)
        k = rfc6979('sha1', q, x, "test")
        self.assertEqual(int(k), 0x0BB9F2BF4FE1038CCF4DABD7139A56F6FD8BB1386561BD3C6A4FC818B20DF5DDBA80795A947107A1AB9D12DAA615B1ADE4F7A9DC05E8E6311150F47F5C57CE8B222)
        k = rfc6979('sha256', q, x, "test")
        self.assertEqual(int(k), 0x01DE74955EFAABC4C4F17F8E84D881D1310B5392D7700275F82F145C61E843841AF09035BF7A6210F5A431A6A9E81C9323354A9E69135D44EBD2FCAA7731B909258)
        k = rfc6979('sha384', q, x, "test")
        self.assertEqual(int(k), 0x1F1FC4A349A7DA9A9E116BFDD055DC08E78252FF8E23AC276AC88B1770AE0B5DCEB1ED14A4916B769A523CE1E90BA22846AF11DF8B300C38818F713DADD85DE0C88)
        k = rfc6979('sha512', q, x, "test")
        self.assertEqual(int(k), 0x16200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1B38A67AA1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D)
        # The public key, for signature testing
        Ux = 0x1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4
        Uy = 0x0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5
        pubblob = ssh_string(b"ecdsa-sha2-nistp521") + ssh_string(b"nistp521") + ssh_string(b'\x04' + be_integer(Ux, 528) + be_integer(Uy, 528))
        privblob = ssh2_mpint(x)
        pubkey = ssh_key_new_pub('p521', pubblob)
        privkey = ssh_key_new_priv('p521', pubblob, privblob)
        sig = ssh_key_sign(privkey, b"sample", 0)
        # Expected output using SHA-512
        r = 0x0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA
        s = 0x0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A
        ref_sig = ssh_string(b"ecdsa-sha2-nistp521") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)
        # And the other test string
        sig = ssh_key_sign(privkey, b"test", 0)
        r = 0x13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D
        s = 0x1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3
        ref_sig = ssh_string(b"ecdsa-sha2-nistp521") + ssh_string(ssh2_mpint(r) + ssh2_mpint(s))
        self.assertEqual(sig, ref_sig)

    def testEd25519WrongSizes(self):
        pubblob = ssh_string(b"ssh-ed25519") + ssh_string(b"x" * 1)
        pubkey = ssh_key_new_pub('ed25519', pubblob)
        self.assertEqual(pubkey, None)
        pubblob = ssh_string(b"ssh-ed25519") + ssh_string(b"x" * 31)
        pubkey = ssh_key_new_pub('ed25519', pubblob)
        self.assertEqual(pubkey, None)
        pubblob = ssh_string(b"ssh-ed25519") + ssh_string(b"x" * 32)
        pubkey = ssh_key_new_pub('ed25519', pubblob)
        self.assertNotEqual(pubkey, None)
        pubblob = ssh_string(b"ssh-ed25519") + ssh_string(b"x" * 33)
        pubkey = ssh_key_new_pub('ed25519', pubblob)
        self.assertEqual(pubkey, None)

    def testBLAKE2b(self):
        # The standard test vectors for BLAKE2b (in the separate class
        # below) don't satisfy me because they only test one hash
        # size. These additional tests exercise BLAKE2b's configurable
        # output length. The expected results are derived from the
        # BLAKE2 reference implementation.

        def b2_with_len(data, length):
            h = blake2b_new_general(length)
            h.update(data)
            return h.digest()[:length]

        self.assertEqualBin(b2_with_len(b'hello', 1), unhex("29"))
        self.assertEqualBin(b2_with_len(b'hello', 2), unhex("accd"))
        self.assertEqualBin(b2_with_len(b'hello', 3), unhex("980032"))
        self.assertEqualBin(b2_with_len(b'hello', 5), unhex("9baecc38f2"))
        self.assertEqualBin(b2_with_len(b'hello', 8), unhex(
            "a7b6eda801e5347d"))
        self.assertEqualBin(b2_with_len(b'hello', 13), unhex(
            "6eedb122c6707328a66aa34a07"))
        self.assertEqualBin(b2_with_len(b'hello', 21), unhex(
            "c7f0f74a227116547b3d2788e927ee2a76c87d8797"))
        self.assertEqualBin(b2_with_len(b'hello', 34), unhex(
            "2f5fcdf2b870fa254051dd448193a1fb6e92be122efca539ba2aeac0bc6c77d0"
            "dadc"))
        self.assertEqualBin(b2_with_len(b'hello', 55), unhex(
            "daafcf2bd6fccf976cbc234b71cd9f4f7d56fe0eb33a40018707089a215c44a8"
            "4b272d0329ae6d85a0f8acc7e964dc2facb715ba472bb6"))

    def testArgon2LongHash(self):
        # Unit-test the Argon2 long hash function H', which starts off
        # the same as BLAKE2b, but comes with its own method of
        # extending the output length past 64 bytes.
        #
        # I generated these test values using a test program linked
        # against the reference implementation's libargon2.a and
        # calling its blake2b_long function.
        preimage = b'hello, world'

        self.assertEqualBin(argon2_long_hash(1, preimage), unhex("8b"))
        self.assertEqualBin(argon2_long_hash(2, preimage), unhex("1ff9"))
        self.assertEqualBin(argon2_long_hash(63, preimage), unhex(
            "e2c997721f1d64aa8c25e588fb8ab19646ce6d5c2a431fa560fcb813e55dd481"
            "322d2630d95ca6b1b63317b13d6b111e5816170c80c3ca7d5b4bf894096de4"))
        self.assertEqualBin(argon2_long_hash(64, preimage), unhex(
            "0c7ba7ee6d510b4bb5c9b69ac91e25e0b11aa30dd6234b8e61b0fe1537c037b8"
            "8ed5aa59a277e8cc07095c81aff26d08967e4dfdabd32db8b6af6ceb78cf8c47"))
        self.assertEqualBin(argon2_long_hash(65, preimage), unhex(
            "680941abbd8fc80f28c38d623e90903f08709bf76575e2775d4ce01c31b192c8"
            "73038d9a31af8991c8b1ad4f2b1991f4d15f73ab0f4f3add415c297a12eb9ddb"
            "76"))
        self.assertEqualBin(argon2_long_hash(95, preimage), unhex(
            "4be28c51850fed70d9403e1406b6ba68a83d98cf222a4ee162beef60fd3384df"
            "eba3fce9d95f646982eb384ac943ce5263cb03428fd8d261cc41ffdb7ba328fe"
            "098526f2b49593f9e7f38188598ce4693b59f4dd32db30c1be9a9d35784fa0"))
        self.assertEqualBin(argon2_long_hash(96, preimage), unhex(
            "20295ea01e822cca113f668f33e5e481ed5879bfd7de6359ea42d497da97be52"
            "2cdd518d34ae32c44cabd45249b4e697626b0b14b6a33a2bd138be0a4bceeaf4"
            "9528f93acef01b093ee84d8d871d1ee6cf7c10e83ad0619631aed19345166f03"))
        self.assertEqualBin(argon2_long_hash(97, preimage), unhex(
            "d24b31f3ac0baad168d524efc4bafee55fef743fd60b14e28b860d7523e319c7"
            "520e2d5457cc3d06dc1044530afdf6990fa12e38d5802eb642f8e77fcfee2c0b"
            "1f84a28877f2f2f049ed9299e1e0230f98af3a161185970aad21f0ea0f5184cf"
            "90"))
        self.assertEqualBin(argon2_long_hash(127, preimage), unhex(
            "5d1e8380450dbc985418ed1f3700b925ae0719e4486e29131c81bca7083ac6b8"
            "f535c3398488e34d3dc1390de44097f1eee498f10ebe85b579e99a7672023b01"
            "ca5c20e63c595b640e00d80f113a52e3773719889b266ab4c65269c11fb212e4"
            "75f2b769bb26321bb60ecc0d490821e5056d7dfc9def3cd065d3ba90360764"))
        self.assertEqualBin(argon2_long_hash(128, preimage), unhex(
            "be15b316f3483c4d0d00f71a65b974894a2025f441b79b9fe461bc740cb0b039"
            "c4fe914f61c05a612d63ebc50a662b2d59b1996091e5e3474340544ea46a46cb"
            "25c41ff700fafcd96c4f12ddc698cd2426558f960696837ea8170fd2fe284b54"
            "8f585f97919ef14f2b3cbb351eb98872add7ba6d08c1401232df6cc878fbeb22"))
        self.assertEqualBin(argon2_long_hash(129, preimage), unhex(
            "83da464c278dcb12c29b6685fee6d32f0b461337c155369ad0d56b58b0aa5f80"
            "9aa7b56bd41b664c8d768957f8f0e40999fb0178eb53cf83f31d725bf92881bc"
            "900774bce4cdf56b6386ad3de6891d11a0ccd4564a3431fc4c24105a02d0a6a2"
            "434712b9a7471f3223c72a6e64912200d0a3d149a19d06fe9dc8ec09d7ed5a48"
            "bb"))
        self.assertEqualBin(argon2_long_hash(511, preimage), unhex(
            "30c0c0d0467e7665368db0b40a2324a61fb569d35172de2df53a9739a8d18e60"
            "b4f25d521c8855604be3e24ea56302566074323d94c0bd3a33d08f185d8ba5ac"
            "a2bc3fb2e4c4e5ffec5778daea67c6b5913c9cac16f2e5c7b7818e757fa747b3"
            "69e586d616010a752762f69c604238ed8738430366fbdb7493454fa02391a76b"
            "30f241695b9fa8d3a3116227c6bb6f72d325cf104ab153d15f928b22767d467d"
            "4bf7e16176aaa7315954b7872061933c12d548f1f93a8abb9d73791661bee521"
            "b2ae51be373a229dfef32787234c1be5846d133563002b9a029178716ad41e70"
            "1539d3fad300c77607c5217701e3e485d72c980f3f71d525c8148375a2f8d22c"
            "a211ba165330a90b7e0e6baa6073833925c23bdd388ee904f38463c7e6b85475"
            "09b810aae5c9ffc5dd902c2ffe049c338e3ae2c6416d3b874d6a9d384089564c"
            "0d8e4dce9b6e47e1d5ec9087bf526cc9fa35aab1893a0588d31b77fea37e0799"
            "468deacde47629d2960a3519b3bcd4e22364a9cccd3b128cba21cac27f140d53"
            "f79c11e4157e4cb48272eecdf62f52084a27e5b0933bbe66ded17e2df6f8d398"
            "f6c479c3c716457820ad177b8bd9334cb594e03d09fcc4f82d4385e141eacd7d"
            "9ad1e1c4cb42788af70bac0509f0a891e662960955490abf2763373803e8c89c"
            "df632579cb9c647634b30df214a3d67b92fd55d283c42c63b470a48a78cd5b"))
        self.assertEqualBin(argon2_long_hash(512, preimage), unhex(
            "79a6974e29a9a6c069e0156774d35c5014a409f5ffc60013725367a7208d4929"
            "7d228637751768a31a59e27aa89372f1bcc095a6fa331198a5bd5ad053ba2ebb"
            "cbcc501ea55cf142e8d95209228c9ab60cd104d5077472f2a9ecaa071aed6ee9"
            "5de29e188b7399d5b6b7ed897b2bc4dd1ea745eb9974e39ca6fb983380cc537a"
            "c04dfe6caefe85faf206b1613092ebadf791eaa8a5b814c9a79a73a5733b0505"
            "a47163c10a0f7309df6663896df6079a7c88c6879bb591a40abd398c6deda792"
            "1cc3986435b1c840a768b2fa507446f2f77a406b1b2f739f7795db24789c8927"
            "24b4c84b7005445123154f8cd2ba63a7ede672af5d197f846700732025c9931d"
            "1c67c5493417ca394a8f68ba532645815cf7b5102af134ecb4fd9e326f53779a"
            "3039dbef6a0880db9e38b6b61d2f9ead969e4224c2d9c69b5897e5eeb7032e83"
            "334e192ff50017056ccb84d4cc8eee3ab248d2614643d0174fe18c72186dd967"
            "92d8545645ddf4a9b2c7a91c9a71857a399449d7154077a8e9580f1a2d20227d"
            "671b455ccb897cba0491e50892120d7877f7776d653cfdb176fa3f64a9e6f848"
            "cd681c487b488775aaf698294eec813b2cca90d68d63b5d886d61c1a8e922aaa"
            "330fd658ede56e34bcd288048e845eba7b8e2e7cc22ba6c91b523e48017aa878"
            "8ce4f91d0e6d6c6706762fb0cc7f465cee3916684fb21e337cfe1b583e0b1e92"))
        self.assertEqualBin(argon2_long_hash(513, preimage), unhex(
            "32243cfbd7eca582d60b3b8ea3ba3d93783537689c7cbcd1d1cbde46200b8c86"
            "617fc00e8a9ae991a1e2f91c67e07d5f0a777d982c1461d0c5474e4e164b053c"
            "2808559e2b8a5ac4a46a5fcbc825b1d5302c7b0611940194eb494d45ce7113a2"
            "3424b51c199c6a5100ab159ff323eda5feffee4da4155a028a81da9d44e4286b"
            "ac3dab4ffce43a80b6ce97a47ea0ac51ee16e8b4d3b68942afdc20e1c21747c4"
            "94859c3d3883e7dc19ea416a393a3507683d9d03e6a3a91f8f1cb8a7d5d9892e"
            "80c8fb0222527a73a1f59b9dd41770982f2af177a6e96093064534803edd0713"
            "71ede53024cedc291d768325bb4e4def9af1b5569c349b64816496c37a8787b5"
            "4fbe248372ebadb5ce20e03eaa935dc55ff4b8cbe5d6d844c7b71d4656fef22c"
            "5a49f13d75a7a8368a2dbc1e78d732b879bfc5c9467eda2bf4918f0c59037ae3"
            "dee7880a171409dd1a4e143c814e60301ac77237f261fa7519a04e68000530f9"
            "708ed9fda5609d655560a9491f80f5875ad5725e3120686b73319c6a727932e3"
            "20a2174422523498c38fea47aeb20d135ff9fd93c6fa6db0005e0001685d7577"
            "33a82a4dc9dd6556b938f7b8dafd0d670846780b9931b815063708189b17877b"
            "825533bcc250fb576a28be4caa107e6a3a6f7b0c60fb51b0def27008b7e272ac"
            "95d610bfa912339799a2e537ce543d7862dddbe31bb224fda4ae283571847a28"
            "54"))
        self.assertEqualBin(argon2_long_hash(1024, preimage), unhex(
            "951252f6fa152124f381266a358d9b78b88e469d08d5fc78e4ea32253c7fc26c"
            "3ff1c93529ab4ee6fcf00acf29bbaba934a4014ce2625e0806601c55e6ce70d7"
            "121fd82f0904f335c5c7ba07dc6e6adf7582c92f7f255072203ea85844b4fe54"
            "817476a20bb742710ffc42750361be94332d0fc721b192309acfa70da43db6ae"
            "1d0f0bbe8a3250966a4532b36728162073c9eb3e119ea4c1c187c775dbb25a5d"
            "d883e3f65706a5fca897cdc4a8aa7b68ba3f57940c72f3a3396c417e758ba071"
            "95be4afba325237c0e2738a74d96fd1350fb623cb2ad40ea8b1e070cf398b98c"
            "2865ea40225b81f031f2b405409ca01dc5d9903d3d8e1d6381fbe7ccfc8f3dab"
            "eadafd7c976c0ba84a936f78ff7df0f112c089ba88f82bed7f9a6e31a91e5fee"
            "f675755454b948de22695660b243b9eca3bcc89608f83d2baa1d73dd6b8bd4f9"
            "b995ed9cb0f1edc6e98a49ed841b506c1bf59b43f4b3457a376bbff116c1a4f6"
            "07cc62381fc5c19953c68f300c1b51198d40784d812d25810ba404862f04b680"
            "6039a074f612ad8b84e0941ba23c915c3e7162c225fbecffdb7dc1ab559b2b54"
            "32fe8a498c32e918d8e7e33254ff75077f648827705e987f4d90fba971e78e1a"
            "6896b4d775c7359dc950f1e964fa04621aacf3c0988969490f4c72c54caf79e8"
            "481053cc0a27ffcd3580aabf9ef1268d498d8a18bd70e9b8402e011753bb7dc7"
            "e856c00d988fca924ee7cf61979c38cda8a872e4cc4fbdc90c23a0ded71eb944"
            "bb816ab22d9a4380e3e9d1cec818165c2fba6c5d51dcbf452c0cb1779a384937"
            "64d695370e13a301eca7be68d4112d2177381514efbb36fe08fc5bc2970301b8"
            "06f8e5a57a780e894d5276e2025bb775b6d1861e33c54ab6e3eb72947fbe6f91"
            "8174ce24eb4682efbb3c4f01233dc7ce9ef44792e9e876bb03e6751b3d559047"
            "d045127d976aa042fc55c690c9048e200065e7b7de19d9353aa9ac9b3e7611f0"
            "d1c42d069a300455ca1f7420a352bace89215e705106927510c11b3b1c1486d9"
            "f3ab006d2de2ee2c94574f760ce8c246bca229f98c66f06042b14f1fff9a16c0"
            "1550237e16d108ce5597299b1eb406a9ee505a29a6e0fa526b3e6beafd336aea"
            "138b2f31971586f67c5ffffbd6826d1c75666038c43d0bdff4edfc294e064a49"
            "2eed43e2dc78d00abc4e85edcd9563b8251b66f57b0f4b6d17f5a3f35c87c488"
            "dbeeb84fd720286197c2dec8290eccf3a313747de285b9cd3548e90cf81b3838"
            "3ffcc8c2a7f582feb369d05cb96b9b224d05902b3e39e5b96536032e9dddeb9b"
            "9d4f40a9c8f544ca37cf8d39d7c8c6a33880e9184ed017bd642db9590759bd10"
            "7362048ede5c0257feecc4984584592c566f37fba8469c064015339fb4f03023"
            "56ece37fd3655aae2bfc989b9b4c1384efc3503c8866db901802cb36eda9fb00"))

    def testArgon2(self):
        # A few tests of my own of Argon2, derived from the reference
        # implementation.
        pwd = b"password"
        salt = b"salt of at least 16 bytes"
        secret = b"secret"
        assoc = b"associated data"

        # Smallest memory (8Kbyte) and parallelism (1) parameters the
        # reference implementation will accept, but lots of passes
        self.assertEqualBin(
            argon2('i', 8, 16, 1, 24, pwd, salt, secret, assoc), unhex(
                "314da280240a3ca1eedd1f1db417a76eb0741e7df64b8cdf"))
        self.assertEqualBin(
            argon2('d', 8, 16, 1, 24, pwd, salt, secret, assoc), unhex(
                "9cc961cf43e0f86c2d4e202b816dc5bc5b2177e68faa0b08"))
        self.assertEqualBin(
            argon2('id', 8, 16, 1, 24, pwd, salt, secret, assoc), unhex(
                "6cd6c490c582fa597721d772d4e3de166987792491b48c51"))

        # Test a memory cost value that isn't a power of 2. This
        # checks a wraparound case during the conversion of J1 to a
        # block index, and is a regression test for a bug that nearly
        # got past me during original development.
        self.assertEqualBin(
            argon2('i', 104, 16, 2, 24, pwd, salt, secret, assoc), unhex(
                "a561963623f1073c9aa8caecdb600c73ffc6de677ba8d97c"))
        self.assertEqualBin(
            argon2('d', 104, 16, 2, 24, pwd, salt, secret, assoc), unhex(
                "a9014db7f1d468fb25b88fa7fc0deac0f2e7f27e25d2cf6e"))
        self.assertEqualBin(
            argon2('id', 104, 16, 2, 24, pwd, salt, secret, assoc), unhex(
                "64f3212b1e7725ffcf9ae2d1753d63e763bcd6970061a435"))

        # Larger parameters that should exercise the pseudorandom
        # block indexing reasonably thoroughly. Also generate plenty
        # of output data.
        self.assertEqualBin(
            argon2('i', 1024, 5, 16, 77, pwd, salt, secret, assoc), unhex(
                "b008a685ff57730fad0e6f3ef3b9189282c0d9b05303675f43b5f3054724"
                "733fcbe8e2639cc2c930535b31b723339041bcd703bf2483455acf86c0e6"
                "9ed88c545ad40f1f2068855e4d61e99407"))
        self.assertEqualBin(
            argon2('d', 1024, 5, 16, 111, pwd, salt, secret, assoc), unhex(
                "399ffbcd720c47745b9deb391ed0de7d5e0ffe53aef9f8ef7a7918cfa212"
                "53df8cc577affbd5e0c0f8bf6d93c11b2f63973f8fc8f89dccd832fc587e"
                "5d61717be6e88ca33eef5d1e168c028bae632a2a723c6c83f8e755f39171"
                "5eda1c77c8e2fe06fbdd4e56d35262587e7df73cd7"))
        self.assertEqualBin(
            argon2('id', 1024, 5, 16, 123, pwd, salt, secret, assoc), unhex(
                "6636807289cb9b9c032f48dcc31ffed1de4ca6c1b97e1ce768d690486341"
                "2ac84b39d568a81dd01d9ee3ceec6cc23441d95e6abeb4a2024f1f540d56"
                "9b799277c4037ddc7195ba783c9158a901adc7d4a5df8357b34a3869e5d6"
                "aeae2a21201eef5e347de22c922192e8f46274b0c9d33e965155a91e7686"
                "9d530e"))

    def testOpenSSHBcrypt(self):
        # Test case created by making an OpenSSH private key file
        # using their own ssh-keygen, then decrypting it successfully
        # using PuTTYgen and printing the inputs and outputs to
        # openssh_bcrypt in the process. So this output key is known
        # to agree with OpenSSH's own answer.

        self.assertEqualBin(
            openssh_bcrypt('test passphrase',
                           unhex('d0c3b40ace4afeaf8c0f81202ae36718'),
                           16, 48),
            unhex('d78ba86e7273de0e007ab0ba256646823d5c902bc44293ae'
                  '78547e9a7f629be928cc78ff78a75a4feb7aa6f125079c7d'))

    def testRSAVerify(self):
        def blobs(n, e, d, p, q, iqmp):
            pubblob = ssh_string(b"ssh-rsa") + ssh2_mpint(e) + ssh2_mpint(n)
            privblob = (ssh2_mpint(d) + ssh2_mpint(p) +
                        ssh2_mpint(q) + ssh2_mpint(iqmp))
            return pubblob, privblob

        def failure_test(*args):
            pubblob, privblob = blobs(*args)
            key = ssh_key_new_priv('rsa', pubblob, privblob)
            self.assertEqual(key, None)

        def success_test(*args):
            pubblob, privblob = blobs(*args)
            key = ssh_key_new_priv('rsa', pubblob, privblob)
            self.assertNotEqual(key, None)

        # Parameters for a (trivially small) test key.
        n = 0xb5d545a2f6423eabd55ffede53e21628d5d4491541482e10676d9d6f2783b9a5
        e = 0x25
        d = 0x6733db6a546ac99fcc21ba2b28b0c077156e8a705976205a955c6d9cef98f419
        p = 0xe30ebd7348bf10dca72b36f2724dafa7
        q = 0xcd02c87a7f7c08c4e9dc80c9b9bad5d3
        iqmp = 0x60a129b30db9227910efe1608976c513

        # Check the test key makes sense unmodified.
        success_test(n, e, d, p, q, iqmp)

        # Try modifying the values one by one to ensure they are
        # rejected, except iqmp, which sshrsa.c regenerates anyway so
        # it won't matter at all.
        failure_test(n+1, e, d, p, q, iqmp)
        failure_test(n, e+1, d, p, q, iqmp)
        failure_test(n, e, d+1, p, q, iqmp)
        failure_test(n, e, d, p+1, q, iqmp)
        failure_test(n, e, d, p, q+1, iqmp)
        success_test(n, e, d, p, q, iqmp+1)

        # The key should also be accepted with p,q reversed. (Again,
        # iqmp gets regenerated, so it won't matter if that's wrong.)
        success_test(n, e, d, q, p, iqmp)

        # Replace each of p and q with 0, and with 1. These should
        # still fail validation (obviously), but the point is that the
        # validator should also avoid trying to divide by zero in the
        # process.
        failure_test(n, e, d, 0, q, iqmp)
        failure_test(n, e, d, p, 0, iqmp)
        failure_test(n, e, d, 1, q, iqmp)
        failure_test(n, e, d, p, 1, iqmp)

    def testKeyMethods(self):
        # Exercise all the methods of the ssh_key trait on all key
        # types, and ensure that they're consistent with each other.
        # No particular test is done on the rightness of the
        # signatures by any objective standard, only that the output
        # from our signing method can be verified by the corresponding
        # verification method.
        #
        # However, we do include the expected signature text in each
        # case, which checks determinism in the sense of being
        # independent of any random numbers, and also in the sense of
        # tomorrow's change to the code not having accidentally
        # changed the behaviour.

        test_message = b"Message to be signed by crypt.testKeyMethods\n"

        test_keys = [
            ('ed25519', 'AAAAC3NzaC1lZDI1NTE5AAAAIM7jupzef6CD0ps2JYxJp9IlwY49oorOseV5z5JFDFKn', 'AAAAIAf4/WRtypofgdNF2vbZOUFE1h4hvjw4tkGJZyOzI7c3', 255, b'0xf4d6e7f6f4479c23f0764ef43cea1711dbfe02aa2b5a32ff925c7c1fbf0f0db,0x27520c4592cf79e5b1ce8aa23d8ec125d2a7498c25369bd283a07fde9cbae3ce', [(0, 'AAAAC3NzaC1lZDI1NTE5AAAAQN73EqfyA4WneqDhgZ98TlRj9V5Wg8zCrMxTLJN1UtyfAnPUJDtfG/U0vOsP8PrnQxd41DDDnxrAXuqJz8rOagc=')]),
            ('ed448', 'AAAACXNzaC1lZDQ0OAAAADnRI0CQDym5IqUidLNDcSdHe54bYEwqjpjBlab8uKGoe6FRqqejha7+5U/VAHy7BmE23+ju26O9XgA=', 'AAAAObP9klqyiJSJsdFJf+xwZQdkbZGUqXE07K6e5plfRTGjYYkyWJFUNFH4jzIn9xH1TX9z9EGycPaXAA==', 448, b'0x4bf4a2b6586c60d8cdb52c2b45b897f6d2224bc37987489c0d70febb449e8c82964ed5785827be808e44d31dd31e6ff7c99f43e49f419928,0x5ebda3dbeee8df366106bb7c00d54fe5feae85a3a7aa51a17ba8a1b8fca695c1988e2a4c601b9e7b47277143b37422a522b9290f904023d1', [(0, 'AAAACXNzaC1lZDQ0OAAAAHLkSVioGMvLesZp3Tn+Z/sSK0Hl7RHsHP4q9flLzTpZG5h6JDH3VmZBEjTJ6iOLaa0v4FoNt0ng4wAB53WrlQC4h3iAusoGXnPMAKJLmqzplKOCi8HKXk8Xl8fsXbaoyhatv1OZpwJcffmh1x+x+LSgNQA=')]),
            ('p256', 'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHkYQ0sQoq5LbJI1VMWhw3bV43TSYi3WVpqIgKcBKK91TcFFlAMZgceOHQ0xAFYcSczIttLvFu+xkcLXrRd4N7Q=', 'AAAAIQCV/1VqiCsHZm/n+bq7lHEHlyy7KFgZBEbzqYaWtbx48Q==', 256, b'nistp256,0x7918434b10a2ae4b6c923554c5a1c376d5e374d2622dd6569a8880a70128af75,0x4dc14594031981c78e1d0d3100561c49ccc8b6d2ef16efb191c2d7ad177837b4', [(0, 'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAABIAAAAIFrd1bjr4GHfWsM9RNJ+y4Z0eVwpRRv3IvNE2moaA1x3AAAAIFWcwwCE69kS4oybMFEUP4r7qFAY8tSb1o8ItSFcSe2+')]),
            ('p384', 'AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBMYK8PUtfAlJwKaBTIGEuCzH0vqOMa4UbcjrBbTbkGVSUnfo+nuC80NCdj9JJMs1jvfF8GzKLc5z8H3nZyM741/BUFjV7rEHsQFDek4KyWvKkEgKiTlZid19VukNo1q2Hg==', 'AAAAMGsfTmdB4zHdbiQ2euTSdzM6UKEOnrVjMAWwHEYvmG5qUOcBnn62fJDRJy67L+QGdg==', 384, b'nistp384,0xc60af0f52d7c0949c0a6814c8184b82cc7d2fa8e31ae146dc8eb05b4db9065525277e8fa7b82f34342763f4924cb358e,0xf7c5f06cca2dce73f07de767233be35fc15058d5eeb107b101437a4e0ac96bca90480a89395989dd7d56e90da35ab61e', [(0, 'AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAABoAAAAMFqCJ+gBP4GGc7yCy9F5e4EjkDlvYBYsYWMYFg3Md/ml7Md8pIrN7I0+8bFb99rZjQAAADAsM2kI+QOcgK+oVDaP0qkLRRbWDO1dSU5I2YfETyHVLYFNdRmgdWo6002XTO9jAsk=')]),
            ('p521', 'AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFrGthlKM152vu2Ghk+R7iO9/M6e+hTehNZ6+FBwof4HPkPB2/HHXj5+w5ynWyUrWiX5TI2riuJEIrJErcRH5LglADnJDX2w4yrKZ+wDHSz9lwh9p2F+B5R952es6gX3RJRkGA+qhKpKup8gKx78RMbleX8wgRtIu+4YMUnKb1edREiRg==', 'AAAAQgFh7VNJFUljWhhyAEiL0z+UPs/QggcMTd3Vv2aKDeBdCRl5di8r+BMm39L7bRzxRMEtW5NSKlDtE8MFEGdIE9khsw==', 521, b'nistp521,0x16b1ad86528cd79dafbb61a193e47b88ef7f33a7be8537a1359ebe141c287f81cf90f076fc71d78f9fb0e729d6c94ad6897e53236ae2b89108ac912b7111f92e094,0xe72435f6c38cab299fb00c74b3f65c21f69d85f81e51f79d9eb3a817dd125190603eaa12a92aea7c80ac7bf1131b95e5fcc2046d22efb860c52729bd5e75112246', [(0, 'AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAACLAAAAQVBkbaCKivgvc+68CULCdPayjzRUYZdj1G2pLyiPWTdmJKVKF/W1oDAtjMZlP53tqCpGxDdrLoJH2A39k6g5MgNjAAAAQgGrNcesPBw/HMopBQ1JqOG1cSlAzjiFT34FvM68ZhdIjbQ0eHFuYs97RekQ8dpxmkuM88e63ATbZy4yDX06pKgmuQ==')]),
            ('dsa', 'AAAAB3NzaC1kc3MAAABhAJyWZzjVddGdyc5JPu/WPrC07vKRAmlqO6TUi49ah96iRcM7/D1aRMVAdYBepQ2mf1fsQTmvoC9KgQa79nN3kHhz0voQBKOuKI1ZAodfVOgpP4xmcXgjaA73Vjz22n4newAAABUA6l7/vIveaiA33YYv+SKcKLQaA8cAAABgbErc8QLw/WDz7mhVRZrU+9x3Tfs68j3eW+B/d7Rz1ZCqMYDk7r/F8dlBdQlYhpQvhuSBgzoFa0+qPvSSxPmutgb94wNqhHlVIUb9ZOJNloNr2lXiPP//Wu51TxXAEvAAAAAAYQCcQ9mufXtZa5RyfwT4NuLivdsidP4HRoLXdlnppfFAbNdbhxE0Us8WZt+a/443bwKnYxgif8dgxv5UROnWTngWu0jbJHpaDcTc9lRyTeSUiZZK312s/Sl7qDk3/Du7RUI=', 'AAAAFGx3ft7G8AQzFsjhle7PWardUXh3', 768, b'0x9c966738d575d19dc9ce493eefd63eb0b4eef29102696a3ba4d48b8f5a87dea245c33bfc3d5a44c54075805ea50da67f57ec4139afa02f4a8106bbf67377907873d2fa1004a3ae288d5902875f54e8293f8c66717823680ef7563cf6da7e277b,0xea5effbc8bde6a2037dd862ff9229c28b41a03c7,0x6c4adcf102f0fd60f3ee6855459ad4fbdc774dfb3af23dde5be07f77b473d590aa3180e4eebfc5f1d94175095886942f86e481833a056b4faa3ef492c4f9aeb606fde3036a8479552146fd64e24d96836bda55e23cffff5aee754f15c012f000,0x9c43d9ae7d7b596b94727f04f836e2e2bddb2274fe074682d77659e9a5f1406cd75b87113452cf1666df9aff8e376f02a76318227fc760c6fe5444e9d64e7816bb48db247a5a0dc4dcf654724de49489964adf5dacfd297ba83937fc3bbb4542', [(0, 'AAAAB3NzaC1kc3MAAAAoyCVHLG2QqdMx7NiCWaThx6tDA5mf7UGl+8By0IzmSldBujsGKNs20g==')]),
            ('rsa', 'AAAAB3NzaC1yc2EAAAABJQAAAGEA2ChX9+mQD/NULFkBrxLDI8d1PHgrInC2u11U4Grqu4oVzKvnFROo6DZeCu6sKhFJE5CnIL7evAthQ9hkXVHDhQ7xGVauzqyHGdIU4/pHRScAYWBv/PZOlNMrSoP/PP91', 'AAAAYCMNdgyGvWpez2EjMLSbQj0nQ3GW8jzvru3zdYwtA3hblNUU9QpWNxDmOMOApkwCzUgsdIPsBxctIeWT2h+v8sVOH+d66LCaNmNR0lp+dQ+iXM67hcGNuxJwRdMupD9ZbQAAADEA7XMrMAb4WuHaFafoTfGrf6Jhdy9Ozjqi1fStuld7Nj9JkoZluiL2dCwIrxqOjwU5AAAAMQDpC1gYiGVSPeDRILr2oxREtXWOsW+/ZZTfZNX7lvoufnp+qvwZPqvZnXQFHyZ8qB0AAAAwQE0wx8TPgcvRVEVv8Wt+o1NFlkJZayWD5hqpe/8AqUMZbqfg/aiso5mvecDLFgfV', 768, b'0x25,0xd82857f7e9900ff3542c5901af12c323c7753c782b2270b6bb5d54e06aeabb8a15ccabe71513a8e8365e0aeeac2a11491390a720bedebc0b6143d8645d51c3850ef11956aeceac8719d214e3fa4745270061606ffcf64e94d32b4a83ff3cff75', [(0, 'AAAAB3NzaC1yc2EAAABgrLSC4635RCsH1b3en58NqLsrH7PKRZyb3YmRasOyr8xIZMSlKZyxNg+kkn9OgBzbH9vChafzarfHyVwtJE2IMt3uwxTIWjwgwH19tc16k8YmNfDzujmB6OFOArmzKJgJ'), (2, 'AAAADHJzYS1zaGEyLTI1NgAAAGAJszr04BZlVBEdRLGOv1rTJwPiid/0I6/MycSH+noahvUH2wjrRhqDuv51F4nKYF5J9vBsEotTSrSF/cnLsliCdvVkEfmvhdcn/jx2LWF2OfjqETiYSc69Dde9UFmAPds='), (4, 'AAAADHJzYS1zaGEyLTUxMgAAAGBxfZ2m+WjvZ5YV5RFm0+w84CgHQ95EPndoAha0PCMc93AUHBmoHnezsJvEGuLovUm35w/0POmUNHI7HzM9PECwXrV0rO6N/HL/oFxJuDYmeqCpjMVmN8QXka+yxs2GEtA=')]),
        ]

        for alg, pubb64, privb64, bits, cachestr, siglist in test_keys:
            # Decode the blobs in the above test data.
            pubblob = b64(pubb64)
            privblob = b64(privb64)

            # Check the method that examines a public blob directly
            # and returns an integer showing the key size.
            self.assertEqual(ssh_key_public_bits(alg, pubblob), bits)

            # Make a public-only and a full ssh_key object.
            pubkey = ssh_key_new_pub(alg, pubblob)
            privkey = ssh_key_new_priv(alg, pubblob, privblob)

            # Test that they re-export the public and private key
            # blobs unchanged.
            self.assertEqual(ssh_key_public_blob(pubkey), pubblob)
            self.assertEqual(ssh_key_public_blob(privkey), pubblob)
            self.assertEqual(ssh_key_private_blob(privkey), privblob)

            # Round-trip through the OpenSSH wire encoding used by the
            # agent protocol (and the newer OpenSSH key file format),
            # and check the result still exports all the same blobs.
            osshblob = ssh_key_openssh_blob(privkey)
            privkey2 = ssh_key_new_priv_openssh(alg, osshblob)
            self.assertEqual(ssh_key_public_blob(privkey2), pubblob)
            self.assertEqual(ssh_key_private_blob(privkey2), privblob)
            self.assertEqual(ssh_key_openssh_blob(privkey2), osshblob)

            # Test that the string description used in the host key
            # cache is as expected.
            for key in [pubkey, privkey, privkey2]:
                self.assertEqual(ssh_key_cache_str(key), cachestr)

            # Now test signatures, separately for each provided flags
            # value.
            for flags, sigb64 in siglist:
                # Decode the signature blob from the test data.
                sigblob = b64(sigb64)

                # Sign our test message, and check it produces exactly
                # the expected signature blob.
                #
                # We do this with both the original private key and
                # the one we round-tripped through OpenSSH wire
                # format, just in case that round trip made some kind
                # of a mess that didn't show up in the re-extraction
                # of the blobs.
                for key in [privkey, privkey2]:
                    self.assertEqual(ssh_key_sign(
                        key, test_message, flags), sigblob)

                if flags != 0:
                    # Currently we only support _generating_
                    # signatures with flags != 0, not verifying them.
                    continue

                # Check the signature verifies successfully, with all
                # three of the key objects we have.
                for key in [pubkey, privkey, privkey2]:
                    self.assertTrue(ssh_key_verify(key, sigblob, test_message))

                # A crude check that at least _something_ doesn't
                # verify successfully: flip a bit of the signature
                # and expect it to fail.
                #
                # We do this twice, at the 1/3 and 2/3 points along
                # the signature's length, so that in the case of
                # signatures in two parts (DSA-like) we try perturbing
                # both parts. Other than that, we don't do much to
                # make this a rigorous cryptographic test.
                for n, d in [(1,3),(2,3)]:
                    sigbytes = list(sigblob)
                    bit = 8 * len(sigbytes) * n // d
                    sigbytes[bit // 8] ^= 1 << (bit % 8)
                    badsig = bytes(sigbytes)
                    for key in [pubkey, privkey, privkey2]:
                        self.assertFalse(ssh_key_verify(
                            key, badsig, test_message))

    def testShortRSASignatures(self):
        key = ssh_key_new_priv('rsa', b64("""
AAAAB3NzaC1yc2EAAAADAQABAAABAQDeoTvwEDg46K7vYrQFFwbo2sBPahNoiw7i
RMbpwuOIH8sAOFAWzDvIZpDODGkobwc2hM8FRlZUg3lTgDaqVuMJOupG0xzOqehu
Fw3kXrm6ScWxaUXs+b5o88sqXBBYs91KmsWqYKTUUwDBuDHdo8Neq8h8SJqspCo4
qctIoLoTrXYMqonfHXZp4bIn5WPN6jNL9pLi7Y+sl8aLe4w73aZzxMphecQfMMVJ
ezmv9zgA7gKw5ErorIGKCF44YRbvNisZA5j2DyLLsd/ztw2ikIEnx9Ng33+tGEBC
zq2RYb4ZtuT9dHXcNiHx3CqLLlFrjl13hQamjwoVy4ydDIdQZjYz
"""), b64("""
AAABADhDwXUrdDoVvFhttpduuWVSG7Y2Vc9fDZTr0uWzRnPZrSFSGhOY7Cb6nPAm
PNFmNgl2SSfJHfpf++K5jZdBPEHR7PGXWzlzwXVJSE6GDiRhjqAGvhBlEdVOf/Ml
r0/rrSq0sO4dXKr4i0FqPtgIElEz0whuBQFKwAzwBJtHW5+rBzGLvoHh560UN4IK
SU3jv/nDMvPohEBfOA0puqYAfZM8PmU/kbgERPLyPp/dfnGBC4LlOnAcak+2RNu6
yQ5v0NKksyYidCI76Ztf3B9asNNN4AbTg8JbzABwjtxR+0bDOOi0RwAJC2Wn2FOy
WiJsQWjz/fMnJW8WVg3DR/va/4EAAACBAP8rwn1vy4Y/S1EixR1XZM9F1OvJQwzN
EKhD1Qbr1YlLX3oZRnulJg/j0HupGnKCRh8DulNbrmXlMFdeZHDVFw87/o73DTCQ
g2qnRNUwJdBkePrA563vVx6OXe5TSF3+3SRNMesAdN8ExvGeOFP10z0FZhS3Zuco
y4WrxQBXVetBAAAAgQDfWmh5CRJEBCJbLHMdZK8QAw2QbKiD0VTw7PkDWJuSbYDB
AvEhoFuXUO/yMIfCCFjUuzO+3iumk8F/lFTkJ620Aah5tzRcKCtyW4YuoQUYMgpW
5/hGIL4M4bvUDGUGI3+SOn8qfAzCCsFD0FdR6ms0pMubaJQmeiI2wyM9ehOIcwAA
AIEAmKEX1YZHNtx/D/SaTsl6z+KwmOluqjzyjrwL16QLpIR1/F7lAjSnMGz3yORp
+314D3yZzKutpalwwsS4+z7838pilVaV7iWqF4TMDKYZ/6/baRXpwxrwFqvWXwQ3
cLerc7bpA/IeVovoTirt0RNxdMPIVv3XsXE7pqatJBwOcQE=
"""))

        def decode(data):
            pos = 0
            alg, data = ssh_decode_string(data, True)
            sig, data = ssh_decode_string(data, True)
            self.assertEqual(data, b'')
            return alg, sig

        # An RSA signature over each hash which comes out a byte short
        # with this key. Found in the obvious manner, by signing
        # "message0", "message1", ... until one was short.
        #
        # We expect the ssh-rsa signature to be stored short, and the
        # other two to be padded with a zero byte.
        blob = ssh_key_sign(key, "message79", 0)
        alg, sig = decode(blob)
        self.assertEqual(alg, b"ssh-rsa")
        self.assertEqual(len(sig), 255) # one byte short
        self.assertNotEqual(sig[0], 0)

        blob = ssh_key_sign(key, "message208", 2)
        alg, sig = decode(blob)
        self.assertEqual(alg, b"rsa-sha2-256")
        self.assertEqual(len(sig), 256) # full-length
        self.assertEqual(sig[0], 0) # and has a leading zero byte

        blob = ssh_key_sign(key, "message461", 4)
        alg, sig = decode(blob)
        self.assertEqual(alg, b"rsa-sha2-512")
        self.assertEqual(len(sig), 256) # full-length
        self.assertEqual(sig[0], 0) # and has a leading zero byte

    def testPPKLoadSave(self):
        # Stability test of PPK load/save functions.
        input_clear_key = b"""\
PuTTY-User-Key-File-3: ssh-ed25519
Encryption: none
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
AAAAIGvvIpl8jyqn8Xufkw6v3FnEGtXF3KWw55AP3/AGEBpY
Private-MAC: 816c84093fc4877e8411b8e5139c5ce35d8387a2630ff087214911d67417a54d
"""
        input_encrypted_key = b"""\
PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 13
Argon2-Parallelism: 1
Argon2-Salt: 37c3911bfefc8c1d11ec579627d2b3d9
Private-Lines: 1
amviz4sVUBN64jLO3gt4HGXJosUArghc4Soi7aVVLb2Tir5Baj0OQClorycuaPRd
Private-MAC: 6f5e588e475e55434106ec2c3569695b03f423228b44993a9e97d52ffe7be5a8
"""
        algorithm = b'ssh-ed25519'
        comment = b'ed25519-key-20200105'
        pp = b'test-passphrase'
        public_blob = unhex(
            '0000000b7373682d65643235353139000000207242b33387688f57ff218bb639'
            'f6d9fd213ba54f3100d5b5cb64ca6e85247d56')

        self.assertEqual(ppk_encrypted_s(input_clear_key), (False, comment))
        self.assertEqual(ppk_encrypted_s(input_encrypted_key), (True, comment))
        self.assertEqual(ppk_encrypted_s("not a key file"), (False, None))

        self.assertEqual(ppk_loadpub_s(input_clear_key),
                         (True, algorithm, public_blob, comment, None))
        self.assertEqual(ppk_loadpub_s(input_encrypted_key),
                         (True, algorithm, public_blob, comment, None))
        self.assertEqual(ppk_loadpub_s("not a key file"),
                         (False, None, b'', None,
                          b'not a public key or a PuTTY SSH-2 private key'))

        k1, c, e = ppk_load_s(input_clear_key, None)
        self.assertEqual((c, e), (comment, None))
        k2, c, e = ppk_load_s(input_encrypted_key, pp)
        self.assertEqual((c, e), (comment, None))
        privblob = ssh_key_private_blob(k1)
        self.assertEqual(ssh_key_private_blob(k2), privblob)

        salt = unhex('37c3911bfefc8c1d11ec579627d2b3d9')
        with queued_specific_random_data(salt):
            self.assertEqual(ppk_save_sb(k1, comment, None,
                                         3, 'id', 8192, 13, 1),
                             input_clear_key)
        with queued_specific_random_data(salt):
            self.assertEqual(ppk_save_sb(k2, comment, None,
                                         3, 'id', 8192, 13, 1),
                             input_clear_key)

        with queued_specific_random_data(salt):
            self.assertEqual(ppk_save_sb(k1, comment, pp,
                                         3, 'id', 8192, 13, 1),
                             input_encrypted_key)
        with queued_specific_random_data(salt):
            self.assertEqual(ppk_save_sb(k2, comment, pp,
                                         3, 'id', 8192, 13, 1),
                             input_encrypted_key)

        # And check we can still handle v2 key files.
        v2_clear_key = b"""\
PuTTY-User-Key-File-2: ssh-ed25519
Encryption: none
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
AAAAIGvvIpl8jyqn8Xufkw6v3FnEGtXF3KWw55AP3/AGEBpY
Private-MAC: 2a629acfcfbe28488a1ba9b6948c36406bc28422
"""
        v2_encrypted_key = b"""\
PuTTY-User-Key-File-2: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
4/jKlTgC652oa9HLVGrMjHZw7tj0sKRuZaJPOuLhGTvb25Jzpcqpbi+Uf+y+uo+Z
Private-MAC: 5b1f6f4cc43eb0060d2c3e181bc0129343adba2b
"""

        self.assertEqual(ppk_encrypted_s(v2_clear_key), (False, comment))
        self.assertEqual(ppk_encrypted_s(v2_encrypted_key), (True, comment))
        self.assertEqual(ppk_encrypted_s("not a key file"), (False, None))

        self.assertEqual(ppk_loadpub_s(v2_clear_key),
                         (True, algorithm, public_blob, comment, None))
        self.assertEqual(ppk_loadpub_s(v2_encrypted_key),
                         (True, algorithm, public_blob, comment, None))
        self.assertEqual(ppk_loadpub_s("not a key file"),
                         (False, None, b'', None,
                          b'not a public key or a PuTTY SSH-2 private key'))

        k1, c, e = ppk_load_s(v2_clear_key, None)
        self.assertEqual((c, e), (comment, None))
        k2, c, e = ppk_load_s(v2_encrypted_key, pp)
        self.assertEqual((c, e), (comment, None))
        self.assertEqual(ssh_key_private_blob(k1), privblob)
        self.assertEqual(ssh_key_private_blob(k2), privblob)

        self.assertEqual(ppk_save_sb(k2, comment, None,
                                     2, 'id', 8192, 13, 1),
                         v2_clear_key)
        self.assertEqual(ppk_save_sb(k1, comment, pp,
                                     2, 'id', 8192, 13, 1),
                         v2_encrypted_key)

    def testRSA1LoadSave(self):
        # Stability test of SSH-1 RSA key-file load/save functions.
        input_clear_key = unhex(
            "5353482050524956415445204B45592046494C4520464F524D415420312E310A"
            "000000000000000002000200BB115A85B741E84E3D940E690DF96A0CBFDC07CA"
            "70E51DA8234D211DE77341CEF40C214CAA5DCF68BE2127447FD6C84CCB17D057"
            "A74F2365B9D84A78906AEB51000625000000107273612D6B65792D3230323030"
            "313036208E208E0200929EE615C6FC4E4B29585E52570F984F2E97B3144AA5BD"
            "4C6EB2130999BB339305A21FFFA79442462A8397AF8CAC395A3A3827DE10457A"
            "1F1B277ABFB8C069C100FF55B1CAD69B3BD9E42456CF28B1A4B98130AFCE08B2"
            "8BCFFF5FFFED76C5D51E9F0100C5DE76889C62B1090A770AE68F087A19AB5126"
            "E60DF87710093A2AD57B3380FB0100F2068AC47ECB33BF8F13DF402BABF35EE7"
            "26BD32F7564E51502DF5C8F4888B2300000000")
        input_encrypted_key = unhex(
            "5353482050524956415445204b45592046494c4520464f524d415420312e310a"
            "000300000000000002000200bb115a85b741e84e3d940e690df96a0cbfdc07ca"
            "70e51da8234d211de77341cef40c214caa5dcf68be2127447fd6c84ccb17d057"
            "a74f2365b9d84a78906aeb51000625000000107273612d6b65792d3230323030"
            "3130363377f926e811a5f044c52714801ecdcf9dd572ee0a193c4f67e87ab2ce"
            "4569d0c5776fd6028909ed8b6d663bef15d207d3ef6307e7e21dbec56e8d8b4e"
            "894ded34df891bb29bae6b2b74805ac80f7304926abf01ae314dd69c64240761"
            "34f15d50c99f7573252993530ec9c4d5016dd1f5191730cda31a5d95d362628b"
            "2a26f4bb21840d01c8360e4a6ce216c4686d25b8699d45cf361663bb185e2c5e"
            "652012a1e0f9d6d19afbb28506f7775bfd8129")

        comment = b'rsa-key-20200106'
        pp = b'test-passphrase'
        public_blob = unhex(
            "000002000006250200bb115a85b741e84e3d940e690df96a0cbfdc07ca70e51d"
            "a8234d211de77341cef40c214caa5dcf68be2127447fd6c84ccb17d057a74f23"
            "65b9d84a78906aeb51")

        self.assertEqual(rsa1_encrypted_s(input_clear_key), (False, comment))
        self.assertEqual(rsa1_encrypted_s(input_encrypted_key),
                         (True, comment))
        self.assertEqual(rsa1_encrypted_s("not a key file"), (False, None))

        self.assertEqual(rsa1_loadpub_s(input_clear_key),
                         (1, public_blob, comment, None))
        self.assertEqual(rsa1_loadpub_s(input_encrypted_key),
                         (1, public_blob, comment, None))

        k1 = rsa_new()
        status, c, e = rsa1_load_s(input_clear_key, k1, None)
        self.assertEqual((status, c, e), (1, comment, None))
        k2 = rsa_new()
        status, c, e = rsa1_load_s(input_clear_key, k2, None)
        self.assertEqual((status, c, e), (1, comment, None))

        with queued_specific_random_data(unhex("208e")):
            self.assertEqual(rsa1_save_sb(k1, comment, None), input_clear_key)
        with queued_specific_random_data(unhex("208e")):
            self.assertEqual(rsa1_save_sb(k2, comment, None), input_clear_key)

        with queued_specific_random_data(unhex("99f3")):
            self.assertEqual(rsa1_save_sb(k1, comment, pp),
                             input_encrypted_key)
        with queued_specific_random_data(unhex("99f3")):
            self.assertEqual(rsa1_save_sb(k2, comment, pp),
                             input_encrypted_key)

    def testRFC4716(self):
        key = """\
---- BEGIN SSH2 PUBLIC KEY ----
Comment: "rsa-key-20240810"
AAAAB3NzaC1yc2EAAAADAQABAAABAQCKdLtvsewMpsbWQCNs8VOWKlh6eQT0gzbc
IoDLFPk5uVS1HjAEEjIZaXAB86PHTeJhkwEMlMXZ8mUZwAcZkuqKVCSib/VkuMEv
wXa4cOf70XMBUtUgRJ5bJRMsA8PNkZN/OQHyyBLgTXGoFPWq73A3fxPZIe8BSAN+
mPuILX1GHUKbBzT56xRNwB5nHkg0MStEotkIzg3xRNIXB9qyP6ILO4Qax2n7+XJS
lmzr0KDJq5ZNSEZV4IprvAYBeEtvdBfLrRM4kifpVDE7ZrVXtKOIGDsxdEEBeqqy
LzN/Ly+uECsga2hoc+P/ZHMULMZkCfrOyWdeXz7BR/acLZJoT579
---- END SSH2 PUBLIC KEY ----
"""

        comment = b"rsa-key-20240810"
        public_blob = b64("""
AAAAB3NzaC1yc2EAAAADAQABAAABAQCKdLtvsewMpsbWQCNs8VOWKlh6eQT0gzbc
IoDLFPk5uVS1HjAEEjIZaXAB86PHTeJhkwEMlMXZ8mUZwAcZkuqKVCSib/VkuMEv
wXa4cOf70XMBUtUgRJ5bJRMsA8PNkZN/OQHyyBLgTXGoFPWq73A3fxPZIe8BSAN+
mPuILX1GHUKbBzT56xRNwB5nHkg0MStEotkIzg3xRNIXB9qyP6ILO4Qax2n7+XJS
lmzr0KDJq5ZNSEZV4IprvAYBeEtvdBfLrRM4kifpVDE7ZrVXtKOIGDsxdEEBeqqy
LzN/Ly+uECsga2hoc+P/ZHMULMZkCfrOyWdeXz7BR/acLZJoT579
""")

        self.assertEqual(ppk_loadpub_s(key),
                         (True, b'ssh-rsa', public_blob, comment, None))

        self.assertEqual(ppk_loadpub_s(key[:len(key)//2]),
                         (False, None, b'', None,
                          b"invalid end line in SSH-2 public key file"))

    def testOpenSSHCert(self):
        def per_base_keytype_tests(alg, run_validation_tests=False,
                                   run_ca_rsa_tests=False, ca_signflags=None):
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = ca_key,
                    certtype = CertType.user,
                    keyid = b'id',
                    serial = 111,
                    principals = [b'username'],
                    valid_after = 1000,
                    valid_before = 2000), ca_key, signflags=ca_signflags)

            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                             base_key.private_blob())

            # Check the simple certificate methods
            self.assertEqual(certified_key.cert_id_string(), b'id')
            self.assertEqual(certified_key.ca_public_blob(),
                             ca_key.public_blob())
            recovered_base_key = certified_key.base_key()
            self.assertEqual(recovered_base_key.public_blob(),
                             base_key.public_blob())
            self.assertEqual(recovered_base_key.private_blob(),
                             base_key.private_blob())

            # Check that an ordinary key also supports base_key()
            redundant_base_key = base_key.base_key()
            self.assertEqual(redundant_base_key.public_blob(),
                             base_key.public_blob())
            self.assertEqual(redundant_base_key.private_blob(),
                             base_key.private_blob())

            # Test signing and verifying using the certified key type
            test_string = b'hello, world'
            base_sig = base_key.sign(test_string, 0)
            certified_sig = certified_key.sign(test_string, 0)
            self.assertEqual(base_sig, certified_sig)
            self.assertEqual(certified_key.verify(base_sig, test_string), True)

            # Check a successful certificate verification
            result, err = certified_key.check_cert(
                False, b'username', 1000, '')
            self.assertEqual(result, True)

            # If the key type is RSA, check that the validator rejects
            # wrong kinds of CA signature
            if run_ca_rsa_tests:
                forbid_all = ",".join(["permit_rsa_sha1=false",
                                       "permit_rsa_sha256=false,"
                                       "permit_rsa_sha512=false"])
                result, err = certified_key.check_cert(
                    False, b'username', 1000, forbid_all)
                self.assertEqual(result, False)

                algname = ("rsa-sha2-512" if ca_signflags == 4 else
                           "rsa-sha2-256" if ca_signflags == 2 else
                           "ssh-rsa")
                self.assertEqual(err, (
                    "Certificate signature uses '{}' signature type "
                    "(forbidden by user configuration)".format(algname)
                    .encode("ASCII")))

                permitflag = ("permit_rsa_sha512" if ca_signflags == 4 else
                              "permit_rsa_sha256" if ca_signflags == 2 else
                              "permit_rsa_sha1")
                result, err = certified_key.check_cert(
                    False, b'username', 1000, "{},{}=true".format(
                        forbid_all, permitflag))
                self.assertEqual(result, True)

            # That's the end of the tests we need to repeat for all
            # the key types. Now we move on to detailed tests of the
            # validation, which are independent of key type, so we
            # only need to test this part once.
            if not run_validation_tests:
                return

            # Check cert verification at the other end of the valid
            # time range
            result, err = certified_key.check_cert(
                False, b'username', 1999, '')
            self.assertEqual(result, True)

            # Oops, wrong certificate type
            result, err = certified_key.check_cert(
                True, b'username', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate type is user; expected host')

            # Oops, wrong username
            result, err = certified_key.check_cert(
                False, b'someoneelse', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate\'s username list ["username"] '
                             b'does not contain expected username "someoneelse"')

            # Oops, time is wrong. (But we can't check the full error
            # message including the translated start/end times, because
            # those vary with LC_TIME.)
            result, err = certified_key.check_cert(
                False, b'someoneelse', 999, '')
            self.assertEqual(result, False)
            self.assertEqual(err[:30], b'Certificate is not valid until')
            result, err = certified_key.check_cert(
                False, b'someoneelse', 2000, '')
            self.assertEqual(result, False)
            self.assertEqual(err[:22], b'Certificate expired at')

            # Modify the certificate so that the signature doesn't validate
            username_position = cert_pub.index(b'username')
            bytelist = list(cert_pub)
            bytelist[username_position] ^= 1
            miscertified_key = ssh_key_new_priv(alg + '-cert', bytes(bytelist),
                                                base_key.private_blob())
            result, err = miscertified_key.check_cert(
                False, b'username', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b"Certificate's signature is invalid")

            # Make a certificate containing a critical option, to test we
            # reject it
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = ca_key,
                    certtype = CertType.user,
                    keyid = b'id',
                    serial = 112,
                    principals = [b'username'],
                    critical_options = {b'unknown-option': b'yikes!'}), ca_key)
            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                               base_key.private_blob())
            result, err = certified_key.check_cert(
                False, b'username', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate specifies an unsupported '
                             b'critical option "unknown-option"')

            # Make a certificate containing a non-critical extension, to
            # test we _accept_ it
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = ca_key,
                    certtype = CertType.user,
                    keyid = b'id',
                    serial = 113,
                    principals = [b'username'],
                    extensions = {b'unknown-ext': b'whatever, dude'}), ca_key)
            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                               base_key.private_blob())
            result, err = certified_key.check_cert(
                False, b'username', 1000, '')
            self.assertEqual(result, True)

            # Make a certificate on the CA key, and re-sign the main
            # key using that, to ensure that two-level certs are rejected
            ca_self_certificate = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = ca_key.public_blob(),
                    ca_key = ca_key,
                    certtype = CertType.user,
                    keyid = b'id',
                    serial = 111,
                    principals = [b"doesn't matter"],
                    valid_after = 1000,
                    valid_before = 2000), ca_key, signflags=ca_signflags)
            self_signed_ca_key = ssh_key_new_pub(
                alg + '-cert', ca_self_certificate)
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = self_signed_ca_key,
                    certtype = CertType.user,
                    keyid = b'id',
                    serial = 111,
                    principals = [b'username'],
                    valid_after = 1000,
                    valid_before = 2000), ca_key, signflags=ca_signflags)
            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                             base_key.private_blob())
            result, err = certified_key.check_cert(
                False, b'username', 1500, '')
            self.assertEqual(result, False)
            self.assertEqual(
                err, b'Certificate is signed with a certified key '
                b'(forbidden by OpenSSH certificate specification)')

            # Now try a host certificate. We don't need to do _all_ the
            # checks over again, but at least make sure that setting
            # CertType.host leads to the certificate validating with
            # host=True and not with host=False.
            #
            # Also, in this test, give two hostnames.
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = ca_key,
                    certtype = CertType.host,
                    keyid = b'id',
                    serial = 114,
                    principals = [b'hostname.example.com',
                                  b'hostname2.example.com'],
                    valid_after = 1000,
                    valid_before = 2000), ca_key)

            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                             base_key.private_blob())

            # Check certificate type
            result, err = certified_key.check_cert(
                True, b'hostname.example.com', 1000, '')
            self.assertEqual(result, True)
            result, err = certified_key.check_cert(
                False, b'hostname.example.com', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate type is host; expected user')

            # Check the second hostname and an unknown one
            result, err = certified_key.check_cert(
                True, b'hostname2.example.com', 1000, '')
            self.assertEqual(result, True)
            result, err = certified_key.check_cert(
                True, b'hostname3.example.com', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate\'s hostname list ['
                             b'"hostname.example.com", "hostname2.example.com"] '
                             b'does not contain expected hostname '
                             b'"hostname3.example.com"')

            # And just for luck, try a totally unknown certificate type,
            # making sure that it's rejected in both modes and gives the
            # right error message
            cert_pub = sign_cert_via_testcrypt(
                make_signature_preimage(
                    key_to_certify = base_key.public_blob(),
                    ca_key = ca_key,
                    certtype = 12345,
                    keyid = b'id',
                    serial = 114,
                    principals = [b'username', b'hostname.example.com'],
                    valid_after = 1000,
                    valid_before = 2000), ca_key)
            certified_key = ssh_key_new_priv(alg + '-cert', cert_pub,
                                             base_key.private_blob())
            result, err = certified_key.check_cert(
                False, b'username', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate type is unknown value 12345; '
                             b'expected user')
            result, err = certified_key.check_cert(
                True, b'hostname.example.com', 1000, '')
            self.assertEqual(result, False)
            self.assertEqual(err, b'Certificate type is unknown value 12345; '
                             b'expected host')

        ca_key = ssh_key_new_priv('ed25519', b64('AAAAC3NzaC1lZDI1NTE5AAAAIMUJEFAmSV/qtoxSmVOHUgTMKYjqkDy8fTfsfCKV+sN7'), b64('AAAAIK4STyaf63xHidqhvUop9/OKiYqSh/YEWLCp1lL5Vs4u'))

        base_key = ssh_key_new_priv('ed25519', b64('AAAAC3NzaC1lZDI1NTE5AAAAIMt0/CMBL+64GQ/r/JyGxo6oHs86i9bOHhMJYbDbxEJf'), b64('AAAAIB38jy02ZWYb4EXrJG9RIljEhqidrG5DdhZvMvoeOTZs'))
        per_base_keytype_tests('ed25519', run_validation_tests=True)

        base_key = ssh_key_new_priv('p256', b64('AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGc8VXplXScdWckJgAw6Hag5PP7g0JEVdLY5lP2ujvVxU5GwwquYLbX3yyj1zY5h2n9GoXrnRxzR5+5g8wsNjTA='), b64('AAAAICVRicPD5MyOHfKdnC/8IP84t+nQ4bqmMUyX7NHyCKjS'))
        per_base_keytype_tests('p256')

        base_key = ssh_key_new_priv('p384', b64('AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLITujAbKwHDEzVDFqWtA+CleAhN/Y+53mHbEoTpU0aof9L+2lHeUshXdxHDLxY69wO5+WfqWJCwSY58PuXIZzIisQkvIKq6LhpzK6C5JpWJ8Kbv7su+qZPf5sYoxx0xZg=='), b64('AAAAMHyQTQYcIA/bR4ZvWS86ohb5Lu0MhzjD8bUb3q8jnROOe3BrE9I8oJcx+l1lddPouA=='))
        per_base_keytype_tests('p384')

        base_key = ssh_key_new_priv('p521', b64('AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBADButwMRGdLkFhWcSDsLhRhgyrLQq1/A0M8x4GgEmesh4iydo4tGKZR14GhHvx150IWTE1Tre4wyH+1FsTfAlpUBgBDQjsZE0D3u3SLp4qjjhzyrJGhEUDd9J6lsr6JrXbTefz5+LkM9m5l86y9PoAgT+F25OiTYlfvR5qx/pzIPoCnpA=='), b64('AAAAQgFV8xBXC7XZNxdW1oWg6yCZjys2AX4beZVehE9A2R/4m11dHnfqoE1FzbRxj9xqwKvHZRhMOJ//DYuhtcG6+6yHsA=='))
        per_base_keytype_tests('p521')

        base_key = ssh_key_new_priv('dsa', b64('AAAAB3NzaC1kc3MAAABCAXgDrF9Fw/Ty+QcoljAGjGL/Ph5+NBQqUYADm4wxF+aazjQXLuZ0VW9OdYBisgDZlYDj/w7y9NxCBgax2BSkhDNxAAAAFQC/YwnFzcom6cRRHPXtOUDLi2I29QAAAEIAqGOUYpfFPwzhgAmYXwWKdK8ouSUplNE29FOpv6NYjyf7k+tLSWF3b8oZdtw6XP8lr4vcKXC9Ik0YpKYKM7iKfb8AAABCAUDCcojlDLQmLHg8HhFCtT/CpayNh4OfmSrP8XOwJnFD/eBaSGuPB5EvGd+m6gr+Pc0RSAlWP1aIzUbYkQ33Yk58'), b64('AAAAFQChVuOTNrCwLSJygxlRQhDwHozwSg=='))
        per_base_keytype_tests('dsa')

        base_key = ssh_key_new_priv('rsa', b64('AAAAB3NzaC1yc2EAAAADAQABAAAAgQDXLnqGPQLL9byoHFQWPiF5Uzcd0KedMRRJmuwyCAWprlh8EN43mL2F7q27Uv54m/ztqW4DsVtiCN6cDYvB9QPNYFR5npwsEAJ06Ro4s9ZpFsZVOvitqeoYIs+jkS8vq5V8X4hwLlJ8vXYPD6rHJhOz6HFpImHmVu40Mu5lq+MCQQ=='), b64('AAAAgH5dBwrJzVilKHK4oBCnz9SFr7pMjAHdjoJi/g2rdFfe0IubBEQ16CY8sb1t0Y5WXEPc2YRFpNp/RurxcX8nOWFPzgNJXEtkKpKO9Juqu5hL4xcf8QKC2aJFk3EXrn/M6dXEdjqN4UhsT6iFTsHKU4b8T6VTtgKzwkOdic/YotaBAAAAQQD6liDTlzTKzLhbypI6l+y2BGA3Kkzz71Y2o7XH/6bZ6HJOFgHuJeL3eNQptzd8Q+ctfvR0fa2PItYydDOlVUeZAAAAQQDb1IsO1/fkflDZhPQT2XOxtrjgQhotKjr6CSmJtDNmo1mOCN+mOgxtDfJ0PNEEM1P9CO2Ia3njtkxt4Ep2EpjpAAAAQQClRxLEHsRK9nMPZ4HW45iyw5dHhYar9pYUql2VnixWQxrHy13ZIaWxi6xwWjuPglrdBgEQfYwH9KGmlFmZXT/Z'))
        per_base_keytype_tests('rsa')

        # Now switch to an RSA certifying key, and test different RSA
        # signature subtypes being used to sign the certificate
        ca_key = ssh_key_new_priv('rsa', b64('AAAAB3NzaC1yc2EAAAADAQABAAAAgQCKHiavhtnAZQLUPtYlzlQmVTHSKq2ChCKZP0cLNtN2YSS0/f4D1hi8W04Qh/JuSXZAdUThTAVjxDmxpiOMNwa/2WDXMuqip47dzZSQxtSdvTfeL9TVC/M1NaOzy8bqFx6pzi37zPATETT4PP1Zt/Pd23ZJYhwjxSyTlqj7529v0w=='), b64('AAAAgCwTZyEIlaCyG28EBm7WI0CAW3/IIsrNxATHjrJjcqQKaB5iF5e90PL66DSaTaEoTFZRlgOXsPiffBHXBO0P+lTyZ2jlq2J2zgeofRH3Yong4BT4xDtqBKtxixgC1MAHmrOnRXjAcDUiLxIGgU0YKSv0uAlgARsUwDsk0GEvK+jBAAAAQQDMi7liRBQ4/Z6a4wDL/rVnIJ9x+2h2UPK9J8U7f97x/THIBtfkbf9O7nDP6onValuSr86tMR24DJZsEXaGPwjDAAAAQQCs3J3D3jNVwwk16oySRSjA5x3tKCEITYMluyXX06cvFew8ldgRCYl1sh8RYAfbBKXhnJD77qIxtVNaF1yl/guxAAAAQFTRdKRUF2wLu/K/Rr34trwKrV6aW0GWyHlLuWvF7FUB85aDmtqYI2BSk92mVCKHBNw2T3cJMabN9JOznjtADiM='))
        per_base_keytype_tests('rsa', run_ca_rsa_tests=True)
        per_base_keytype_tests('rsa', run_ca_rsa_tests=True, ca_signflags=2)
        per_base_keytype_tests('rsa', run_ca_rsa_tests=True, ca_signflags=4)

    def testAESGCMBlockBoundaries(self):
        # For standard AES-GCM test vectors, see the separate tests in
        # standard_test_vectors.testAESGCM. This function will test
        # the local interface, including the skip length and the
        # machinery for incremental MAC update.

        def aesgcm(key, iv, aes_impl, gcm_impl):
            c = ssh_cipher_new('aes{:d}_gcm_{}'.format(8*len(key), aes_impl))
            if c is None: return None, None # skip test if HW AES not available
            m = ssh2_mac_new('aesgcm_{}'.format(gcm_impl), c)
            if m is None: return None, None # skip test if HW GCM not available
            c.setkey(key)
            c.setiv(iv + b'\0'*4)
            m.setkey(b'')
            return c, m

        def test_one(aes_impl, gcm_impl):
            # An actual test from a session with OpenSSH, which
            # demonstrates that the implementation in practice matches up
            # to what the test vectors say. This is its SSH2_MSG_EXT_INFO
            # packet.
            key = unhex('dbf98b2f56c83fb2f9476aa876511225')
            iv = unhex('9af15ecccf2bacaaa9625a6a')
            plain = unhex('1007000000020000000f736572766572'
                          '2d7369672d616c6773000000db737368'
                          '2d656432353531392c736b2d7373682d'
                          '65643235353139406f70656e7373682e'
                          '636f6d2c7373682d7273612c7273612d'
                          '736861322d3235362c7273612d736861'
                          '322d3531322c7373682d6473732c6563'
                          '6473612d736861322d6e697374703235'
                          '362c65636473612d736861322d6e6973'
                          '74703338342c65636473612d73686132'
                          '2d6e697374703532312c736b2d656364'
                          '73612d736861322d6e69737470323536'
                          '406f70656e7373682e636f6d2c776562'
                          '617574686e2d736b2d65636473612d73'
                          '6861322d6e69737470323536406f7065'
                          '6e7373682e636f6d0000001f7075626c'
                          '69636b65792d686f7374626f756e6440'
                          '6f70656e7373682e636f6d0000000130'
                          '5935130804ad4b19ed2789210290c438')
            aad = unhex('00000130')
            cipher = unhex('c4b88f35c1ef8aa6225033c3f185d648'
                           '3c485d84930d5846f7851daacbff49d5'
                           '8cf72169fca7ab3c170376df65dd69de'
                           'c40a94c6b8e3da6d61161ab19be27466'
                           '02e0dfa3330faae291ef4173a20e87a4'
                           'd40728c645baa72916c1958531ef7b54'
                           '27228513e53005e6d17b9bb384b8d8c1'
                           '92b8a10b731459eed5a0fb120c283412'
                           'e34445981df1257f1c35a06196731fed'
                           '1b3115f419e754de0b634bf68768cb02'
                           '29e70bb2259cedb5101ff6a4ac19aaad'
                           '46f1c30697361b45d6c152c3069cee6b'
                           'd46e9785d65ea6bf7fca41f0ac3c8e93'
                           'ce940b0059c39d51e49c17f60d48d633'
                           '5bae4402faab61d8d65221b24b400e65'
                           '89f941ff48310231a42641851ea00832'
                           '2c2d188f4cc6a4ec6002161c407d0a92'
                           'f1697bb319fbec1ca63fa8e7ac171c85'
                           '5b60142bfcf4e5b0a9ada3451799866e')

            c, m = aesgcm(key, iv, aes_impl, gcm_impl)
            if c is None or m is None: return # skip if HW impl unavailable
            len_dec = c.decrypt_length(aad, 123)
            self.assertEqual(len_dec, aad) # length not actually encrypted
            m.start()
            # We expect 4 bytes skipped (the sequence number that
            # ChaCha20-Poly1305 wants at the start of its MAC), and 4
            # bytes AAD. These were initialised by the call to
            # encrypt_length.
            m.update(b'fake' + aad + cipher)
            self.assertEqualBin(m.genresult(),
                                unhex('4a5a6d57d54888b4e58c57a96e00b73a'))
            self.assertEqualBin(c.decrypt(cipher), plain)

            c, m = aesgcm(key, iv, aes_impl, gcm_impl)
            len_enc = c.encrypt_length(aad, 123)
            self.assertEqual(len_enc, aad) # length not actually encrypted
            self.assertEqualBin(c.encrypt(plain), cipher)

            # Test incremental update.
            def testIncremental(skiplen, aad, plain):
                key, iv = b'SomeRandomKeyVal', b'SomeRandomIV'
                mac_input = b'x' * skiplen + aad + plain

                c, m = aesgcm(key, iv, aes_impl, gcm_impl)
                aesgcm_set_prefix_lengths(m, skiplen, len(aad))

                m.start()
                m.update(mac_input)
                reference_mac = m.genresult()

                # Break the input just once, at each possible byte
                # position.
                for i in range(1, len(mac_input)):
                    c.setiv(iv + b'\0'*4)
                    m.setkey(b'')
                    aesgcm_set_prefix_lengths(m, skiplen, len(aad))
                    m.start()
                    m.update(mac_input[:i])
                    m.update(mac_input[i:])
                    self.assertEqualBin(m.genresult(), reference_mac)

                # Feed the entire input in a byte at a time.
                c.setiv(iv + b'\0'*4)
                m.setkey(b'')
                aesgcm_set_prefix_lengths(m, skiplen, len(aad))
                m.start()
                for i in range(len(mac_input)):
                    m.update(mac_input[i:i+1])
                self.assertEqualBin(m.genresult(), reference_mac)

            # Incremental test with more than a full block of each thing
            testIncremental(23, b'abcdefghijklmnopqrst',
                            b'Lorem ipsum dolor sit amet')

            # Incremental test with exactly a full block of each thing
            testIncremental(16, b'abcdefghijklmnop',
                            b'Lorem ipsum dolo')

            # Incremental test with less than a full block of each thing
            testIncremental(7, b'abcdefghij',
                            b'Lorem ipsum')

        for aes_impl in get_aes_impls():
            for gcm_impl in get_aesgcm_impls():
                with self.subTest(aes_impl=aes_impl, gcm_impl=gcm_impl):
                    test_one(aes_impl, gcm_impl)

    def testAESGCMIV(self):
        key = b'SomeRandomKeyVal'

        def test(gcm, cbc, iv_fixed, iv_msg):
            gcm.setiv(ssh_uint32(iv_fixed) + ssh_uint64(iv_msg) + b'fake')

            cbc.setiv(b'\0' * 16)
            preimage = cbc.decrypt(gcm.encrypt(b'\0' * 16))
            self.assertEqualBin(preimage, ssh_uint32(iv_fixed) +
                                ssh_uint64(iv_msg) + ssh_uint32(1))
            cbc.setiv(b'\0' * 16)
            preimage = cbc.decrypt(gcm.encrypt(b'\0' * 16))
            self.assertEqualBin(preimage, ssh_uint32(iv_fixed) +
                                ssh_uint64(iv_msg) + ssh_uint32(2))

            gcm.next_message()
            iv_msg = (iv_msg + 1) & ((1<<64)-1)

            cbc.setiv(b'\0' * 16)
            preimage = cbc.decrypt(gcm.encrypt(b'\0' * 16))
            self.assertEqualBin(preimage, ssh_uint32(iv_fixed) +
                                ssh_uint64(iv_msg) + ssh_uint32(1))
            cbc.setiv(b'\0' * 16)
            preimage = cbc.decrypt(gcm.encrypt(b'\0' * 16))
            self.assertEqualBin(preimage, ssh_uint32(iv_fixed) +
                                ssh_uint64(iv_msg) + ssh_uint32(2))


        for impl in get_aes_impls():
            with self.subTest(aes_impl=impl):
                gcm = ssh_cipher_new('aes{:d}_gcm_{}'.format(8*len(key), impl))
                if gcm is None: continue  # skip if HW AES unavailable
                gcm.setkey(key)

                cbc = ssh_cipher_new('aes{:d}_cbc_{}'.format(8*len(key), impl))
                # assume if gcm_<impl> is available, cbc_<impl> will be too
                cbc.setkey(key)

                # A simple test to ensure the low word gets
                # incremented and that the whole IV looks basically
                # the way we expect it to
                test(gcm, cbc, 0x27182818, 0x3141592653589793)

                # Test that carries are propagated into the high word
                test(gcm, cbc, 0x27182818, 0x00000000FFFFFFFF)

                # Test that carries _aren't_ propagated out of the
                # high word of the message counter into the fixed word
                # at the top
                test(gcm, cbc, 0x27182818, 0xFFFFFFFFFFFFFFFF)

    def testMLKEMValidation(self):
        # Test validation of hostile inputs (wrong length,
        # out-of-range mod q values, mismatching hashes).
        for params in 'mlkem512', 'mlkem768', 'mlkem1024':
            with self.subTest(params=params):
                ek, dk = mlkem_keygen_internal(
                    params,
                    b'arbitrary 32-byte test d string!',
                    b'and another for z, wibbly-wobbly')

                m = b'I suppose we need m as well, ooh'

                # Baseline test: without anything changed, encaps succeeds.
                success, c, k = mlkem_encaps_internal(params, ek, m)
                self.assertTrue(success)

                # We must check ek has the right length
                success, _, _ = mlkem_encaps_internal(params, ek[:-1], m)
                self.assertFalse(success)
                success, _, _ = mlkem_encaps_internal(params, ek + b'!', m)
                self.assertFalse(success)

                # Must reject if a polynomial coefficient is replaced
                # with something out of range. Even if it's _only
                # just_ out of range, the modulus 3329 itself. So
                # replace the first coefficient (first 12 bits) with
                # 3329.
                ek_bytes = list(ek)
                ek_bytes[0] = 3329 & 0xFF
                ek_bytes[1] = (ek_bytes[1] & 0xF0) | (3329 >> 8)
                success, _, _ = mlkem_encaps_internal(
                    params, bytes(ek_bytes), m)
                self.assertFalse(success)

                # Now do the same with the last polynomial
                # coefficient, which occurs 32 bytes before the end of
                # ek. (The last 32 bytes are the matrix seed, which
                # can be anything.)
                ek_bytes = list(ek)
                ek_bytes[-33] = 3329 >> 4
                ek_bytes[-34] = (ek_bytes[-34] & 0x0F) | ((3329 << 4) & 0xF0)
                success, _, _ = mlkem_encaps_internal(
                    params, bytes(ek_bytes), m)
                self.assertFalse(success)

                # Baseline test of decaps.
                self.assertEqual(mlkem_decaps(params, dk, c), (True, k))

                fail = (False, b'') # expected return value on validation fail
                # Modify the length of dk or c, and make sure decaps fails
                self.assertEqual(mlkem_decaps(params, dk[:-1], c), fail)
                self.assertEqual(mlkem_decaps(params, dk + b'?', c), fail)
                self.assertEqual(mlkem_decaps(params, dk, c[:-1]), fail)
                self.assertEqual(mlkem_decaps(params, dk, c + b'*'), fail)

                # Tinker with the enclosed copy of ek, and ensure
                # that's detected.
                eklen = len(ek)
                ekstart = len(dk) - 64 - eklen
                self.assertEqualBin(dk[ekstart:ekstart+eklen], ek)
                dk_bytes = list(dk)
                dk_bytes[ekstart] ^= 1
                self.assertEqual(
                    mlkem_decaps(params, bytes(dk_bytes), c), fail)

    def testEd25519Overflow(self):
        test_key = ssh_key_new_priv('ed25519', b64('AAAAC3NzaC1lZDI1NTE5AAAAIMt0/CMBL+64GQ/r/JyGxo6oHs86i9bOHhMJYbDbxEJf'), b64('AAAAIB38jy02ZWYb4EXrJG9RIljEhqidrG5DdhZvMvoeOTZs'))
        test_string = b'hello, world'
        good_sig = test_key.sign(test_string, 0)
        self.assertTrue(test_key.verify(good_sig, test_string))
        prefixlen = 4 + len('ssh-ed25519') + 4
        self.assertEqual(len(good_sig), prefixlen + 64)
        good_sstr = good_sig[prefixlen+32:]
        good_s = decode_le_integer(good_sstr)
        bad_s = good_s + ed25519.G_order
        bad_sstr = le_integer(bad_s, 256)
        bad_sig = good_sig[:prefixlen+32] + bad_sstr
        self.assertEqual(len(bad_sig), len(good_sig))
        self.assertFalse(test_key.verify(bad_sig, test_string))

    def testWeierstrassBogusAssertionRegressionSignature(self):
        # This P256 public key contains the same test point as in
        # ecc.testWeierstrassBogusAssertionRegression above, which
        # causes an assertion failure if raised to the power 21.
        tx = 0x858d6d6329394a7720d4c9cb4dbcb38ccff10ef6faa9fc45fc0067a5021ff53e
        ty = 0x32e9d51b7216745493e8ddc0d67fe15d6e39fa0e71cfc82e00045ca2763e0d74
        pubblob = ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(b"nistp256") + ssh_string(b'\x04' + be_integer(tx, 256) + be_integer(ty, 256))
        pubkey = ssh_key_new_pub('p256', pubblob)

        # And this signature causes the key to be raised to the power
        # 21, hence any attempt to verify the signature against
        # anything provokes that assertion failure.
        sig = ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(ssh2_mpint(21) + ssh2_mpint(1))

        # The message is unimportant: its hash isn't involved in the
        # calculation leading to the crash. In a fixed version of the
        # code, of course, we expect that this signature is totally
        # bogus, but it should cleanly report failed verification
        # rather than crashing.
        self.assertFalse(ssh_key_verify(pubkey, sig, b'any old message'))

class standard_test_vectors(MyTestBase):
    def testAES(self):
        def vector(cipher, key, plaintext, ciphertext):
            for suffix in get_aes_impls():
                c = ssh_cipher_new("{}_{}".format(cipher, suffix))
                if c is None: return # skip test if HW AES not available
                ssh_cipher_setkey(c, key)

                # The AES test vectors are implicitly in ECB mode,
                # because they're testing the cipher primitive rather
                # than any mode layered on top of it. We fake this by
                # using PuTTY's CBC setting, and clearing the IV to
                # all zeroes before each operation.

                ssh_cipher_setiv(c, b'\x00' * 16)
                self.assertEqualBin(
                    ssh_cipher_encrypt(c, plaintext), ciphertext)

                ssh_cipher_setiv(c, b'\x00' * 16)
                self.assertEqualBin(
                    ssh_cipher_decrypt(c, ciphertext), plaintext)

        # The test vector from FIPS 197 appendix B. (This is also the
        # same key whose key setup phase is shown in detail in
        # appendix A.)
        vector('aes128_cbc',
               unhex('2b7e151628aed2a6abf7158809cf4f3c'),
               unhex('3243f6a8885a308d313198a2e0370734'),
               unhex('3925841d02dc09fbdc118597196a0b32'))

        # The test vectors from FIPS 197 appendix C: the key bytes go
        # 00 01 02 03 ... for as long as needed, and the plaintext
        # bytes go 00 11 22 33 ... FF.
        fullkey = struct.pack("B"*32, *range(32))
        plaintext = struct.pack("B"*16, *[0x11*i for i in range(16)])
        vector('aes128_cbc', fullkey[:16], plaintext,
               unhex('69c4e0d86a7b0430d8cdb78070b4c55a'))
        vector('aes192_cbc', fullkey[:24], plaintext,
               unhex('dda97ca4864cdfe06eaf70a0ec0d7191'))
        vector('aes256_cbc', fullkey[:32], plaintext,
               unhex('8ea2b7ca516745bfeafc49904b496089'))

    def testDES(self):
        c = ssh_cipher_new("des_cbc")
        def vector(key, plaintext, ciphertext):
            key = unhex(key)
            plaintext = unhex(plaintext)
            ciphertext = unhex(ciphertext)

            # Similarly to above, we fake DES ECB by using DES CBC and
            # resetting the IV to zero all the time
            ssh_cipher_setkey(c, key)
            ssh_cipher_setiv(c, b'\x00' * 8)
            self.assertEqualBin(ssh_cipher_encrypt(c, plaintext), ciphertext)
            ssh_cipher_setiv(c, b'\x00' * 8)
            self.assertEqualBin(ssh_cipher_decrypt(c, ciphertext), plaintext)

        # Source: FIPS SP PUB 500-20

        # 'Initial permutation and expansion tests': key fixed at 8
        # copies of the byte 01, but ciphertext and plaintext in turn
        # run through all possible values with exactly 1 bit set.
        # Expected plaintexts and ciphertexts (respectively) listed in
        # the arrays below.
        ipe_key = '01' * 8
        ipe_plaintexts = [
'166B40B44ABA4BD6', '06E7EA22CE92708F', 'D2FD8867D50D2DFE', 'CC083F1E6D9E85F6',
'5B711BC4CEEBF2EE', '0953E2258E8E90A1', 'E07C30D7E4E26E12', '2FBC291A570DB5C4',
'DD7C0BBD61FAFD54', '48221B9937748A23', 'E643D78090CA4207', '8405D1ABE24FB942',
'CE332329248F3228', '1D1CA853AE7C0C5F', '5D86CB23639DBEA9', '1029D55E880EC2D0',
'8DD45A2DDF90796C', 'CAFFC6AC4542DE31', 'EA51D3975595B86B', '8B54536F2F3E64A8',
'866ECEDD8072BB0E', '79E90DBC98F92CCA', 'AB6A20C0620D1C6F', '25EB5FC3F8CF0621',
'4D49DB1532919C9F', '814EEB3B91D90726', '5E0905517BB59BCF', 'CA3A2B036DBC8502',
'FA0752B07D9C4AB8', 'B160E4680F6C696F', 'DF98C8276F54B04B', 'E943D7568AEC0C5C',
'AEB5F5EDE22D1A36', 'E428581186EC8F46', 'E1652C6B138C64A5', 'D106FF0BED5255D7',
'9D64555A9A10B852', 'F02B263B328E2B60', '64FEED9C724C2FAF', '750D079407521363',
'FBE00A8A1EF8AD72', 'A484C3AD38DC9C19', '12A9F5817FF2D65D', 'E7FCE22557D23C97',
'329A8ED523D71AEC', 'E19E275D846A1298', '889DE068A16F0BE6', '2B9F982F20037FA9',
'F356834379D165CD', 'ECBFE3BD3F591A5E', 'E6D5F82752AD63D1', 'ADD0CC8D6E5DEBA1',
'F15D0F286B65BD28', 'B8061B7ECD9A21E5', '424250B37C3DD951', 'D9031B0271BD5A0A',
'0D9F279BA5D87260', '6CC5DEFAAF04512F', '55579380D77138EF', '20B9E767B2FB1456',
'4BD388FF6CD81D4F', '2E8653104F3834EA', 'DD7F121CA5015619', '95F8A5E5DD31D900',
        ]
        ipe_ciphertexts = [
'166B40B44ABA4BD6', '06E7EA22CE92708F', 'D2FD8867D50D2DFE', 'CC083F1E6D9E85F6',
'5B711BC4CEEBF2EE', '0953E2258E8E90A1', 'E07C30D7E4E26E12', '2FBC291A570DB5C4',
'DD7C0BBD61FAFD54', '48221B9937748A23', 'E643D78090CA4207', '8405D1ABE24FB942',
'CE332329248F3228', '1D1CA853AE7C0C5F', '5D86CB23639DBEA9', '1029D55E880EC2D0',
'8DD45A2DDF90796C', 'CAFFC6AC4542DE31', 'EA51D3975595B86B', '8B54536F2F3E64A8',
'866ECEDD8072BB0E', '79E90DBC98F92CCA', 'AB6A20C0620D1C6F', '25EB5FC3F8CF0621',
'4D49DB1532919C9F', '814EEB3B91D90726', '5E0905517BB59BCF', 'CA3A2B036DBC8502',
'FA0752B07D9C4AB8', 'B160E4680F6C696F', 'DF98C8276F54B04B', 'E943D7568AEC0C5C',
'AEB5F5EDE22D1A36', 'E428581186EC8F46', 'E1652C6B138C64A5', 'D106FF0BED5255D7',
'9D64555A9A10B852', 'F02B263B328E2B60', '64FEED9C724C2FAF', '750D079407521363',
'FBE00A8A1EF8AD72', 'A484C3AD38DC9C19', '12A9F5817FF2D65D', 'E7FCE22557D23C97',
'329A8ED523D71AEC', 'E19E275D846A1298', '889DE068A16F0BE6', '2B9F982F20037FA9',
'F356834379D165CD', 'ECBFE3BD3F591A5E', 'E6D5F82752AD63D1', 'ADD0CC8D6E5DEBA1',
'F15D0F286B65BD28', 'B8061B7ECD9A21E5', '424250B37C3DD951', 'D9031B0271BD5A0A',
'0D9F279BA5D87260', '6CC5DEFAAF04512F', '55579380D77138EF', '20B9E767B2FB1456',
'4BD388FF6CD81D4F', '2E8653104F3834EA', 'DD7F121CA5015619', '95F8A5E5DD31D900',
        ]
        ipe_single_bits = ["{:016x}".format(1 << bit) for bit in range(64)]
        for plaintext, ciphertext in zip(ipe_plaintexts, ipe_single_bits):
            vector(ipe_key, plaintext, ciphertext)
        for plaintext, ciphertext in zip(ipe_single_bits, ipe_ciphertexts):
            vector(ipe_key, plaintext, ciphertext)

        # 'Key permutation tests': plaintext fixed at all zeroes, key
        # is a succession of tweaks of the previous key made by
        # replacing each 01 byte in turn with one containing a
        # different single set bit (e.g. 01 20 01 01 01 01 01 01).
        # Expected ciphertexts listed.
        kp_ciphertexts = [
'95A8D72813DAA94D', '0EEC1487DD8C26D5', '7AD16FFB79C45926', 'D3746294CA6A6CF3',
'809F5F873C1FD761', 'C02FAFFEC989D1FC', '4615AA1D33E72F10', '2055123350C00858',
'DF3B99D6577397C8', '31FE17369B5288C9', 'DFDD3CC64DAE1642', '178C83CE2B399D94',
'50F636324A9B7F80', 'A8468EE3BC18F06D', 'A2DC9E92FD3CDE92', 'CAC09F797D031287',
'90BA680B22AEB525', 'CE7A24F350E280B6', '882BFF0AA01A0B87', '25610288924511C2',
'C71516C29C75D170', '5199C29A52C9F059', 'C22F0A294A71F29F', 'EE371483714C02EA',
'A81FBD448F9E522F', '4F644C92E192DFED', '1AFA9A66A6DF92AE', 'B3C1CC715CB879D8',
'19D032E64AB0BD8B', '3CFAA7A7DC8720DC', 'B7265F7F447AC6F3', '9DB73B3C0D163F54',
'8181B65BABF4A975', '93C9B64042EAA240', '5570530829705592', '8638809E878787A0',
'41B9A79AF79AC208', '7A9BE42F2009A892', '29038D56BA6D2745', '5495C6ABF1E5DF51',
'AE13DBD561488933', '024D1FFA8904E389', 'D1399712F99BF02E', '14C1D7C1CFFEC79E',
'1DE5279DAE3BED6F', 'E941A33F85501303', 'DA99DBBC9A03F379', 'B7FC92F91D8E92E9',
'AE8E5CAA3CA04E85', '9CC62DF43B6EED74', 'D863DBB5C59A91A0', 'A1AB2190545B91D7',
'0875041E64C570F7', '5A594528BEBEF1CC', 'FCDB3291DE21F0C0', '869EFD7F9F265A09',
        ]
        kp_key_repl_bytes = ["{:02x}".format(0x80>>i) for i in range(7)]
        kp_keys = ['01'*j + b + '01'*(7-j)
                   for j in range(8) for b in kp_key_repl_bytes]
        kp_plaintext = '0' * 16
        for key, ciphertext in zip(kp_keys, kp_ciphertexts):
            vector(key, kp_plaintext, ciphertext)

        # 'Data permutation test': plaintext fixed at all zeroes,
        # pairs of key and expected ciphertext listed below.
        dp_keys_and_ciphertexts = [
'1046913489980131:88D55E54F54C97B4', '1007103489988020:0C0CC00C83EA48FD',
'10071034C8980120:83BC8EF3A6570183', '1046103489988020:DF725DCAD94EA2E9',
'1086911519190101:E652B53B550BE8B0', '1086911519580101:AF527120C485CBB0',
'5107B01519580101:0F04CE393DB926D5', '1007B01519190101:C9F00FFC74079067',
'3107915498080101:7CFD82A593252B4E', '3107919498080101:CB49A2F9E91363E3',
'10079115B9080140:00B588BE70D23F56', '3107911598080140:406A9A6AB43399AE',
'1007D01589980101:6CB773611DCA9ADA', '9107911589980101:67FD21C17DBB5D70',
'9107D01589190101:9592CB4110430787', '1007D01598980120:A6B7FF68A318DDD3',
'1007940498190101:4D102196C914CA16', '0107910491190401:2DFA9F4573594965',
'0107910491190101:B46604816C0E0774', '0107940491190401:6E7E6221A4F34E87',
'19079210981A0101:AA85E74643233199', '1007911998190801:2E5A19DB4D1962D6',
'10079119981A0801:23A866A809D30894', '1007921098190101:D812D961F017D320',
'100791159819010B:055605816E58608F', '1004801598190101:ABD88E8B1B7716F1',
'1004801598190102:537AC95BE69DA1E1', '1004801598190108:AED0F6AE3C25CDD8',
'1002911498100104:B3E35A5EE53E7B8D', '1002911598190104:61C79C71921A2EF8',
'1002911598100201:E2F5728F0995013C', '1002911698100101:1AEAC39A61F0A464',
        ]
        dp_plaintext = '0' * 16
        for key_and_ciphertext in dp_keys_and_ciphertexts:
            key, ciphertext = key_and_ciphertext.split(":")
            vector(key, dp_plaintext, ciphertext)

        # Tests intended to select every entry in every S-box. Full
        # arbitrary triples (key, plaintext, ciphertext).
        sb_complete_tests = [
            '7CA110454A1A6E57:01A1D6D039776742:690F5B0D9A26939B',
            '0131D9619DC1376E:5CD54CA83DEF57DA:7A389D10354BD271',
            '07A1133E4A0B2686:0248D43806F67172:868EBB51CAB4599A',
            '3849674C2602319E:51454B582DDF440A:7178876E01F19B2A',
            '04B915BA43FEB5B6:42FD443059577FA2:AF37FB421F8C4095',
            '0113B970FD34F2CE:059B5E0851CF143A:86A560F10EC6D85B',
            '0170F175468FB5E6:0756D8E0774761D2:0CD3DA020021DC09',
            '43297FAD38E373FE:762514B829BF486A:EA676B2CB7DB2B7A',
            '07A7137045DA2A16:3BDD119049372802:DFD64A815CAF1A0F',
            '04689104C2FD3B2F:26955F6835AF609A:5C513C9C4886C088',
            '37D06BB516CB7546:164D5E404F275232:0A2AEEAE3FF4AB77',
            '1F08260D1AC2465E:6B056E18759F5CCA:EF1BF03E5DFA575A',
            '584023641ABA6176:004BD6EF09176062:88BF0DB6D70DEE56',
            '025816164629B007:480D39006EE762F2:A1F9915541020B56',
            '49793EBC79B3258F:437540C8698F3CFA:6FBF1CAFCFFD0556',
            '4FB05E1515AB73A7:072D43A077075292:2F22E49BAB7CA1AC',
            '49E95D6D4CA229BF:02FE55778117F12A:5A6B612CC26CCE4A',
            '018310DC409B26D6:1D9D5C5018F728C2:5F4C038ED12B2E41',
            '1C587F1C13924FEF:305532286D6F295A:63FAC0D034D9F793',
        ]
        for test in sb_complete_tests:
            key, plaintext, ciphertext = test.split(":")
            vector(key, plaintext, ciphertext)

    def testMD5(self):
        MD5 = lambda s: hash_str('md5', s)

        # The test vectors from RFC 1321 section A.5.
        self.assertEqualBin(MD5(""),
                            unhex('d41d8cd98f00b204e9800998ecf8427e'))
        self.assertEqualBin(MD5("a"),
                            unhex('0cc175b9c0f1b6a831c399e269772661'))
        self.assertEqualBin(MD5("abc"),
                            unhex('900150983cd24fb0d6963f7d28e17f72'))
        self.assertEqualBin(MD5("message digest"),
                            unhex('f96b697d7cb7938d525a2f31aaf161d0'))
        self.assertEqualBin(MD5("abcdefghijklmnopqrstuvwxyz"),
                            unhex('c3fcd3d76192e4007dfb496cca67e13b'))
        self.assertEqualBin(MD5("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                "abcdefghijklmnopqrstuvwxyz0123456789"),
                            unhex('d174ab98d277d9f5a5611c2c9f419d9f'))
        self.assertEqualBin(MD5("1234567890123456789012345678901234567890"
                                "1234567890123456789012345678901234567890"),
                            unhex('57edf4a22be3c955ac49da2e2107b67a'))

    def testHmacMD5(self):
        # The test vectors from the RFC 2104 Appendix.
        self.assertEqualBin(mac_str('hmac_md5', unhex('0b'*16), "Hi There"),
                         unhex('9294727a3638bb1c13f48ef8158bfc9d'))
        self.assertEqualBin(mac_str('hmac_md5', "Jefe",
                                 "what do ya want for nothing?"),
                         unhex('750c783e6ab0b503eaa86e310a5db738'))
        self.assertEqualBin(mac_str('hmac_md5', unhex('aa'*16), unhex('dd'*50)),
                         unhex('56be34521d144c88dbb8c733f0e8b3f6'))

    def testSHA1(self):
        for hashname in get_implementations("sha1"):
            if ssh_hash_new(hashname) is None:
                continue # skip testing of unavailable HW implementation

            # Test cases from RFC 6234 section 8.5, omitting the ones
            # whose input is not a multiple of 8 bits
            self.assertEqualBin(hash_str(hashname, "abc"), unhex(
                "a9993e364706816aba3e25717850c26c9cd0d89d"))
            self.assertEqualBin(hash_str(hashname,
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                unhex("84983e441c3bd26ebaae4aa1f95129e5e54670f1"))
            self.assertEqualBin(hash_str_iter(hashname,
                ("a" * 1000 for _ in range(1000))), unhex(
                "34aa973cd4c4daa4f61eeb2bdbad27316534016f"))
            self.assertEqualBin(hash_str(hashname,
                "01234567012345670123456701234567" * 20), unhex(
                "dea356a2cddd90c7a7ecedc5ebb563934f460452"))
            self.assertEqualBin(hash_str(hashname, b"\x5e"), unhex(
                "5e6f80a34a9798cafc6a5db96cc57ba4c4db59c2"))
            self.assertEqualBin(hash_str(hashname,
                unhex("9a7dfdf1ecead06ed646aa55fe757146")), unhex(
                "82abff6605dbe1c17def12a394fa22a82b544a35"))
            self.assertEqualBin(hash_str(hashname, unhex(
                "f78f92141bcd170ae89b4fba15a1d59f"
                "3fd84d223c9251bdacbbae61d05ed115"
                "a06a7ce117b7beead24421ded9c32592"
                "bd57edeae39c39fa1fe8946a84d0cf1f"
                "7beead1713e2e0959897347f67c80b04"
                "00c209815d6b10a683836fd5562a56ca"
                "b1a28e81b6576654631cf16566b86e3b"
                "33a108b05307c00aff14a768ed735060"
                "6a0f85e6a91d396f5b5cbe577f9b3880"
                "7c7d523d6d792f6ebc24a4ecf2b3a427"
                "cdbbfb")), unhex(
                "cb0082c8f197d260991ba6a460e76e202bad27b3"))

    def testSHA256(self):
        for hashname in get_implementations("sha256"):
            if ssh_hash_new(hashname) is None:
                continue # skip testing of unavailable HW implementation

            # Test cases from RFC 6234 section 8.5, omitting the ones
            # whose input is not a multiple of 8 bits
            self.assertEqualBin(hash_str(hashname, "abc"),
                                unhex("ba7816bf8f01cfea414140de5dae2223"
                                      "b00361a396177a9cb410ff61f20015ad"))
            self.assertEqualBin(hash_str(hashname,
                "abcdbcdecdefdefgefghfghighijhijk""ijkljklmklmnlmnomnopnopq"),
                                unhex("248d6a61d20638b8e5c026930c3e6039"
                                      "a33ce45964ff2167f6ecedd419db06c1"))
            self.assertEqualBin(
                hash_str_iter(hashname, ("a" * 1000 for _ in range(1000))),
                unhex("cdc76e5c9914fb9281a1c7e284d73e67"
                      "f1809a48a497200e046d39ccc7112cd0"))
            self.assertEqualBin(
                hash_str(hashname, "01234567012345670123456701234567" * 20),
                unhex("594847328451bdfa85056225462cc1d8"
                      "67d877fb388df0ce35f25ab5562bfbb5"))
            self.assertEqualBin(hash_str(hashname, b"\x19"),
                                unhex("68aa2e2ee5dff96e3355e6c7ee373e3d"
                                      "6a4e17f75f9518d843709c0c9bc3e3d4"))
            self.assertEqualBin(
                hash_str(hashname, unhex("e3d72570dcdd787ce3887ab2cd684652")),
                unhex("175ee69b02ba9b58e2b0a5fd13819cea"
                      "573f3940a94f825128cf4209beabb4e8"))
            self.assertEqualBin(hash_str(hashname, unhex(
                "8326754e2277372f4fc12b20527afef0"
                "4d8a056971b11ad57123a7c137760000"
                "d7bef6f3c1f7a9083aa39d810db31077"
                "7dab8b1e7f02b84a26c773325f8b2374"
                "de7a4b5a58cb5c5cf35bcee6fb946e5b"
                "d694fa593a8beb3f9d6592ecedaa66ca"
                "82a29d0c51bcf9336230e5d784e4c0a4"
                "3f8d79a30a165cbabe452b774b9c7109"
                "a97d138f129228966f6c0adc106aad5a"
                "9fdd30825769b2c671af6759df28eb39"
                "3d54d6")), unhex(
                    "97dbca7df46d62c8a422c941dd7e835b"
                    "8ad3361763f7e9b2d95f4f0da6e1ccbc"))

    def testSHA384(self):
        for hashname in get_implementations("sha384"):
            if ssh_hash_new(hashname) is None:
                continue # skip testing of unavailable HW implementation

            # Test cases from RFC 6234 section 8.5, omitting the ones
            # whose input is not a multiple of 8 bits
            self.assertEqualBin(hash_str(hashname, "abc"), unhex(
                'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163'
                '1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'))
            self.assertEqualBin(hash_str(hashname,
                "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
                unhex('09330c33f71147e83d192fc782cd1b4753111b173b3b05d2'
                      '2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039'))
            self.assertEqualBin(hash_str_iter(hashname,
                ("a" * 1000 for _ in range(1000))), unhex(
                '9d0e1809716474cb086e834e310a4a1ced149e9c00f24852'
                '7972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985'))
            self.assertEqualBin(hash_str(hashname,
                "01234567012345670123456701234567" * 20), unhex(
                '2fc64a4f500ddb6828f6a3430b8dd72a368eb7f3a8322a70'
                'bc84275b9c0b3ab00d27a5cc3c2d224aa6b61a0d79fb4596'))
            self.assertEqualBin(hash_str(hashname, b"\xB9"), unhex(
                'bc8089a19007c0b14195f4ecc74094fec64f01f90929282c'
                '2fb392881578208ad466828b1c6c283d2722cf0ad1ab6938'))
            self.assertEqualBin(hash_str(hashname,
                unhex("a41c497779c0375ff10a7f4e08591739")), unhex(
                'c9a68443a005812256b8ec76b00516f0dbb74fab26d66591'
                '3f194b6ffb0e91ea9967566b58109cbc675cc208e4c823f7'))
            self.assertEqualBin(hash_str(hashname, unhex(
                "399669e28f6b9c6dbcbb6912ec10ffcf74790349b7dc8fbe4a8e7b3b5621"
                "db0f3e7dc87f823264bbe40d1811c9ea2061e1c84ad10a23fac1727e7202"
                "fc3f5042e6bf58cba8a2746e1f64f9b9ea352c711507053cf4e5339d5286"
                "5f25cc22b5e87784a12fc961d66cb6e89573199a2ce6565cbdf13dca4038"
                "32cfcb0e8b7211e83af32a11ac17929ff1c073a51cc027aaedeff85aad7c"
                "2b7c5a803e2404d96d2a77357bda1a6daeed17151cb9bc5125a422e941de"
                "0ca0fc5011c23ecffefdd09676711cf3db0a3440720e1615c1f22fbc3c72"
                "1de521e1b99ba1bd5577408642147ed096")), unhex(
                '4f440db1e6edd2899fa335f09515aa025ee177a79f4b4aaf'
                '38e42b5c4de660f5de8fb2a5b2fbd2a3cbffd20cff1288c0'))

    def testSHA512(self):
        for hashname in get_implementations("sha512"):
            if ssh_hash_new(hashname) is None:
                continue # skip testing of unavailable HW implementation

            # Test cases from RFC 6234 section 8.5, omitting the ones
            # whose input is not a multiple of 8 bits
            self.assertEqualBin(hash_str(hashname, "abc"), unhex(
                'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55'
                'd39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94f'
                'a54ca49f'))
            self.assertEqualBin(hash_str(hashname,
                "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
                unhex('8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299'
                'aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26'
                '545e96e55b874be909'))
            self.assertEqualBin(hash_str_iter(hashname,
                ("a" * 1000 for _ in range(1000))), unhex(
                'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa9'
                '73ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217'
                'ad8cc09b'))
            self.assertEqualBin(hash_str(hashname,
                "01234567012345670123456701234567" * 20), unhex(
                '89d05ba632c699c31231ded4ffc127d5a894dad412c0e024db872d1abd2b'
                'a8141a0f85072a9be1e2aa04cf33c765cb510813a39cd5a84c4acaa64d3f'
                '3fb7bae9'))
            self.assertEqualBin(hash_str(hashname, b"\xD0"), unhex(
                '9992202938e882e73e20f6b69e68a0a7149090423d93c81bab3f21678d4a'
                'ceeee50e4e8cafada4c85a54ea8306826c4ad6e74cece9631bfa8a549b4a'
                'b3fbba15'))
            self.assertEqualBin(hash_str(hashname,
                unhex("8d4e3c0e3889191491816e9d98bff0a0")), unhex(
                'cb0b67a4b8712cd73c9aabc0b199e9269b20844afb75acbdd1c153c98289'
                '24c3ddedaafe669c5fdd0bc66f630f6773988213eb1b16f517ad0de4b2f0'
                'c95c90f8'))
            self.assertEqualBin(hash_str(hashname, unhex(
                "a55f20c411aad132807a502d65824e31a2305432aa3d06d3e282a8d84e0d"
                "e1de6974bf495469fc7f338f8054d58c26c49360c3e87af56523acf6d89d"
                "03e56ff2f868002bc3e431edc44df2f0223d4bb3b243586e1a7d92493669"
                "4fcbbaf88d9519e4eb50a644f8e4f95eb0ea95bc4465c8821aacd2fe15ab"
                "4981164bbb6dc32f969087a145b0d9cc9c67c22b763299419cc4128be9a0"
                "77b3ace634064e6d99283513dc06e7515d0d73132e9a0dc6d3b1f8b246f1"
                "a98a3fc72941b1e3bb2098e8bf16f268d64f0b0f4707fe1ea1a1791ba2f3"
                "c0c758e5f551863a96c949ad47d7fb40d2")), unhex(
                'c665befb36da189d78822d10528cbf3b12b3eef726039909c1a16a270d48'
                '719377966b957a878e720584779a62825c18da26415e49a7176a894e7510'
                'fd1451f5'))

    def testSHA3(self):
        # Source: all the SHA-3 test strings from
        # https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values#aHashing
        # which are a multiple of 8 bits long.

        self.assertEqualBin(hash_str('sha3_224', ''), unhex("6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"))
        self.assertEqualBin(hash_str('sha3_224', unhex('a3')*200), unhex("9376816aba503f72f96ce7eb65ac095deee3be4bf9bbc2a1cb7e11e0"))
        self.assertEqualBin(hash_str('sha3_256', ''), unhex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"))
        self.assertEqualBin(hash_str('sha3_256', unhex('a3')*200), unhex("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"))
        self.assertEqualBin(hash_str('sha3_384', ''), unhex("0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"))
        self.assertEqualBin(hash_str('sha3_384', unhex('a3')*200), unhex("1881de2ca7e41ef95dc4732b8f5f002b189cc1e42b74168ed1732649ce1dbcdd76197a31fd55ee989f2d7050dd473e8f"))
        self.assertEqualBin(hash_str('sha3_512', ''), unhex("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"))
        self.assertEqualBin(hash_str('sha3_512', unhex('a3')*200), unhex("e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"))
        self.assertEqualBin(hash_str('shake256_114bytes', ''), unhex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853349ec75546f58fb7c2775c38462c5010d846"))
        self.assertEqualBin(hash_str('shake256_114bytes', unhex('a3')*200), unhex("cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b1048a7f64e1074cd629e85ad7566048efc4fb500b486a3309a8f26724c0ed628001a1099422468de726f1061d99eb9e93604"))

    def testSHA3XOF(self):
        # Cherry-picked examples from CAVS 19.0, testing both SHAKE128
        # and SHAKE256, each with a long input and a long output.

        xof = shake128_xof_from_input(unhex('a6fe00064257aa318b621c5eb311d32bb8004c2fa1a969d205d71762cc5d2e633907992629d1b69d9557ff6d5e8deb454ab00f6e497c89a4fea09e257a6fa2074bd818ceb5981b3e3faefd6e720f2d1edd9c5e4a5c51e5009abf636ed5bca53fe159c8287014a1bd904f5c8a7501625f79ac81eb618f478ce21cae6664acffb30572f059e1ad0fc2912264e8f1ca52af26c8bf78e09d75f3dd9fc734afa8770abe0bd78c90cc2ff448105fb16dd2c5b7edd8611a62e537db9331f5023e16d6ec150cc6e706d7c7fcbfff930c7281831fd5c4aff86ece57ed0db882f59a5fe403105d0592ca38a081fed84922873f538ee774f13b8cc09bd0521db4374aec69f4bae6dcb66455822c0b84c91a3474ffac2ad06f0a4423cd2c6a49d4f0d6242d6a1890937b5d9835a5f0ea5b1d01884d22a6c1718e1f60b3ab5e232947c76ef70b344171083c688093b5f1475377e3069863'))
        self.assertEqualBin(shake_xof_read(xof, 128//8), unhex("3109d9472ca436e805c6b3db2251a9bc"))

        xof = shake128_xof_from_input(unhex('0a13ad2c7a239b4ba73ea6592ae84ea9'))
        self.assertEqualBin(shake_xof_read(xof, 1120//8), unhex("5feaf99c15f48851943ff9baa6e5055d8377f0dd347aa4dbece51ad3a6d9ce0c01aee9fe2260b80a4673a909b532adcdd1e421c32d6460535b5fe392a58d2634979a5a104d6c470aa3306c400b061db91c463b2848297bca2bc26d1864ba49d7ff949ebca50fbf79a5e63716dc82b600bd52ca7437ed774d169f6bf02e46487956fba2230f34cd2a0485484d"))

        xof = shake256_xof_from_input(unhex('dc5a100fa16df1583c79722a0d72833d3bf22c109b8889dbd35213c6bfce205813edae3242695cfd9f59b9a1c203c1b72ef1a5423147cb990b5316a85266675894e2644c3f9578cebe451a09e58c53788fe77a9e850943f8a275f830354b0593a762bac55e984db3e0661eca3cb83f67a6fb348e6177f7dee2df40c4322602f094953905681be3954fe44c4c902c8f6bba565a788b38f13411ba76ce0f9f6756a2a2687424c5435a51e62df7a8934b6e141f74c6ccf539e3782d22b5955d3baf1ab2cf7b5c3f74ec2f9447344e937957fd7f0bdfec56d5d25f61cde18c0986e244ecf780d6307e313117256948d4230ebb9ea62bb302cfe80d7dfebabc4a51d7687967ed5b416a139e974c005fff507a96'))
        self.assertEqualBin(shake_xof_read(xof, 256//8), unhex("2bac5716803a9cda8f9e84365ab0a681327b5ba34fdedfb1c12e6e807f45284b"))

        xof = shake256_xof_from_input(unhex('8d8001e2c096f1b88e7c9224a086efd4797fbf74a8033a2d422a2b6b8f6747e4'))
        self.assertEqualBin(shake_xof_read(xof, 2000//8), unhex("2e975f6a8a14f0704d51b13667d8195c219f71e6345696c49fa4b9d08e9225d3d39393425152c97e71dd24601c11abcfa0f12f53c680bd3ae757b8134a9c10d429615869217fdd5885c4db174985703a6d6de94a667eac3023443a8337ae1bc601b76d7d38ec3c34463105f0d3949d78e562a039e4469548b609395de5a4fd43c46ca9fd6ee29ada5efc07d84d553249450dab4a49c483ded250c9338f85cd937ae66bb436f3b4026e859fda1ca571432f3bfc09e7c03ca4d183b741111ca0483d0edabc03feb23b17ee48e844ba2408d9dcfd0139d2e8c7310125aee801c61ab7900d1efc47c078281766f361c5e6111346235e1dc38325666c"))

    def testBLAKE2b(self):
        # Test case from RFC 7693 appendix A.
        self.assertEqualBin(hash_str('blake2b', b'abc'), unhex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"))

        # A small number of test cases from the larger test vector
        # set, testing multiple blocks and the empty input.
        self.assertEqualBin(hash_str('blake2b', b''), unhex(
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
            "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"))
        self.assertEqualBin(hash_str('blake2b', unhex('00')), unhex(
            "2fa3f686df876995167e7c2e5d74c4c7b6e48f8068fe0e44208344d480f7904c"
            "36963e44115fe3eb2a3ac8694c28bcb4f5a0f3276f2e79487d8219057a506e4b"))
        self.assertEqualBin(hash_str('blake2b', bytes(range(255))), unhex(
            "5b21c5fd8868367612474fa2e70e9cfa2201ffeee8fafab5797ad58fefa17c9b"
            "5b107da4a3db6320baaf2c8617d5a51df914ae88da3867c2d41f0cc14fa67928"))

        # You can get this test program to run the full version of the
        # test vectors by modifying the source temporarily to set this
        # variable to a pathname where you downloaded the JSON file
        # blake2-kat.json.
        blake2_test_vectors_path = None
        if blake2_test_vectors_path is not None:
            with open(blake2_test_vectors_path) as fh:
                vectors = json.load(fh)
            for vector in vectors:
                if vector['hash'] != 'blake2b':
                    continue
                if len(vector['key']) != 0:
                    continue

                h = blake2b_new_general(len(vector['out']) // 2)
                ssh_hash_update(h, unhex(vector['in']))
                digest = ssh_hash_digest(h)
                self.assertEqualBin(digest, unhex(vector['out']))

    def testArgon2(self):
        # draft-irtf-cfrg-argon2-12 section 5
        self.assertEqualBin(
            argon2('d', 32, 3, 4, 32, b'\x01' * 32, b'\x02' * 16,
                   b'\x03' * 8, b'\x04' * 12),
            unhex("512b391b6f1162975371d30919734294"
                  "f868e3be3984f3c1a13a4db9fabe4acb"))
        self.assertEqualBin(
            argon2('i', 32, 3, 4, 32, b'\x01' * 32, b'\x02' * 16,
                   b'\x03' * 8, b'\x04' * 12),
            unhex("c814d9d1dc7f37aa13f0d77f2494bda1"
                  "c8de6b016dd388d29952a4c4672b6ce8"))
        self.assertEqualBin(
            argon2('id', 32, 3, 4, 32, b'\x01' * 32, b'\x02' * 16,
                   b'\x03' * 8, b'\x04' * 12),
            unhex("0d640df58d78766c08c037a34a8b53c9"
                  "d01ef0452d75b65eb52520e96b01e659"))

    def testHmacSHA(self):
        # Test cases from RFC 6234 section 8.5.
        def vector(key, message, s1=None, s256=None, s512=None):
            if s1 is not None:
                self.assertEqualBin(
                    mac_str('hmac_sha1', key, message), unhex(s1))
            if s256 is not None:
                self.assertEqualBin(
                    mac_str('hmac_sha256', key, message), unhex(s256))
            if s512 is not None:
                self.assertEqualBin(
                    mac_str('hmac_sha512', key, message), unhex(s512))
        vector(
            unhex("0b"*20), "Hi There",
            "b617318655057264e28bc0b6fb378c8ef146be00",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
        vector(
            "Jefe", "what do ya want for nothing?",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
            "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
        vector(
            unhex("aa"*20), unhex('dd'*50),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565FE",
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39"
            "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb")
        vector(
            unhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            unhex("cd"*50),
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db"
            "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd")
        vector(
            unhex("aa"*80),
            "Test Using Larger Than Block-Size Key - Hash Key First",
            s1="aa4ae5e15272d00e95705637ce8a3b55ed402112")
        vector(
            unhex("aa"*131),
            "Test Using Larger Than Block-Size Key - Hash Key First",
            s256="60e431591ee0b67f0d8a26aacbf5b77f"
            "8e0bc6213728c5140546040f0ee37f54", s512=
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
            "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598")
        vector(
            unhex("aa"*80),
            "Test Using Larger Than Block-Size Key and "
            "Larger Than One Block-Size Data",
            s1="e8e99d0f45237d786d6bbaa7965c7808bbff1a91")
        vector(
            unhex("aa"*131),
            "This is a test using a larger than block-size key and a "
            "larger than block-size data. The key needs to be hashed "
            "before being used by the HMAC algorithm.",
            s256="9b09ffa71b942fcb27635fbcd5b0e944"
            "bfdc63644f0713938a7f51535c3a35e2", s512=
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944"
            "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58")

    def testEd25519(self):
        def vector(privkey, pubkey, message, signature):
            x, y = ecc_edwards_get_affine(eddsa_public(
                mp_from_bytes_le(privkey), 'ed25519'))
            self.assertEqual(int(y) | ((int(x) & 1) << 255),
                             int(mp_from_bytes_le(pubkey)))
            pubblob = ssh_string(b"ssh-ed25519") + ssh_string(pubkey)
            privblob = ssh_string(privkey)
            sigblob = ssh_string(b"ssh-ed25519") + ssh_string(signature)
            pubkey = ssh_key_new_pub('ed25519', pubblob)
            self.assertTrue(ssh_key_verify(pubkey, sigblob, message))
            privkey = ssh_key_new_priv('ed25519', pubblob, privblob)
            # By testing that the signature is exactly the one expected in
            # the test vector and not some equivalent one generated with a
            # different nonce, we're verifying in particular that we do
            # our deterministic nonce generation in the manner specified
            # by Ed25519. Getting that wrong would lead to no obvious
            # failure, but would surely turn out to be a bad idea sooner
            # or later...
            self.assertEqualBin(ssh_key_sign(privkey, message, 0), sigblob)

        # A cherry-picked example from DJB's test vector data at
        # https://ed25519.cr.yp.to/python/sign.input, which is too
        # large to copy into here in full.
        privkey = unhex(
            'c89955e0f7741d905df0730b3dc2b0ce1a13134e44fef3d40d60c020ef19df77')
        pubkey = unhex(
            'fdb30673402faf1c8033714f3517e47cc0f91fe70cf3836d6c23636e3fd2287c')
        message = unhex(
            '507c94c8820d2a5793cbf3442b3d71936f35fe3afef316')
        signature = unhex(
            '7ef66e5e86f2360848e0014e94880ae2920ad8a3185a46b35d1e07dea8fa8ae4'
            'f6b843ba174d99fa7986654a0891c12a794455669375bf92af4cc2770b579e0c')
        vector(privkey, pubkey, message, signature)

        # You can get this test program to run the full version of
        # DJB's test vectors by modifying the source temporarily to
        # set this variable to a pathname where you downloaded the
        # file.
        ed25519_test_vector_path = None
        if ed25519_test_vector_path is not None:
            with open(ed25519_test_vector_path) as f:
                for line in iter(f.readline, ""):
                    words = line.split(":")
                    # DJB's test vector input format concatenates a
                    # spare copy of the public key to the end of the
                    # private key, and a spare copy of the message to
                    # the end of the signature. Strip those off.
                    privkey = unhex(words[0])[:32]
                    pubkey = unhex(words[1])
                    message = unhex(words[2])
                    signature = unhex(words[3])[:64]
                    vector(privkey, pubkey, message, signature)

    def testEd448(self):
        def vector(privkey, pubkey, message, signature):
            x, y = ecc_edwards_get_affine(eddsa_public(
                mp_from_bytes_le(privkey), 'ed448'))
            self.assertEqual(int(y) | ((int(x) & 1) << 455),
                             int(mp_from_bytes_le(pubkey)))
            pubblob = ssh_string(b"ssh-ed448") + ssh_string(pubkey)
            privblob = ssh_string(privkey)
            sigblob = ssh_string(b"ssh-ed448") + ssh_string(signature)
            pubkey = ssh_key_new_pub('ed448', pubblob)
            self.assertTrue(ssh_key_verify(pubkey, sigblob, message))
            privkey = ssh_key_new_priv('ed448', pubblob, privblob)
            # Deterministic signature check as in Ed25519
            self.assertEqualBin(ssh_key_sign(privkey, message, 0), sigblob)

        # Source: RFC 8032 section 7.4

        privkey = unhex('6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b')
        pubkey = unhex('5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180')
        message = b''
        signature = unhex('533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e')
        pubkey = unhex('43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480')
        message = unhex('03')
        signature = unhex('26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328')
        pubkey = unhex('dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400')
        message = unhex('0c3e544074ec63b0265e0c')
        signature = unhex('1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d389dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b051068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5028961c9bf8ffd973fe5d5c206492b140e00')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d939f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b')
        pubkey = unhex('3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580')
        message = unhex('64a65f3cdedcdd66811e2915')
        signature = unhex('7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4ae90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c96ba457eb1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861e72003cbae6d6b8b827e4e6c143064ff3c00')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bff21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01')
        pubkey = unhex('df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00')
        message = unhex('bd0f6a3747cd561bdddf4640a332461a4a30a12a434cd0bf40d766d9c6d458e5512204a30c17d1f50b5079631f64eb3112182da3005835461113718d1a5ef944')
        signature = unhex('554bc2480860b49eab8532d2a533b7d578ef473eeb58c98bb2d0e1ce488a98b18dfde9b9b90775e67f47d4a1c3482058efc9f40d2ca033a0801b63d45b3b722ef552bad3b4ccb667da350192b61c508cf7b6b5adadc2c8d9a446ef003fb05cba5f30e88e36ec2703b349ca229c2670833900')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d37569b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5')
        pubkey = unhex('79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9bfe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00')
        message = unhex('15777532b0bdd0d1389f636c5f6b9ba734c90af572877e2d272dd078aa1e567cfa80e12928bb542330e8409f3174504107ecd5efac61ae7504dabe2a602ede89e5cca6257a7c77e27a702b3ae39fc769fc54f2395ae6a1178cab4738e543072fc1c177fe71e92e25bf03e4ecb72f47b64d0465aaea4c7fad372536c8ba516a6039c3c2a39f0e4d832be432dfa9a706a6e5c7e19f397964ca4258002f7c0541b590316dbc5622b6b2a6fe7a4abffd96105eca76ea7b98816af0748c10df048ce012d901015a51f189f3888145c03650aa23ce894c3bd889e030d565071c59f409a9981b51878fd6fc110624dcbcde0bf7a69ccce38fabdf86f3bef6044819de11')
        signature = unhex('c650ddbb0601c19ca11439e1640dd931f43c518ea5bea70d3dcde5f4191fe53f00cf966546b72bcc7d58be2b9badef28743954e3a44a23f880e8d4f1cfce2d7a61452d26da05896f0a50da66a239a8a188b6d825b3305ad77b73fbac0836ecc60987fd08527c1a8e80d5823e65cafe2a3d00')
        vector(privkey, pubkey, message, signature)

        privkey = unhex('872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8')
        pubkey = unhex('a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799da08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400')
        message = unhex('6ddf802e1aae4986935f7f981ba3f0351d6273c0a0c22c9c0e8339168e675412a3debfaf435ed651558007db4384b650fcc07e3b586a27a4f7a00ac8a6fec2cd86ae4bf1570c41e6a40c931db27b2faa15a8cedd52cff7362c4e6e23daec0fbc3a79b6806e316efcc7b68119bf46bc76a26067a53f296dafdbdc11c77f7777e972660cf4b6a9b369a6665f02e0cc9b6edfad136b4fabe723d2813db3136cfde9b6d044322fee2947952e031b73ab5c603349b307bdc27bc6cb8b8bbd7bd323219b8033a581b59eadebb09b3c4f3d2277d4f0343624acc817804728b25ab797172b4c5c21a22f9c7839d64300232eb66e53f31c723fa37fe387c7d3e50bdf9813a30e5bb12cf4cd930c40cfb4e1fc622592a49588794494d56d24ea4b40c89fc0596cc9ebb961c8cb10adde976a5d602b1c3f85b9b9a001ed3c6a4d3b1437f52096cd1956d042a597d561a596ecd3d1735a8d570ea0ec27225a2c4aaff26306d1526c1af3ca6d9cf5a2c98f47e1c46db9a33234cfd4d81f2c98538a09ebe76998d0d8fd25997c7d255c6d66ece6fa56f11144950f027795e653008f4bd7ca2dee85d8e90f3dc315130ce2a00375a318c7c3d97be2c8ce5b6db41a6254ff264fa6155baee3b0773c0f497c573f19bb4f4240281f0b1f4f7be857a4e59d416c06b4c50fa09e1810ddc6b1467baeac5a3668d11b6ecaa901440016f389f80acc4db977025e7f5924388c7e340a732e554440e76570f8dd71b7d640b3450d1fd5f0410a18f9a3494f707c717b79b4bf75c98400b096b21653b5d217cf3565c9597456f70703497a078763829bc01bb1cbc8fa04eadc9a6e3f6699587a9e75c94e5bab0036e0b2e711392cff0047d0d6b05bd2a588bc109718954259f1d86678a579a3120f19cfb2963f177aeb70f2d4844826262e51b80271272068ef5b3856fa8535aa2a88b2d41f2a0e2fda7624c2850272ac4a2f561f8f2f7a318bfd5caf9696149e4ac824ad3460538fdc25421beec2cc6818162d06bbed0c40a387192349db67a118bada6cd5ab0140ee273204f628aad1c135f770279a651e24d8c14d75a6059d76b96a6fd857def5e0b354b27ab937a5815d16b5fae407ff18222c6d1ed263be68c95f32d908bd895cd76207ae726487567f9a67dad79abec316f683b17f2d02bf07e0ac8b5bc6162cf94697b3c27cd1fea49b27f23ba2901871962506520c392da8b6ad0d99f7013fbc06c2c17a569500c8a7696481c1cd33e9b14e40b82e79a5f5db82571ba97bae3ad3e0479515bb0e2b0f3bfcd1fd33034efc6245eddd7ee2086ddae2600d8ca73e214e8c2b0bdb2b047c6a464a562ed77b73d2d841c4b34973551257713b753632efba348169abc90a68f42611a40126d7cb21b58695568186f7e569d2ff0f9e745d0487dd2eb997cafc5abf9dd102e62ff66cba87')
        signature = unhex('e301345a41a39a4d72fff8df69c98075a0cc082b802fc9b2b6bc503f926b65bddf7f4c8f1cb49f6396afc8a70abe6d8aef0db478d4c6b2970076c6a0484fe76d76b3a97625d79f1ce240e7c576750d295528286f719b413de9ada3e8eb78ed573603ce30d8bb761785dc30dbc320869e1a00')
        vector(privkey, pubkey, message, signature)

    def testMontgomeryKex(self):
        # Unidirectional tests, consisting of an input random number
        # string and peer public value, giving the expected output
        # shared key. Source: RFC 7748 section 5.2.
        rfc7748s5_2 = [
            ('curve25519',
             'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
             'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
             0xc3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552),
            ('curve25519',
             '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
             'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
             0x95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957),
            ('curve448',
             '3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3',
             '06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086',
             0xce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f),
            ('curve448',
             '203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f',
             '0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db',
             0x884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d),
        ]

        for method, priv, pub, expected in rfc7748s5_2:
            with queued_specific_random_data(unhex(priv)):
                ecdh = ecdh_key_new(method, False)
            key = ecdh_key_getkey(ecdh, unhex(pub))
            self.assertEqual(key, ssh2_mpint(expected))

        # Bidirectional tests, consisting of the input random number
        # strings for both parties, and the expected public values and
        # shared key. Source: RFC 7748 section 6.
        rfc7748s6 = [
            ('curve25519', # section 6.1
             '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
             '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
             '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
             'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
             0x4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742),
            ('curve448', # section 6.2
             '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b',
             '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0',
             '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d',
             '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609',
             0x07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d),
        ]

        for method, apriv, apub, bpriv, bpub, expected in rfc7748s6:
            with queued_specific_random_data(unhex(apriv)):
                alice = ecdh_key_new(method, False)
            with queued_specific_random_data(unhex(bpriv)):
                bob = ecdh_key_new(method, False)
            self.assertEqualBin(ecdh_key_getpublic(alice), unhex(apub))
            self.assertEqualBin(ecdh_key_getpublic(bob), unhex(bpub))
            akey = ecdh_key_getkey(alice, unhex(bpub))
            bkey = ecdh_key_getkey(bob, unhex(apub))
            self.assertEqual(akey, ssh2_mpint(expected))
            self.assertEqual(bkey, ssh2_mpint(expected))

    def testCRC32(self):
        self.assertEqual(crc32_rfc1662("123456789"), 0xCBF43926)
        self.assertEqual(crc32_ssh1("123456789"), 0x2DFD2D88)

        # Source:
        # http://reveng.sourceforge.net/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc
        # which collected these from various sources.
        reveng_tests = [
            '000000001CDF4421',
            'F20183779DAB24',
            '0FAA005587B2C9B6',
            '00FF55111262A032',
            '332255AABBCCDDEEFF3D86AEB0',
            '926B559BA2DE9C',
            'FFFFFFFFFFFFFFFF',
            'C008300028CFE9521D3B08EA449900E808EA449900E8300102007E649416',
            '6173640ACEDE2D15',
        ]
        for vec in map(unhex, reveng_tests):
            # Each of these test vectors can be read two ways. One
            # interpretation is that the last four bytes are the
            # little-endian encoding of the CRC of the rest. (Because
            # that's how the CRC is attached to a string at the
            # sending end.)
            #
            # The other interpretation is that if you CRC the whole
            # string, _including_ the final four bytes, you expect to
            # get the same value for any correct string (because the
            # little-endian encoding matches the way the rest of the
            # string was interpreted as a polynomial in the first
            # place). That's how a receiver is intended to check
            # things.
            #
            # The expected output value is listed in RFC 1662, and in
            # the reveng.sourceforge.net catalogue, as 0xDEBB20E3. But
            # that's because their checking procedure omits the final
            # complement step that the construction procedure
            # includes. Our crc32_rfc1662 function does do the final
            # complement, so we expect the bitwise NOT of that value,
            # namely 0x2144DF1C.
            expected = struct.unpack("<L", vec[-4:])[0]
            self.assertEqual(crc32_rfc1662(vec[:-4]), expected)
            self.assertEqual(crc32_rfc1662(vec), 0x2144DF1C)

    def testHttpDigest(self):
        # RFC 7616 section 3.9.1
        params = ["Mufasa", "Circle of Life", "http-auth@example.org",
                  "GET", "/dir/index.html", "auth",
                  "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
                  "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS", 1,
                  "MD5", False]
        cnonce = b64('f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ')
        with queued_specific_random_data(cnonce):
            self.assertEqual(http_digest_response(*params),
                             b'username="Mufasa", '
                             b'realm="http-auth@example.org", '
                             b'uri="/dir/index.html", '
                             b'algorithm=MD5, '
                             b'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
                             b'nc=00000001, '
                             b'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", '
                             b'qop=auth, '
                             b'response="8ca523f5e9506fed4657c9700eebdbec", '
                             b'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"')

        # And again with all the same details except the hash
        params[9] = "SHA-256"
        with queued_specific_random_data(cnonce):
            self.assertEqual(http_digest_response(*params),
                             b'username="Mufasa", '
                             b'realm="http-auth@example.org", '
                             b'uri="/dir/index.html", '
                             b'algorithm=SHA-256, '
                             b'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
                             b'nc=00000001, '
                             b'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", '
                             b'qop=auth, '
                             b'response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1", '
                             b'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"')

        # RFC 7616 section 3.9.2, using SHA-512-256 (demonstrating
        # that they think it's just a 256-bit truncation of SHA-512,
        # and not the version defined in FIPS 180-4 which also uses
        # a different initial hash state), and username hashing.
        #
        # We don't actually support SHA-512-256 in the top-level proxy
        # client code (see the comment in proxy/cproxy.h). However,
        # this internal http_digest_response function still provides
        # it, simply so that we can run this test case from the RFC,
        # because it's the only provided test case for username
        # hashing, and this confirms that we've got the preimage right
        # for the username hash.
        params = ["J\u00E4s\u00F8n Doe".encode("UTF-8"),
                  "Secret, or not?", "api@example.org",
                  "GET", "/doe.json", "auth",
                  "5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK",
                  "HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", 1,
                  "SHA-512-256", True]
        cnonce = b64('NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v')
        with queued_specific_random_data(cnonce):
            self.assertEqual(http_digest_response(*params),
                             b'username="488869477bf257147b804c45308cd62ac4e25eb717b12b298c79e62dcea254ec", '
                             b'realm="api@example.org", '
                             b'uri="/doe.json", '
                             b'algorithm=SHA-512-256, '
                             b'nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", '
                             b'nc=00000001, '
                             b'cnonce="NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v", '
                             b'qop=auth, '
                             b'response="ae66e67d6b427bd3f120414a82e4acff38e8ecd9101d6c861229025f607a79dd", '
                             b'opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", '
                             b'userhash=true')

    def testAESGCM(self):
        def test(key, iv, plaintext, aad, ciphertext, mac):
            c = ssh_cipher_new('aes{:d}_gcm'.format(8*len(key)))
            m = ssh2_mac_new('aesgcm_{}'.format(impl), c)
            if m is None: return # skip test if HW GCM not available
            c.setkey(key)
            c.setiv(iv + b'\0'*4)
            m.setkey(b'')
            aesgcm_set_prefix_lengths(m, 0, len(aad))

            # Some test cases have plaintext/ciphertext that is not a
            # multiple of the cipher block size. Our MAC
            # implementation supports this, but the cipher
            # implementation expects block-granular input.
            padlen = 15 & -len(plaintext)
            ciphertext_got = c.encrypt(plaintext + b'0' * padlen)[
                :len(plaintext)]

            m.start()
            m.update(aad + ciphertext)
            mac_got = m.genresult()

            self.assertEqualBin(ciphertext_got, ciphertext)
            self.assertEqualBin(mac_got, mac)

            c.setiv(iv + b'\0'*4)

        for impl in get_aesgcm_impls():
            # 'The Galois/Counter Mode of Operation', McGrew and
            # Viega, Appendix B. All the tests except the ones whose
            # IV is the wrong length, because handling that requires
            # an extra evaluation of the polynomial hash, which is
            # never used in an SSH context, so I didn't implement it
            # just for the sake of test vectors.

            # Test Case 1
            test(unhex('00000000000000000000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex(''), unhex(''), unhex(''),
                 unhex('58e2fccefa7e3061367f1d57a4e7455a'))

            # Test Case 2
            test(unhex('00000000000000000000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex('00000000000000000000000000000000'),
                 unhex(''),
                 unhex('0388dace60b6a392f328c2b971b2fe78'),
                 unhex('ab6e47d42cec13bdf53a67b21257bddf'))

            # Test Case 3
            test(unhex('feffe9928665731c6d6a8f9467308308'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b391aafd255'),
                 unhex(''),
                 unhex('42831ec2217774244b7221b784d0d49c'
                       'e3aa212f2c02a4e035c17e2329aca12e'
                       '21d514b25466931c7d8f6a5aac84aa05'
                       '1ba30b396a0aac973d58e091473f5985'),
                 unhex('4d5c2af327cd64a62cf35abd2ba6fab4'))

            # Test Case 4
            test(unhex('feffe9928665731c6d6a8f9467308308'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b39'),
                 unhex('feedfacedeadbeeffeedfacedeadbeef'
                       'abaddad2'),
                 unhex('42831ec2217774244b7221b784d0d49c'
                       'e3aa212f2c02a4e035c17e2329aca12e'
                       '21d514b25466931c7d8f6a5aac84aa05'
                       '1ba30b396a0aac973d58e091'),
                 unhex('5bc94fbc3221a5db94fae95ae7121a47'))

            # Test Case 7
            test(unhex('00000000000000000000000000000000'
                       '0000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex(''), unhex(''), unhex(''),
                 unhex('cd33b28ac773f74ba00ed1f312572435'))

            # Test Case 8
            test(unhex('00000000000000000000000000000000'
                       '0000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex('00000000000000000000000000000000'),
                 unhex(''),
                 unhex('98e7247c07f0fe411c267e4384b0f600'),
                 unhex('2ff58d80033927ab8ef4d4587514f0fb'))

            # Test Case 9
            test(unhex('feffe9928665731c6d6a8f9467308308'
                       'feffe9928665731c'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b391aafd255'),
                 unhex(''),
                 unhex('3980ca0b3c00e841eb06fac4872a2757'
                       '859e1ceaa6efd984628593b40ca1e19c'
                       '7d773d00c144c525ac619d18c84a3f47'
                       '18e2448b2fe324d9ccda2710acade256'),
                 unhex('9924a7c8587336bfb118024db8674a14'))

            # Test Case 10
            test(unhex('feffe9928665731c6d6a8f9467308308'
                       'feffe9928665731c'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b39'),
                 unhex('feedfacedeadbeeffeedfacedeadbeef'
                       'abaddad2'),
                 unhex('3980ca0b3c00e841eb06fac4872a2757'
                       '859e1ceaa6efd984628593b40ca1e19c'
                       '7d773d00c144c525ac619d18c84a3f47'
                       '18e2448b2fe324d9ccda2710'),
                 unhex('2519498e80f1478f37ba55bd6d27618c'))

            # Test Case 13
            test(unhex('00000000000000000000000000000000'
                       '00000000000000000000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex(''), unhex(''), unhex(''),
                 unhex('530f8afbc74536b9a963b4f1c4cb738b'))

            # Test Case 14
            test(unhex('00000000000000000000000000000000'
                       '00000000000000000000000000000000'),
                 unhex('000000000000000000000000'),
                 unhex('00000000000000000000000000000000'),
                 unhex(''),
                 unhex('cea7403d4d606b6e074ec5d3baf39d18'),
                 unhex('d0d1c8a799996bf0265b98b5d48ab919'))

            # Test Case 15
            test(unhex('feffe9928665731c6d6a8f9467308308'
                       'feffe9928665731c6d6a8f9467308308'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b391aafd255'),
                 unhex(''),
                 unhex('522dc1f099567d07f47f37a32a84427d'
                       '643a8cdcbfe5c0c97598a2bd2555d1aa'
                       '8cb08e48590dbb3da7b08b1056828838'
                       'c5f61e6393ba7a0abcc9f662898015ad'),
                 unhex('b094dac5d93471bdec1a502270e3cc6c'))

            # Test Case 16
            test(unhex('feffe9928665731c6d6a8f9467308308'
                       'feffe9928665731c6d6a8f9467308308'),
                 unhex('cafebabefacedbaddecaf888'),
                 unhex('d9313225f88406e5a55909c5aff5269a'
                       '86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525'
                       'b16aedf5aa0de657ba637b39'),
                 unhex('feedfacedeadbeeffeedfacedeadbeef'
                       'abaddad2'),
                 unhex('522dc1f099567d07f47f37a32a84427d'
                       '643a8cdcbfe5c0c97598a2bd2555d1aa'
                       '8cb08e48590dbb3da7b08b1056828838'
                       'c5f61e6393ba7a0abcc9f662'),
                 unhex('76fc6ece0f4e1768cddf8853bb2d551b'))

    def testMLKEM(self):
        # As of 2024-12-04, a set of ML-KEM test vectors live in a git
        # repository at https://github.com/usnistgov/ACVP-Server
        #
        # Within that repository, the two useful files (as of commit
        # 3a7333f638a031c6ed35b6ee31064686eb88c1ec) are:
        # gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        # gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        #
        # The first contains tests of key generation (input randomness
        # and the expected output key). The second contains tests of
        # encapsulation and decapsulation.
        #
        # The full set of test cases is too large to transcribe into
        # here. But you can run them in full by setting the variable
        # names below to local pathnames where those two files can be
        # found.
        keygen_json_path = None
        encapdecap_json_path = None

        def keygen_test(params, d, z, ek_expected, dk_expected):
            ek_got, dk_got = mlkem_keygen_internal(params, d, z)
            self.assertEqualBin(ek_got, ek_expected)
            self.assertEqualBin(dk_got, dk_expected)

        def encaps_test(params, ek, m, c_expected, k_expected):
            success, c_got, k_got = mlkem_encaps_internal(params, ek, m)
            self.assertTrue(success)
            self.assertEqualBin(c_got, c_expected)
            self.assertEqualBin(k_got, k_expected)

        def decaps_test(params, dk, c, k_expected):
            success, k_got = mlkem_decaps(params, dk, c)
            self.assertTrue(success)
            self.assertEqualBin(k_got, k_expected)

        if keygen_json_path is not None:
            with open(keygen_json_path) as fh:
                keygen_json_data = json.load(fh)
            for testgroup in keygen_json_data['testGroups']:
                # Convert "ML-KEM-768" from the JSON to "mlkem768"
                params = testgroup['parameterSet'].lower().replace('-', '')
                for testcase in testgroup['tests']:
                    with self.subTest(testgroup=testgroup['tgId'],
                                      testcase=testcase['tcId']):
                        keygen_test(
                            params,
                            unhex(testcase['d']), unhex(testcase['z']),
                            unhex(testcase['ek']), unhex(testcase['dk']))

        if encapdecap_json_path is not None:
            with open(encapdecap_json_path) as fh:
                encapdecap_json_data = json.load(fh)
            for testgroup in encapdecap_json_data['testGroups']:
                params = testgroup['parameterSet'].lower().replace('-', '')
                for testcase in testgroup['tests']:
                    with self.subTest(testgroup=testgroup['tgId'],
                                      testcase=testcase['tcId']):
                        ek = unhex(testcase['ek'] if 'ek' in testcase
                                   else testgroup['ek'])
                        dk = unhex(testcase['dk'] if 'dk' in testcase
                                   else testgroup['dk'])
                        c = unhex(testcase['c'])
                        k = unhex(testcase['k'])
                        if testgroup["function"] == "encapsulation":
                            # This is a full test that encapsulates a
                            # key, decapsulates it at the other end,
                            # and checks both sides end up with the
                            # same shared secret.
                            m = unhex(testcase['m'])
                            encaps_test(params, ek, m, c, k)

                        # All tests include decapsulation. The ones
                        # that don't also include encapsulation might
                        # provide _bad_ ciphertexts, to test the
                        # implicit rejection system.
                        decaps_test(params, dk, c, k)

        # We replicate a small number of those test cases here, for
        # ongoing checks that nothing has broken.
        # Keygen test group 1, test case 1
        keygen_test('mlkem512',
                    d=unhex('2CB843A02EF02EE109305F39119FABF49AB90A57FFECB3A0E75E179450F52761'),
                    z=unhex('84CC9121AE56FBF39E67ADBD83AD2D3E3BB80843645206BDD9F2F629E3CC49B7'),
                    ek_expected=unhex('A32439F85A3C21D21A71B9B92A9B64EA0AB84312C77023694FD64EAAB907A43539DDB27BA0A853CC9069EAC8508C653E600B2AC018381B4BB4A879ACDAD342F91179CA8249525CB1968BBE52F755B7F5B43D6663D7A3BF0F3357D8A21D15B52DB3818ECE5B402A60C993E7CF436487B8D2AE91E6C5B88275E75824B0007EF3123C0AB51B5CC61B9B22380DE66C5B20B060CBB986F8123D94060049CDF8036873A7BE109444A0A1CD87A48CAE54192484AF844429C1C58C29AC624CD504F1C44F1E1347822B6F221323859A7F6F754BFE710BDA60276240A4FF2A5350703786F5671F449F20C2A95AE7C2903A42CB3B303FF4C427C08B11B4CD31C418C6D18D0861873BFA0332F11271552ED7C035F0E4BC428C43720B39A65166BA9C2D3D770E130360CC2384E83095B1A159495533F116C7B558B650DB04D5A26EAAA08C3EE57DE45A7F88C6A3CEB24DC5397B88C3CEF003319BB0233FD692FDA1524475B351F3C782182DECF590B7723BE400BE14809C44329963FC46959211D6A623339537848C251669941D90B130258ADF55A720A724E8B6A6CAE3C2264B1624CCBE7B456B30C8C7393294CA5180BC837DD2E45DBD59B6E17B24FE93052EB7C43B27AC3DC249CA0CBCA4FB5897C0B744088A8A0779D32233826A01DD6489952A4825E5358A700BE0E179AC197710D83ECC853E52695E9BF87BB1F6CBD05B02D4E679E3B88DD483B0749B11BD37B383DCCA71F9091834A1695502C4B95FC9118C1CFC34C84C2265BBBC563C282666B60AE5C7F3851D25ECBB5021CC38CB73EB6A3411B1C29046CA66540667D136954460C6FCBC4BC7C049BB047FA67A63B3CC1111C1D8AC27E8058BCCA4A15455858A58358F7A61020BC9C4C17F8B95C268CCB404B9AAB4A272A21A70DAF6B6F15121EE01C156A354AA17087E07702EAB38B3241FDB553F657339D5E29DC5D91B7A5A828EE959FEBB90B07229F6E49D23C3A190297042FB43986955B69C28E1016F77A58B431514D21B888899C3608276081B75F568097CDC1748F32307885815F3AEC9651819AA6873D1A4EB83B1953843B93422519483FEF0059D36BB2DB1F3D468FB068C86E8973733C398EAF00E1702C6734AD8EB3B'),
                    dk_expected=unhex('7FE4206F26BEDB64C1ED0009615245DC98483F663ACC617E65898D596A8836C49FBD3B4A849759AA1546BDA835CAF175642C28280892A7878CC318BCC75B834CB29FDF5360D7F982A52C88AE914DBF02B58BEB8BA887AE8FAB5EB78731C6757805471EBCEC2E38DB1F4B8310D288920D8A492795A390A74BCD55CD8557B4DAABA82C28CB3F152C5231196193A66A8CCF34B80E1F6942C32BCFF96A6E3CF3939B7B942498CC5E4CB8E8468E702759852AA229C0257F02982097338607C0F0F45446FAB4267993B8A5908CAB9C46780134804AE18815B1020527A222EC4B39A3194E661737791714122662D8B9769F6C67DE625C0D483C3D420FF1BB889A727E756281513A70047648D29C0C30F9BE52EC0DEB977CF0F34FC2078483456964743410638C57B5539577BF85669078C356B3462E9FA5807D49591AFA41C1969F65E3405CB64DDF163F26734CE348B9CF4567A33A5969EB326CFB5ADC695DCA0C8B2A7B1F4F404CC7A0981E2CC24C1C23D16AA9B4392415E26C22F4A934D794C1FB4E5A67051123CCD153764DEC99D553529053C3DA550BCEA3AC54136A26A676D2BA8421067068C6381C2A62A727C933702EE5804A31CA865A45588FB74DE7E2223D88C0608A16BFEC4FAD6752DB56B48B8872BF26BA2FFA0CEDE5343BE8143689265E065F41A6925B86C892E62EB0772734F5A357C75CA1AC6DF78AB1B8885AD0819615376D33EBB98F8733A6755803D977BF51C12740424B2B49C28382A6917CBFA034C3F126A38C216C03C35770AD481B9084B5588DA65FF118A74F932C7E537ABE5863FB29A10C09701B441F8399C1F8A637825ACEA3E93180574FDEB88076661AB46951716A500184A040557266598CAF76105E1C1870B43969C3BCC1A04927638017498BB62CAFD3A6B082B7BF7A23450E191799619B925112D072025CA888548C791AA42251504D5D1C1CDDB213303B049E7346E8D83AD587836F35284E109727E66BBCC9521FE0B191630047D158F75640FFEB5456072740021AFD15A45469C583829DAAC8A7DEB05B24F0567E4317B3E3B33389B5C5F8B04B099FB4D103A32439F85A3C21D21A71B9B92A9B64EA0AB84312C77023694FD64EAAB907A43539DDB27BA0A853CC9069EAC8508C653E600B2AC018381B4BB4A879ACDAD342F91179CA8249525CB1968BBE52F755B7F5B43D6663D7A3BF0F3357D8A21D15B52DB3818ECE5B402A60C993E7CF436487B8D2AE91E6C5B88275E75824B0007EF3123C0AB51B5CC61B9B22380DE66C5B20B060CBB986F8123D94060049CDF8036873A7BE109444A0A1CD87A48CAE54192484AF844429C1C58C29AC624CD504F1C44F1E1347822B6F221323859A7F6F754BFE710BDA60276240A4FF2A5350703786F5671F449F20C2A95AE7C2903A42CB3B303FF4C427C08B11B4CD31C418C6D18D0861873BFA0332F11271552ED7C035F0E4BC428C43720B39A65166BA9C2D3D770E130360CC2384E83095B1A159495533F116C7B558B650DB04D5A26EAAA08C3EE57DE45A7F88C6A3CEB24DC5397B88C3CEF003319BB0233FD692FDA1524475B351F3C782182DECF590B7723BE400BE14809C44329963FC46959211D6A623339537848C251669941D90B130258ADF55A720A724E8B6A6CAE3C2264B1624CCBE7B456B30C8C7393294CA5180BC837DD2E45DBD59B6E17B24FE93052EB7C43B27AC3DC249CA0CBCA4FB5897C0B744088A8A0779D32233826A01DD6489952A4825E5358A700BE0E179AC197710D83ECC853E52695E9BF87BB1F6CBD05B02D4E679E3B88DD483B0749B11BD37B383DCCA71F9091834A1695502C4B95FC9118C1CFC34C84C2265BBBC563C282666B60AE5C7F3851D25ECBB5021CC38CB73EB6A3411B1C29046CA66540667D136954460C6FCBC4BC7C049BB047FA67A63B3CC1111C1D8AC27E8058BCCA4A15455858A58358F7A61020BC9C4C17F8B95C268CCB404B9AAB4A272A21A70DAF6B6F15121EE01C156A354AA17087E07702EAB38B3241FDB553F657339D5E29DC5D91B7A5A828EE959FEBB90B07229F6E49D23C3A190297042FB43986955B69C28E1016F77A58B431514D21B888899C3608276081B75F568097CDC1748F32307885815F3AEC9651819AA6873D1A4EB83B1953843B93422519483FEF0059D36BB2DB1F3D468FB068C86E8973733C398EAF00E1702C6734AD8EB3B620130D6C2B8C904A3BB9307BE5103F8D814505FB6A60AF7937EA6CAA117315E84CC9121AE56FBF39E67ADBD83AD2D3E3BB80843645206BDD9F2F629E3CC49B7'))
        # Keygen test group 2, test case 26
        keygen_test('mlkem768',
                    d=unhex('E34A701C4C87582F42264EE422D3C684D97611F2523EFE0C998AF05056D693DC'),
                    z=unhex('A85768F3486BD32A01BF9A8F21EA938E648EAE4E5448C34C3EB88820B159EEDD'),
                    ek_expected=unhex('6D14A071F7CC452558D5E71A7B087062ECB1386844588246126402B1FA1637733CD5F60CC84BCB646A7892614D7C51B1C7F1A2799132F13427DC482158DA254470A59E00A4E49686FDC077559367270C2153F11007592C9C4310CF8A12C6A8713BD6BB51F3124F989BA0D54073CC242E0968780B875A869EFB851586B9A868A384B9E6821B201B932C455369A739EC22569C977C212B381871813656AF5B567EF893B584624C863A259000F17B254B98B185097C50EBB68B244342E05D4DE520125B8E1033B1436093ACE7CE8E71B458D525673363045A3B3EEA9455428A398705A42327ADB3774B7057F42B017EC0739A983F19E8214D09195FA24D2D571DB73C19A6F8460E50830D415F627B88E94A7B153791A0C0C7E9484C74D53C714889F0E321B6660A532A5BC0E557FBCA35E29BC611200ED3C633077A4D873C5CC67006B753BF6D6B7AF6CA402AB618236C0AFFBC801F8222FBC36CE0984E2B18C944BBCBEF03B1E1361C1F44B0D734AFB1566CFF8744DA8B9943D6B45A3C09030702CA201FFE20CB7EC5B0D4149EE2C28E8B23374F471B57150D0EC9336261A2D5CB84A3ACACC4289473A4C0ABC617C9ABC178734434C82E1685588A5C2EA2678F6B3C2228733130C466E5B86EF491153E48662247B875D201020B566B81B64D839AB4633BAA8ACE202BAAB4496297F9807ADBBB1E332C6F8022B2A18CFDD4A82530B6D3F007C3353898D966CC2C21CB4244BD00443F209870ACC42BC33068C724EC17223619C1093CCA6AEB29500664D1225036B4B81091906969481F1C723C140B9D6C168F5B64BEA69C5FD6385DF7364B8723BCC85E038C7E464A900D68A2127818994217AEC8BDB39A970A9963DE93688E2AC82ABCC22FB9277BA22009E878381A38163901C7D4C85019538D35CAAE9C41AF8C929EE20BB08CA619E72C2F2262C1C9938572551AC02DC9268FBCC35D79011C3C090AD40A4F111C9BE55C427EB796C1932D8673579AF1B4C638B0944489012A2559A3B02481B01AC30BA8960F80C0C2B3947D36A12C080498BEE448716C973416C8242804A3DA099EE137B0BA90FE4A5C6A89200276A0CFB643EC2C56A2D708D7B4373E44C1502A763A600586E6CDA6273897D44448287DC2E602DC39200BF6166236559FD12A60892AEB153DD651BB469910B4B34669F91DA8654D1EB72EB6E02800B3B0A7D0A48C836854D3A83E65569CB7230BB44F3F143A6DEC5F2C39AB90F274F2088BD3D6A6FCA0070273BEDC84777FB52E3C558B0AE06183D5A48D452F68E15207F861627ACA14279630F82EC3A0CA078633B600AFA79743A600215BE5637458CE2CE8AFF5A08EB5017B2C766577479F8DC6BF9F5CC75089932161B96CEA406620AEDB630407F7687EBBB4814C7981637A48A90DE68031E062A7AF7612B4F5C7A6DA86BD136529E64295A5613EA73BD3D4448CB81F243135C0A660BEB9C17E651DEF469A7D90A15D3481090BCBF227012328941FA46F39C5006AD93D458AA6ADD655862B418C3094F551460DF2153A5810A7DA74F0614C2588BE49DC6F5E88154642BD1D3762563326433507156A57C57694BDD26E7A246FEB723AED67B04887C8E476B48CAB59E5362F26A9EF50C2BC80BA146226216FE62968A60D04E8C170D741C7A2B0E1ABDAC968'),
                    dk_expected=unhex('98A1B2DA4A65CFB5845EA7311E6A06DB731F1590C41EE74BA10782715B35A3102DF637872BE65BAB37A1DE2511D703C70247B35EF27435485024D93FD9E77C43804F371749BA00B20A8C5C588BC9ABE068AEAAA938517EBFE53B6B663282903DCD189736D7296816C733A1C77C6375E5397C0F189BBFE47643A61F58F8A3C6911BE4611A8C7BC050021163D0A404DC14065748FF29BE60D2B9FDCC8FFD98C587F38C67115786464BDB342B17E897D64617CBFB117973A5458977A7D7617A1B4D83BA03C611138A4673B1EB34B078033F97CFFE80C146A26943F842B976327BF1CBC60119525BB9A3C03493349000DD8F51BA21A2E92361762324600E0C13AAA6CB69BFB24276483F6B02421259B7585263C1A028D682C508BBC2801A56E98B8F620B0483D79B5AD8585AC0A475BAC77865194196338791B7985A05D109395CCA8932722A91950D37E12B891420A52B62CBFA815DF6174CE00E68BCA75D4838CA280F713C7E6924AFD95BAA0D01ADA637B158347034C0AB1A7183331A820ACBCB83193A1A94C8F7E384AED0C35ED3CB3397BB638086E7A35A6408A3A4B90CE953707C19BC46C3B2DA3B2EE32319C56B928032B5ED1256D0753D341423E9DB139DE7714FF075CAF58FD9F57D1A54019B5926406830DAE29A875302A81256F4D6CF5E74034EA614BF70C2764B20C9589CDB5C25761A04E58292907C578A94A35836BEE3112DC2C3AE2192C9DEAA304B29C7FEA1BDF47B3B6BCBA2C0E55C9CDB6DE7149E9CB17917718F12C8032DE1ADE0648D405519C70719BECC701845CF9F4B912FE71983CA34F9018C7CA7BB2F6C5D7F8C5B297359EC75209C2543FF11C4244977C5969524EC454D44C323FCCA94ACAC273A0EC49B4A8A585BCE7A5B305C04C3506422580357016A850C3F7EE17205A77B291C7731C9836C02AEE5406F63C6A07A214382AA15336C05D1045588107645EA7DE6870FC0E55E1540974301C42EC14105518680F688ABE4CE453738FE471B87FC31F5C68A39E68AF51B0240B90E0364B04BAC43D6FB68AB65AE028B62BD683B7D28AD38806BEE725B5B2416A8D79C16EC2A99EA4A8D92A2F5052E67F97352289761C5C39FC5C742E9C0A740CA59FC0182F709D01B5187F00063DAAB397596EEA4A31BDBCBD4C1BB0C55BE7C6850FDA9326B353E288C5013226C3C3923A791609E8002E73A5F7B6BB4A877B1FDF53BB2BAB3DD424D31BBB448E609A66B0E343C286E8760312B6D37AA5201D21F53503D88389ADCA21C70FB6C0FC9C69D6616C9EA3780E35565C0C97C15179C95343ECC5E1C2A24DE4699F6875EA2FA2DD3E357BC43914795207E026B850A2237950C108A512FC88C22488112607088185FB0E09C2C4197A83687266BAB2E583E21C40F4CC008FE652804D8223F1520A90B0D5385C7553CC767C58D120CCD3EF5B5D1A6CD7BC00DFF1321B2F2C432B64EFB8A3F5D0064B3F34293026C851C2DED68B9DFF4A28F6A8D225535E0477084430CFFDA0AC0552F9A212785B749913A06FA2274C0D15BAD325458D323EF6BAE13C0010D525C1D5269973AC29BDA7C983746918BA0E002588E30375D78329E6B8BA8C4462A692FB6083842B8C8C92C60F252726D14A071F7CC452558D5E71A7B087062ECB1386844588246126402B1FA1637733CD5F60CC84BCB646A7892614D7C51B1C7F1A2799132F13427DC482158DA254470A59E00A4E49686FDC077559367270C2153F11007592C9C4310CF8A12C6A8713BD6BB51F3124F989BA0D54073CC242E0968780B875A869EFB851586B9A868A384B9E6821B201B932C455369A739EC22569C977C212B381871813656AF5B567EF893B584624C863A259000F17B254B98B185097C50EBB68B244342E05D4DE520125B8E1033B1436093ACE7CE8E71B458D525673363045A3B3EEA9455428A398705A42327ADB3774B7057F42B017EC0739A983F19E8214D09195FA24D2D571DB73C19A6F8460E50830D415F627B88E94A7B153791A0C0C7E9484C74D53C714889F0E321B6660A532A5BC0E557FBCA35E29BC611200ED3C633077A4D873C5CC67006B753BF6D6B7AF6CA402AB618236C0AFFBC801F8222FBC36CE0984E2B18C944BBCBEF03B1E1361C1F44B0D734AFB1566CFF8744DA8B9943D6B45A3C09030702CA201FFE20CB7EC5B0D4149EE2C28E8B23374F471B57150D0EC9336261A2D5CB84A3ACACC4289473A4C0ABC617C9ABC178734434C82E1685588A5C2EA2678F6B3C2228733130C466E5B86EF491153E48662247B875D201020B566B81B64D839AB4633BAA8ACE202BAAB4496297F9807ADBBB1E332C6F8022B2A18CFDD4A82530B6D3F007C3353898D966CC2C21CB4244BD00443F209870ACC42BC33068C724EC17223619C1093CCA6AEB29500664D1225036B4B81091906969481F1C723C140B9D6C168F5B64BEA69C5FD6385DF7364B8723BCC85E038C7E464A900D68A2127818994217AEC8BDB39A970A9963DE93688E2AC82ABCC22FB9277BA22009E878381A38163901C7D4C85019538D35CAAE9C41AF8C929EE20BB08CA619E72C2F2262C1C9938572551AC02DC9268FBCC35D79011C3C090AD40A4F111C9BE55C427EB796C1932D8673579AF1B4C638B0944489012A2559A3B02481B01AC30BA8960F80C0C2B3947D36A12C080498BEE448716C973416C8242804A3DA099EE137B0BA90FE4A5C6A89200276A0CFB643EC2C56A2D708D7B4373E44C1502A763A600586E6CDA6273897D44448287DC2E602DC39200BF6166236559FD12A60892AEB153DD651BB469910B4B34669F91DA8654D1EB72EB6E02800B3B0A7D0A48C836854D3A83E65569CB7230BB44F3F143A6DEC5F2C39AB90F274F2088BD3D6A6FCA0070273BEDC84777FB52E3C558B0AE06183D5A48D452F68E15207F861627ACA14279630F82EC3A0CA078633B600AFA79743A600215BE5637458CE2CE8AFF5A08EB5017B2C766577479F8DC6BF9F5CC75089932161B96CEA406620AEDB630407F7687EBBB4814C7981637A48A90DE68031E062A7AF7612B4F5C7A6DA86BD136529E64295A5613EA73BD3D4448CB81F243135C0A660BEB9C17E651DEF469A7D90A15D3481090BCBF227012328941FA46F39C5006AD93D458AA6ADD655862B418C3094F551460DF2153A5810A7DA74F0614C2588BE49DC6F5E88154642BD1D3762563326433507156A57C57694BDD26E7A246FEB723AED67B04887C8E476B48CAB59E5362F26A9EF50C2BC80BA146226216FE62968A60D04E8C170D741C7A2B0E1ABDAC968E29020839D052FA372585627F8B59EE312AE414C979D825F06A6929A79625718A85768F3486BD32A01BF9A8F21EA938E648EAE4E5448C34C3EB88820B159EEDD'))
        # Keygen test group 3, test case 51
        keygen_test('mlkem1024',
                    d=unhex('49AC8B99BB1E6A8EA818261F8BE68BDEAA52897E7EC6C40B530BC760AB77DCE3'),
                    z=unhex('99E3246884181F8E1DD44E0C7629093330221FD67D9B7D6E1510B2DBAD8762F7'),
                    ek_expected=unhex('A04184D4BC7B532A0F70A54D7757CDE6175A6843B861CB2BC4830C0012554CFC5D2C8A2027AA3CD967130E9B96241B11C4320C7649CC23A71BAFE691AFC08E680BCEF42907000718E4EACE8DA28214197BE1C269DA9CB541E1A3CE97CFADF9C6058780FE6793DBFA8218A2760B802B8DA2AA271A38772523A76736A7A31B9D3037AD21CEBB11A472B8792EB17558B940E70883F264592C689B240BB43D5408BF446432F412F4B9A5F6865CC252A43CF40A320391555591D67561FDD05353AB6B019B3A08A73353D51B6113AB2FA51D975648EE254AF89A230504A236A4658257740BDCBBE1708AB022C3C588A410DB3B9C308A06275BDF5B4859D3A2617A295E1A22F90198BAD0166F4A943417C5B831736CB2C8580ABFDE5714B586ABEEC0A175A08BC710C7A2895DE93AC438061BF7765D0D21CD418167CAF89D1EFC3448BCBB96D69B3E010C82D15CAB6CACC6799D3639669A5B21A633C865F8593B5B7BC800262BB837A924A6C5440E4FC73B41B23092C3912F4C6BEBB4C7B4C62908B03775666C22220DF9C88823E344C7308332345C8B795D34E8C051F21F5A21C214B69841358709B1C305B32CC2C3806AE9CCD3819FFF4507FE520FBFC27199BC23BE6B9B2D2AC1717579AC769279E2A7AAC68A371A47BA3A7DBE016F14E1A727333663C4A5CD1A0F8836CF7B5C49AC51485CA60345C990E06888720003731322C5B8CD5E6907FDA1157F468FD3FC20FA8175EEC95C291A262BA8C5BE990872418930852339D88A19B37FEFA3CFE82175C224407CA414BAEB37923B4D2D83134AE154E490A9B45A0563B06C953C3301450A2176A07C614A74E3478E48509F9A60AE945A8EBC7815121D90A3B0E07091A096CF02C57B25BCA58126AD0C629CE166A7EDB4B33221A0D3F72B85D562EC698B7D0A913D73806F1C5C87B38EC003CB303A3DC51B4B35356A67826D6EDAA8FEB93B98493B2D1C11B676A6AD9506A1AAAE13A824C7C08D1C6C2C4DBA9642C76EA7F6C8264B64A23CCCA9A74635FCBF03E00F1B5722B214376790793B2C4F0A13B5C40760B4218E1D2594DCB30A70D9C1782A5DD30576FA4144BFC8416EDA8118FC6472F56A979586F33BB070FB0F1B0B10BC4897EBE01BCA3893D4E16ADB25093A7417D0708C83A26322E22E6330091E30152BF823597C04CCF4CFC7331578F43A2726CCB428289A90C863259DD180C5FF142BEF41C7717094BE07856DA2B140FA67710967356AA47DFBC8D255B4722AB86D439B7E0A6090251D2D4C1ED5F20BBE6807BF65A90B7CB2EC0102AF02809DC9AC7D0A3ABC69C18365BCFF59185F33996887746185906C0191AED4407E139446459BE29C6822717644353D24AB6339156A9C424909F0A9025BB74720779BE43F16D81C8CC666E99710D8C68BB5CC4E12F314E925A551F09CC59003A1F88103C254BB978D75F394D3540E31E771CDA36E39EC54A62B5832664D821A72F1E6AFBBA27F84295B2694C498498E812BC8E9378FE541CEC5891B25062901CB7212E3CDC46179EC5BCEC10BC0B9311DE05074290687FD6A5392671654284CD9C8CC3EBA80EB3B662EB53EB75116704A1FEB5C2D056338532868DDF24EB8992AB8565D9E490CADF14804360DAA90718EAB616BAB0765D33987B47EFB6599C5563235E61E4BE670E97955AB292D9732CB8930948AC82DF230AC72297A23679D6B94C17F1359483254FEDC2F05819F0D069A443B78E3FC6C3EF4714B05A3FCA81CBBA60242A7060CD885D8F39981BB18092B23DAA59FD9578388688A09BBA079BC809A54843A60385E2310BBCBCC0213CE3DFAAB33B47F9D6305BC95C6107813C585C4B657BF30542833B14949F573C0612AD524BAAE69590C1277B86C286571BF66B3CFF46A3858C09906A794DF4A06E9D4B0A2E43F10F72A6C6C47E5646E2C799B71C33ED2F01EEB45938EB7A4E2E2908C53558A540D350369FA189C616943F7981D7618CF02A5B0A2BCC422E857D1A47871253D08293C1C179BCDC0437069107418205FDB9856623B8CA6B694C96C084B17F13BB6DF12B2CFBBC2B0E0C34B00D0FCD0AECFB27924F6984E747BE2A09D83A8664590A8077331491A4F7D720843F23E652C6FA840308DB4020337AAD37967034A9FB523B67CA70330F02D9EA20C1E84CB8E5757C9E1896B60581441ED618AA5B26DA56C0A5A73C4DCFD755E610B4FC81FF84E21'),
                    dk_expected=unhex('8C8B3722A82E550565521611EBBC63079944C9B1ABB3B0020FF12F631891A9C468D3A67BF6271280DA58D03CB042B3A461441637F929C273469AD15311E910DE18CB9537BA1BE42E98BB59E498A13FD440D0E69EE832B45CD95C382177D67096A18C07F1781663651BDCAC90DEDA3DDD143485864181C91FA2080F6DAB3F86204CEB64A7B4446895C03987A031CB4B6D9E0462FDA829172B6C012C638B29B5CD75A2C930A5596A3181C33A22D574D30261196BC350738D4FD9183A763336243ACED99B3221C71D8866895C4E52C119BF3280DAF80A95E15209A795C4435FBB3570FDB8AA9BF9AEFD43B094B781D5A81136DAB88B8799696556FEC6AE14B0BB8BE4695E9A124C2AB8FF4AB1229B8AAA8C6F41A60C34C7B56182C55C2C685E737C6CA00A23FB8A68C1CD61F30D3993A1653C1675AC5F0901A7160A73966408B8876B715396CFA4903FC69D60491F8146808C97CD5C533E71017909E97B835B86FF847B42A696375435E006061CF7A479463272114A89EB3EAF2246F0F8C104A14986828E0AD20420C9B37EA23F5C514949E77AD9E9AD12290DD1215E11DA274457AC86B1CE6864B122677F3718AA31B02580E64317178D38F25F609BC6C55BC374A1BF78EA8ECC219B30B74CBB3272A599238C93985170048F176775FB19962AC3B135AA59DB104F7114DBC2C2D42949ADECA6A85B323EE2B2B23A77D9DB235979A8E2D67CF7D2136BBBA71F269574B38888E1541340C19284074F9B7C8CF37EB01384E6E3822EC4882DFBBEC4E6098EF2B2FC177A1F0BCB65A57FDAA89315461BEB7885FB68B3CD096EDA596AC0E61DD7A9C507BC6345E0827DFCC8A3AC2DCE51AD731AA0EB932A6D0983992347CBEB3CD0D9C9719797CC21CF0062B0AD94CAD734C63E6B5D859CBE19F0368245351BF464D7505569790D2BB724D8659A9FEB1C7C473DC4D061E29863A2714BAC42ADCD1A8372776556F7928A7A44E94B6A25322D03C0A1622A7FD261522B7358F085BDFB60758762CB901031901B5EECF4920C81020A9B1781BCB9DD19A9DFB66458E7757C52CEC75B4BA740A24099CB56BB60A76B6901AA3E0169C9E83496D73C4C99435A28D613E97A1177F58B6CC595D3B2331E9CA7B57B74DC2C5277D26F2FE19240A55C35D6CFCA26C73E9A2D7C980D97960AE1A04698C16B398A5F20C35A0914145CE1674B71ABC6066A909A3E4B911E69D5A849430361F731B07246A6329B52361904225082D0AAC5B21D6B34862481A890C3C360766F04263603A6B73E802B1F70B2EB00046836B8F493BF10B90B8737C6C548449B294C47253BE26CA72336A632063AD3D0B48C8B0F4A34447EF13B764020DE739EB79ABA20E2BE1951825F293BEDD1089FCB0A91F560C8E17CDF52541DC2B81F972A7375B201F10C08D9B5BC8B95100054A3D0AAFF89BD08D6A0E7F2115A435231290460C9AD435A3B3CF35E52091EDD1890047BCC0AABB1ACEBC75F4A32BC1451ACC4969940788E89412188946C9143C5046BD1B458DF617C5DF533B052CD6038B7754034A23C2F7720134C7B4EACE01FAC0A2853A9285847ABBD06A3343A778AC6062E458BC5E61ECE1C0DE0206E6FE8A84034A7C5F1B005FB0A584051D3229B86C909AC5647B3D75569E05A88279D80E5C30F574DC327512C6BBE8101239EC62861F4BE67B05B9CDA9C545C13E7EB53CFF260AD9870199C21F8C63D64F0458A7141285023FEB829290872389644B0C3B73AC2C8E121A29BB1C43C19A233D56BED82740EB021C97B8EBBA40FF328B541760FCC372B52D3BC4FCBC06F424EAF253804D4CB46F41FF254C0C5BA483B44A87C219654555EC7C163C79B9CB760A2AD9BB722B93E0C28BD4B1685949C496EAB1AFF90919E3761B346838ABB2F01A91E554375AFDAAAF3826E6DB79FE7353A7A578A7C0598CE28B6D9915214236BBFFA6D45B6376A07924A39A7BE818286715C8A3C110CD76C02E0417AF138BDB95C3CCA798AC809ED69CFB672B6FDDC24D89C06A6558814AB0C21C62B2F84C0E3E0803DB337A4E0C7127A6B4C8C08B1D1A76BF07EB6E5B5BB47A16C74BC548375FB29CD789A5CFF91BDBD071859F4846E355BB0D29484E264DFF36C9177A7ACA78908879695CA87F25436BC12630724BB22F0CB64897FE5C41195280DA04184D4BC7B532A0F70A54D7757CDE6175A6843B861CB2BC4830C0012554CFC5D2C8A2027AA3CD967130E9B96241B11C4320C7649CC23A71BAFE691AFC08E680BCEF42907000718E4EACE8DA28214197BE1C269DA9CB541E1A3CE97CFADF9C6058780FE6793DBFA8218A2760B802B8DA2AA271A38772523A76736A7A31B9D3037AD21CEBB11A472B8792EB17558B940E70883F264592C689B240BB43D5408BF446432F412F4B9A5F6865CC252A43CF40A320391555591D67561FDD05353AB6B019B3A08A73353D51B6113AB2FA51D975648EE254AF89A230504A236A4658257740BDCBBE1708AB022C3C588A410DB3B9C308A06275BDF5B4859D3A2617A295E1A22F90198BAD0166F4A943417C5B831736CB2C8580ABFDE5714B586ABEEC0A175A08BC710C7A2895DE93AC438061BF7765D0D21CD418167CAF89D1EFC3448BCBB96D69B3E010C82D15CAB6CACC6799D3639669A5B21A633C865F8593B5B7BC800262BB837A924A6C5440E4FC73B41B23092C3912F4C6BEBB4C7B4C62908B03775666C22220DF9C88823E344C7308332345C8B795D34E8C051F21F5A21C214B69841358709B1C305B32CC2C3806AE9CCD3819FFF4507FE520FBFC27199BC23BE6B9B2D2AC1717579AC769279E2A7AAC68A371A47BA3A7DBE016F14E1A727333663C4A5CD1A0F8836CF7B5C49AC51485CA60345C990E06888720003731322C5B8CD5E6907FDA1157F468FD3FC20FA8175EEC95C291A262BA8C5BE990872418930852339D88A19B37FEFA3CFE82175C224407CA414BAEB37923B4D2D83134AE154E490A9B45A0563B06C953C3301450A2176A07C614A74E3478E48509F9A60AE945A8EBC7815121D90A3B0E07091A096CF02C57B25BCA58126AD0C629CE166A7EDB4B33221A0D3F72B85D562EC698B7D0A913D73806F1C5C87B38EC003CB303A3DC51B4B35356A67826D6EDAA8FEB93B98493B2D1C11B676A6AD9506A1AAAE13A824C7C08D1C6C2C4DBA9642C76EA7F6C8264B64A23CCCA9A74635FCBF03E00F1B5722B214376790793B2C4F0A13B5C40760B4218E1D2594DCB30A70D9C1782A5DD30576FA4144BFC8416EDA8118FC6472F56A979586F33BB070FB0F1B0B10BC4897EBE01BCA3893D4E16ADB25093A7417D0708C83A26322E22E6330091E30152BF823597C04CCF4CFC7331578F43A2726CCB428289A90C863259DD180C5FF142BEF41C7717094BE07856DA2B140FA67710967356AA47DFBC8D255B4722AB86D439B7E0A6090251D2D4C1ED5F20BBE6807BF65A90B7CB2EC0102AF02809DC9AC7D0A3ABC69C18365BCFF59185F33996887746185906C0191AED4407E139446459BE29C6822717644353D24AB6339156A9C424909F0A9025BB74720779BE43F16D81C8CC666E99710D8C68BB5CC4E12F314E925A551F09CC59003A1F88103C254BB978D75F394D3540E31E771CDA36E39EC54A62B5832664D821A72F1E6AFBBA27F84295B2694C498498E812BC8E9378FE541CEC5891B25062901CB7212E3CDC46179EC5BCEC10BC0B9311DE05074290687FD6A5392671654284CD9C8CC3EBA80EB3B662EB53EB75116704A1FEB5C2D056338532868DDF24EB8992AB8565D9E490CADF14804360DAA90718EAB616BAB0765D33987B47EFB6599C5563235E61E4BE670E97955AB292D9732CB8930948AC82DF230AC72297A23679D6B94C17F1359483254FEDC2F05819F0D069A443B78E3FC6C3EF4714B05A3FCA81CBBA60242A7060CD885D8F39981BB18092B23DAA59FD9578388688A09BBA079BC809A54843A60385E2310BBCBCC0213CE3DFAAB33B47F9D6305BC95C6107813C585C4B657BF30542833B14949F573C0612AD524BAAE69590C1277B86C286571BF66B3CFF46A3858C09906A794DF4A06E9D4B0A2E43F10F72A6C6C47E5646E2C799B71C33ED2F01EEB45938EB7A4E2E2908C53558A540D350369FA189C616943F7981D7618CF02A5B0A2BCC422E857D1A47871253D08293C1C179BCDC0437069107418205FDB9856623B8CA6B694C96C084B17F13BB6DF12B2CFBBC2B0E0C34B00D0FCD0AECFB27924F6984E747BE2A09D83A8664590A8077331491A4F7D720843F23E652C6FA840308DB4020337AAD37967034A9FB523B67CA70330F02D9EA20C1E84CB8E5757C9E1896B60581441ED618AA5B26DA56C0A5A73C4DCFD755E610B4FC81FF84E21D2E574DFD8CD0AE893AA7E125B44B924F45223EC09F2AD1141EA93A68050DBF699E3246884181F8E1DD44E0C7629093330221FD67D9B7D6E1510B2DBAD8762F7'))
        # Encaps test from test group 1, test case 1
        encaps_test('mlkem512',
                    ek=unhex('dd1924935aa8e617af18b5a065ac45727767ee897cf4f9442b2ace30c0237b307d3e76bf8eeb78addc4aacd16463d8602fd5487b63c88bb66027f37d0d614d6f9c24603c42947664ac4398c6c52383469b4f9777e5ec7206210f3e5a796bf45c53268e25f39ac261af3bfa2ee755beb8b67ab3ac8df6c629c1176e9e3b965e9369f9b3b92ad7c20955641d99526fe7b9fe8c850820275cd964849250090733ce124ecf316624374bd18b7c358c06e9c136ee1259a9245abc55b964d689f5a08292d28265658ebb40cbfe488a2228275590ab9f32a34109709c1c291d4a23337274c7a5a5991c7a87b81c974ab18ce77859e4995e7c14f0371748b7712fb52c5966cd63063c4f3b81b47c45dde83fb3a2724029b10b3230214c04fa0577fc29ac9086ae18c53b3ed44e507412fca04b4f538a51588ec1f1029d152d9ae7735f76a077aa9484380aed9189e5912487fcc5b7c7012d9223dd967eecdac3008a8931b648243537f548c171698c5b381d846a72e5c92d4226c5a8909884f1c4a3404c1720a5279414d7f27b2b982652b6740219c56d217780d7a5e5ba59836349f726881dea18ef75c0772a8b922766953718cacc14ccbacb5fc412a2d0be521817645ab2bf6a4785e92bc94caf477a967876796c0a5190315ac0885671a4c749564c3b2c7aed9064eba299ef214ba2f40493667c8bd032aec5621711b41a3852c5c2bab4a349ce4b7f085a812bbbc820b81befe63a05b8bcdfe9c2a70a8b1aca9bf9816481907ff4432461111287303f0bd817c05726bfa18a2e24c7724921028032f622bd960a317d83b356b57f4a8004499cbc73c97d1eb7745972631c0561c1a3ab6ef91bd363280a10545da693e6d58aed6845e7cc5f0d08ca7905052c77366d1972ccfcc1a27610cb543665aa798e20940128b9567a7edb7a900407c70d359438435e13961608d552a94c5cda7859220509b483c5c52a210e9c812bc0c2328ca00e789a56b2606b90292e3543dacaa2431841d61a22ca90c1ccf0b5b4e0a6f640536d1a26ab5b8d2151327928ce02904cf1d15e32788a95f62d3c270b6fa1508f97b9155a2726d80a1afa3c5387a276a4d031a08abf4f2e74f1a0bb8a0fd3cb'),
                    m=unhex('6ff02e1dc7fd911beee0c692c8bd100c3e5c48964d31df92994218e80664a6ca'),
                    c_expected=unhex('19c592505907c24c5fa2ebfa932d2cbb48f3e4340a28f7eba5d068fcacabedf77784e2b24d7961775f0bf1a997ae8ba9fc4311be63716779c2b788f812cbb78c74e7517e22e910eff5f38d44469c50de1675ae198fd6a289ae7e6c30a9d4351b3d1f4c36eff9c68da91c40b82dc9b2799a33a26b60a4e70d7101862779469f3a9daec8e3e8f8c6a16bf092fba5866186b8d208fdeb274ac1f829659dc2be4ac4f306cb5584bad1936a92c9b76819234281bb395841c25756086ea564ca3e227e3d9f1052c0766d2eb79a47c150721e0dea7c0069d551b264801b7727ecaf82eecb99a876fda090bf6c3fc6b109f1701485f03ce66274b8435b0a014cfb3e79cced67057b5ae2ad7f5279eb714942e4c1ccff7e85c0db43e5d41289207363b444bb51bb8ab0371e70cbd55f0f3dad403e105176e3e8a225d84ac8bee38c821ee0f547431145dcb3139286abb11794a43a3c1b5229e4bcfe959c78adaee2d5f2497b5d24bc21fa03a9a58c2455373ec89583e7e588d7fe67991ee93783ed4a6f9eeae04e64e2e1e0e699f6dc9c5d39ef9278c985e7fdf2a764ffd1a0b95792ad681e930d76df4efe5d65dbbd0f1438481ed833ad4946ad1c69ad21dd7c86185774426f3fcf53b52ad4b40d228ce124072f592c7daa057f17d790a5bd5b93834d58c08c88dc8f0ef488156425b744654eaca9d64858a4d6ceb478795194bfadb18dc0ea054f9771215ad3cb1fd031d7be4598621926478d375a1845aa91d7c733f8f0e188c83896edf83b8646c99e29c0da2290e71c3d2e970720c97b5b7f950486033c6a2571ddf2bccdabb2dfa5fce4c3a1884606041d181c728794ae0e806ecb49af16756a4ce73c87bd4234e60f05535fa5929fd5a34473266401f63bbd6b90e003472ac0ce88f1b666597279d056a632c8d6b790fd411767848a69e37a8a839bc766a02ca2f695ec63f056a4e2a114cacf9fd90d730c970db387f6de73395f701a1d953b2a89dd7edad439fc205a54a481e889b098d5255670f026b4a2bf02d2bdde87c766b25fc5e0fd453757e756d18c8cd912f9a77f8e6bf0205374b462'),
                    k_expected=unhex('0bf323338d6f0a21d5514b673cd10b714ce6e36f35bcd1bf544196368ee51a13'))
        # Encaps test from test group 2, test case 26
        encaps_test('mlkem768',
                    ek=unhex('89d2cb65f94dcbfc890efc7d0e5a7a38344d1641a3d0b024d50797a5f23c3a18b3101a1269069f43a842bacc098a8821271c673db1beb33034e4d7774d16635c7c2c3c2763453538bc1632e1851591a51642974e5928abb8e55fe55612f9b141aff015545394b2092e590970ec29a7b7e7aa1fb4493bf7cb731906c2a5cb49e6614859064e19b8fa26af51c44b5e7535bfdac072b646d3ea490d277f0d97ced47395fed91e8f2bce0e3ca122c2025f74067ab928a822b35653a74f06757629afb1a1caf237100ea935e793c8f58a71b3d6ae2c8658b10150d4a38f572a0d49d28ae89451d338326fdb3b4350036c1081117740edb86b12081c5c1223dbb5660d5b3cb3787d481849304c68be875466f14ee5495c2bd795ae412d09002d65b8719b90cba3603ac4958ea03cc138c86f7851593125334701b677f82f4952a4c93b5b4c134bb42a857fd15c650864a6aa94eb691c0b691be4684c1f5b7490467fc01b1d1fda4dda35c4ecc231bc73a6fef42c99d34eb82a4d014987b3e386910c62679a118f3c5bd9f467e4162042424357db92ef484a4a1798c1257e870a30cb20aaa0335d83314fe0aa7e63a862648041a72a6321523220b1ace9bb701b21ac1253cb812c15575a9085eabeade73a4ae76e6a7b158a20586d78a5ac620a5c9abcc9c043350a73656b0abe822da5e0ba76045fad75401d7a3b703791b7e99261710f86b72421d240a347638377205a152c794130a4e047742b888303bddc309116764de7424cebea6db65348ac537e01a9cc56ea667d5aa87ac9aaa4317d262c10143050b8d07a728ca633c13e468abcead372c77b8ecf3b986b98c1e55860b2b4216766ad874c35ed7205068739230220b5a2317d102c598356f168acbe80608de4c9a710b8dd07078cd7c671058af1b0b8304a314f7b29be78a933c7b9294424954a1bf8bc745de86198659e0e1225a910726074969c39a97c19240601a46e013dcdcb677a8cbd2c95a40629c256f24a328951df57502ab30772cc7e5b850027c8551781ce4985bdacf6b865c104e8a4bc65c41694d456b7169e45ab3d7acabeafe23ad6a7b94d1979a2f4c1cae7cd77d681d290b5d8e451bfdcccf5310b9d12a88ec29b10255d5e17a192670aa9731c5ca67ec784c502781be8527d6fc003c6701b3632284b40307a527c7620377feb0b73f722c9e3cd4dec64876b93ab5b7cfc4a657f852b659282864384f442b22e8a21109387b8b47585fc680d0ba45c7a8b1d7274bda57845d100d0f42a3b74628773351fd7ac305b2497639be90b3f4f71a6aa3561eecc6a691bb5cb3914d8634ca1e1af543c049a8c6e868c51f0423bd2d5ae09b79e57c27f3fe3ae2b26a441babfc6718ce8c05b4fe793b910b8fbcbbe7f1013242b40e0514d0bdc5c88bac594c794ce5122fbf34896819147b928381587963b0b90034aa07a10be176e01c80ad6a4b71b10af4241400a2a4cbbc05961a15ec1474ed51a3cc6d35800679a462809caa3ab4f7094cd6610b4a700cba939e7eac93e38c99755908727619ed76a34e53c4fa25bfc97008206697dd145e5b9188e5b014e941681e15fe3e132b8a3903474148ba28b987111c9bcb3989bbbc671c581b44a492845f288e62196e471fed3c39c1bbddb0837d0d4706b0922c4'),
                    m=unhex('2ce74ad291133518fe60c7df5d251b9d82add48462ff505c6e547e949e6b6bf7'),
                    c_expected=unhex('56b42d593aab8e8773bd92d76eabddf3b1546f8326f57a7b773764b6c0dd30470f68dff82e0dca92509274ecfe83a954735fde6e14676daaa3680c30d524f4efa79ed6a1f9ed7e1c00560e8683538c3105ab931be0d2b249b38cb9b13af5ceaf7887a59dba16688a7f28de0b14d19f391eb41832a56479416ccf94e997390ed7878eeaff49328a70e0ab5fce6c63c09b35f4e45994de615b88bb722f70e87d2bbd72ae71e1ee9008e459d8e743039a8ddeb874fce5301a2f8c0ee8c2fee7a4ee68b5ed6a6d9ab74f98bb3ba0fe89e82bd5a525c5e8790f818ccc605877d46c8bdb5c337b025bb840ff471896e43bfa99d73dbe31805c27a43e57f0618b3ae522a4644e0d4e4c1c548489431be558f3bfc50e16617e110dd7af9a6fd83e3fbb68c304d15f6cb700d61d7aa915a6751ea3ba80223e654132a20999a43bf408592730b9a9499636c09fa729f9cb1f9d3442f47357a2b9cf15d3103b9bf396c23088f118ede346b5c03891cfa5d517cef8471322e7e31087c4b036abad784bff72a9b11fa198facbcb91f067feaf76fcfe5327c1070b3da6988400756760d2d1f060298f1683d51e3616e98c51c9c03aa42f2e633651a47ad3cc2ab4a852ae0c4b04b4e1c3dd944445a2b12b4f42a6435105c04122fc3587afe409a00b308d63c5dd8163654504eedbb7b5329577c35fbeb3f463872cac28142b3c12a740ec6ea7ce9ad78c6fc8fe1b4df5fc55c1667f31f2312da07799dc870a478608549fedafe021f1cf2984180364e90ad98d845652aa3cdd7a8eb09f5e51423fab42a7b7bb4d514864be8d71297e9c3b17a993f0ae62e8ef52637bd1b885bd9b6ab727854d703d8dc478f96cb81fce4c60383ac01fcf0f971d4c8f352b7a82e218652f2c106ca92ae686bacfcef5d327347a97a9b375d67341552bc2c538778e0f9801823ccdfcd1eaaded55b18c9757e3f212b2889d3857db51f981d16185fd0f900853a75005e3020a8b95b7d8f2f2631c70d78a957c7a62e1b3719070acd1fd480c25b83847da027b6ebbc2eec2df22c87f9b46d5d7baf156b53cee929572b92c4784c4e829f3446a1ffe47f99decd0436029ddebd3ed8e87e5e73d123dbe8a4ddacf2abde87f33ae2b621c0ec5d5cad1259deec2aeff6088f04f27a20338b5762543e5100899a4cbfb7b3ca456b3a19b83a4c432230c23e1c7f107c4cb112152f1c0f30da0bb33f4f11f47eea43872bafa84ae22256d708e0604dade4b2a4dde8cccf11930e13553934ae3ece52f3d7ccc00287377879fe6b8ece7ef79423507c9da339559c20de1c51955999bae47401dc3cdfaa1b256d09c7db9fc8698bfcefa7302d56fbcde1fbaaa1c653454e6fd3d84e4f79a931c681cbb6cb462b10dae112bdfb7f65c7fdf6e5fc594ec3a474a94bd97e6ec81f71c230bf70ca0f13ce3dffbd9ff9804efd8f37a4d3629b43a8f55544ebc5ac0abd9a33d79699068346a0f1a3a96e115a5d80be165b562d082984d5aacc3a2301981a6418f8ba7d7b0d7ca5875c6'),
                    k_expected=unhex('2696d28e9c61c2a01ce9b1608dcb9d292785a0cd58efb7fe13b1de95f0db55b3'))
        # Encaps test from test group 3, test case 51
        encaps_test('mlkem1024',
                    ek=unhex('307a4cea4148219b958ea0b7886659235a4d1980b192610847d86ef32739f94c3b446c4d81d89b8b422a9d079c88b11acaf321b014294e18b296e52f3f744cf9634a4fb01db0d99ef20a633a552e76a0585c6109f018768b763af3678b4780089c1342b96907a29a1c11521c744c2797d0bf2b9ccdca614672b45076773f458a31ef869be1eb2efeb50d0e37495dc5ca55e07528934f6293c4168027d0e53d07facc6630cb08197e53fb193a171135dc8ad9979402a71b6926bcdcdc47b93401910a5fcc1a813b682b09ba7a72d2486d6c799516465c14729b26949b0b7cbc7c640f267fed80b162c51fd8e09227c101d505a8fae8a2d7054e28a78ba8750decf9057c83979f7abb084945648006c5b28804f34e73b238111a65a1f500b1cc606a848f2859070beba7573179f36149cf5801bf89a1c38cc278415528d03bdb943f96280c8cc52042d9b91faa9d6ea7bcbb7ab1897a3266966f78393426c76d8a49578b98b159ebb46ee0a883a270d8057cd0231c86906a91dbbade6b2469581e2bca2fea8389f7c74bcd70961ea5b934fbcf9a6590bf86b8db548854d9a3fb30110433bd7a1b659ca8568085639237b3bdc37b7fa716d482a25b54106b3a8f54d3aa99b5123da96066904592f3a54ee23a7981ab608a2f4413cc658946c6d7780ea765644b3cc06c70034ab4eb351912e7715b56755d09021571bf340ab92598a24e811893195b96a1629f8041f58658431561fc0ab15292b913ec473f04479bc145cd4c563a286235646cd305a9be1014e2c7b130c33eb77cc4a0d9786bd6bc2a954bf3005778f8917ce13789bbb962807858b67731572b6d3c9b4b5206fac9a7c8961698d88324a915186899b29923f08442a3d386bd416bcc9a100164c930ec35eafb6ab35851b6c8ce6377366a175f3d75298c518d44898933f53dee617145093379c4659f68583b2b28122666bec57838991ff16c368dd22c36e780c91a3582e25e19794c6bf2ab42458a8dd7705de2c2aa20c054e84b3ef35032798626c248263253a71a11943571340a978cd0a602e47dee540a8814ba06f31414797cdf6049582361bbaba387a83d89913fe4c0c112b95621a4bda8123a14d1a842fb57b83a4fbaf33a8e552238a596aae7a150d75da648bc44644977ba1f87a4c68a8c4bd245b7d00721f7d64e822b085b901312ec37a8169802160cce1160f010be8cbcace8e7b005d7839234a707868309d03784b4273b1c8a160133ed298184704625f29cfa086d13263ee5899123c596ba788e5c54a8e9ba829b8a9d904bc4bc0bbea76bc53ff811214598472c9c202b73eff035dc09703af7bf1babaac73193cb46117a7c9492a43fc95789a924c5912787b2e2090ebbcfd3796221f06debf9cf70e056b8b9161d6347f47335f3e1776da4bb87c15cc826146ff0249a413b45aa93a805196ea453114b524e310aedaa46e3b99642368782566d049a726d6cca910993aed621d0149ea588a9abd909dbb69aa22829d9b83ada2209a6c2659f2169d668b9314842c6e22a74958b4c25bbdcd293d99cb609d866749a485dfb56024883cf5465dba0363206587f45597f89002fb8607232138e03b2a894525f265370054b48863614472b95d0a2303442e378b0dd1c75acbab971a9a8d1281c79613acec6933c377b3c578c2a61a1ec181b101297a37cc5197b2942f6a0e4704c0ec63540481b9f159dc255b59bb55df496ae54217b7689bd51dba0383a3d72d852ffca76df05b66eeccbd47bc53040817628c71e361d6af889084916b408a466c96e7086c4a60a10fcf7537bb94afbcc7d437590919c28650c4f2368259226a9bfda3a3a0ba1b5087d9d76442fd786c6f81c68c0360d7194d7072c4533aea86c2d1f8c0a27696066f6cfd11003f797270b32389713cffa093d991b63844c385e72277f166f5a3934d6bb89a4788de28321defc7457ab484bd30986dc1dab3008cd7b22f69702fabb9a1045407da4791c3590ff599d81d688cfa7cc12a68c50f51a1009411b44850f9015dc84a93b17c7a207552c661ea9838e31b95ead546248e56be7a5130505268771199880a141771a9e47acfed590cb3aa7cb7c5f74911d8912c29d6233f4d53bc64139e2f55be75507dd77868e384aec581f3f411db1a742972d3ebfd3315c84a5ad63a0e75c8bca3e3041e05d9067aff3b1244f763e7983'),
                    m=unhex('59c5154c04ae43aaff32700f081700389d54bec4c37c088b1c53f66212b12c72'),
                    c_expected=unhex('e2d5fd4c13cea0b52d874fea9012f3a51743a1093710bbf23950f9147a472ee5533928a2f46d592f35da8b4f758c893b0d7b98948be447b17cb2ae58af8a489ddd9232b99b1c0d2de77caa472bc3bbd4a7c60dbfdca92ebf3a1ce1c22dad13e887004e2924fd22656f5e508791de06d85e1a1426808ed9a89f6e2fd3c245d4758b22b02cade33b60fc889a33fc4447edebbfd4530de86596a33789d5dba6e6ec9f89879af4be4909a69017c9bb7a5e31815ea5f132eec4984faa7ccf594dd00d4d8487e45621af8f6e330551439c93ec078a7a3cc1594af91f8417375fd6088ceb5e85c67099091bac11498a0d711455f5e0d95cd7bbe5cdd8fecb319e6853c23c9be2c763df578666c40a40a87486e46ba8716146192904510a6dc59da8025825283d684db91410b4f12c6d8fbd0add75d3098918cb04ac7bc4db0d6bcdf1194dd86292e05b7b8630625b589cc509d215bbd06a2e7c66f424cdf8c40ac6c1e5ae6c964b7d9e92f95fc5c8852281628b81b9afabc7f03be3f62e8047bb88d01c68687b8dd4fe63820062b6788a53729053826ed3b7c7ef8241e19c85117b3c5341881d4f299e50374c8eefd5560bd18319a7963a3d02f0fbe84bc484b5a4018b97d274191c95f702bab9b0d105faf9fdcff97e437236567599faf73b075d406104d403cdf81224da590bec2897e30109e1f2e5ae4610c809a73f638c84210b3447a7c8b6dddb5ae200bf20e2fe4d4ba6c6b12767fb8760f66c5118e7a9935b41c9a471a1d3237688c1e618cc3be936aa3f5e44e086820b810e063211fc21c4044b3ac4d00df1bcc7b24dc07ba48b23b0fc12a3ed3d0a5cf7671415ab9cf21286fe63fb41418570555d4739b88104a8593f293025a4e3ee7c67e4b48e40f6ba8c09860c3fbbe55d45b45fc9ab629b17c276c9c9e2af3a043beafc18fd4f25ee7f83bddcd2d93914b7ed4f7c9af127f3f15c277be16551fef3ae03d7b9143f0c9c019ab97eea076366131f518363711b34e96d3f8a513f3e20b1d452c4b7ae3b975ea94d880dac6693399750d02220403f0d3e3fc1172a4de9dc280eaf0fee2883a6660bf5a3d246ff41d21b36ea521cf7aa689f800d0f86f4fa1057d8a13f9da8fffd0dc1fad3c04bb1cccb7c834db051a7ac2e4c60301996c93071ea416b421759935659cf62ca5f13ae07c3b195c148159d8beb03d440b00f5305765f20c0c46eee59c6d16206402db1c715e888bde59c781f35a7cc7c1c5ecb2155ae3e959c0964cc1ef8d7c69d1458a9a42f95f4c6b5b996345712aa290fbbf7dfd4a6e86463022a3f4725f6511bf7ea5e95c707cd3573609aadeaf540152c495f37fe6ec8bb9fa2aa61d15735934f4737928fde90ba995722465d4a64505a5201f07aa58cfd8ae226e02070b2dbf512b975319a7e8753b4fdae0eb4922869cc8e25c4a5560c2a0685de3ac392a8925ba882004894742e43ccfc277439ec8050a9aeb42932e01c840dfcedcc34d3991289a62c17d1284c839514b93351dbb2dda81f924565d70e7079d5b8126caab7a4a1c731655a53bcc09f5d63ec9086dea650055985edfa8297d9c95410c5d1894d17d5930549adbc2b8733c99fe62e17c4de34a5d89b12d18e42a422d2ce779c2c28eb2d98003d5cd323fcbecf02b5066e0e734810f09ed89013c00f011bd220f2e5d6a362df90599198a093b03c8d8efbfe0b617592faf1e64220c4440b53ffb47164f369c95290ba9f3108d686c57db645c53c012e57af25bd6693e2cc6b57651af1591fe5d8916640ec017c253df0606bb6b3035fae748f3d4034223b1b5efbf5283e778c1094291cf7b19be0f317350e6f8518fde0efb1381fb6e16c241f7f17a5210693a274159e7fac868cd0dc4359c3d9eefea0d9e31e43fa651392c65a543a59b3eee3a639dc9417d056a5ff0f160beee2eac29a7d88c0982cf70b5a46379f21e506aac61a9bb1b8c2b9dab0e44a823b61d0aa11d94f76a4a8e21f9d4280683208f4ea911116f6fd6a97426934ec3426b8c8f703da85e9dcf99336136003728b8ecdd04a389f6a817a78bfa61ba46020bf3c34829508f9d06d1553cd987aac380d86f168843ba3904de5f7058a41b4cd388bc9ce3aba7ee7139b7fc9e5b8cfaaa38990bd4a5db32e2613e7ec4f5f8b1292a38c6f4ff5a40490d76b126652fcf86e245235d636c65cd102b01e22781a72918c'),
                    k_expected=unhex('7264bde5c6cec14849693e2c3c86e48f80958a4f6186fc69333a4148e6e497f3'))
        # Decaps test from test group 1, test case 1 (accept)
        decaps_test('mlkem512',
                    dk=unhex('a5e26e1b2360203944acfc2d7c376780e55b5a5ca38674919437c794f54b8217bb0629c84c692ef7827eed864d0c508990ca4553f16f4720cb75368c1b8ca9dbc175f51bbebaa456f36611a2364775d248c0f4c40b342608f7370a983cf75c915570248e367375b665d9357ce4a8553e659be4a60ca68b58724689c23b74d34c9e78e168e7cb0df84641e41b6e6807be6cf4cf8f338525d57090b08aab5721216395c49147f6e817b117b129987317a7a5ff15a279f86af93c6a4995954000c3d4d8b0a07499a95a5c98d0b8303702dfd801b67c37268904c96abc462750384baea767a5ad30c5d452682b3ac864d1671db38f1cf2ce6e6c901d39c144da3d93b863f95717c3c585ab876d3ef2b10afa0b8142164c3c27fb179a923a3f924b15cebb22ec762907324f1cd4c47573ca1f103ca88844f3b86687280b3b5bb569b1c118b63565055834f39f320cb88c05c199e29684d7802cf45d8da342cc444d91a84d6d9461c873b66f9785488723a167412019077c9a7fcf4c7bd028be3007b3483026a442a095124c9607c950443fd69993615697e9ac1cb9d380437b85eb300ce4d9b5a5bc2132660da3527031a1057a565f2c76775565b0088637707410f2e955355425efe496113149cf52c901bccc48864c8aa4262367213602b63aa1a8bed77826c0c476152ab3464a20c9cd73f17a1d019466f2ae37859e6e5a8bb8862a480c1b12d6797b79663ed2333f188f34e6cf6ec87e43979f88787ce35877ddf0b689547bf5ba9eebb2659d76354ebc39ee83975310aca4f8867ff290793cc08bf29e60a97c28a71ea3084fe27845ab3664e80592412043b03056fdd5744bd74c9584094c2b75c689aca8e4b3d3f91994e4722b9b331399310975275a0065935b6cdf5a6a8216188452394238bc82736488a84a0c96c580a81c69032ad5e96f4c3061df5ab246c258cba0b68a32916bfc6686730b3ff0944a070f535a113fc349cddb0b67b40debfb5215167090f9891365bb3d87639fda05843a079a430fd5892f57ac4510450dec00b7905a3a14442231919f9ed4a76b2b159a6ccc3685b3dd1924935aa8e617af18b5a065ac45727767ee897cf4f9442b2ace30c0237b307d3e76bf8eeb78addc4aacd16463d8602fd5487b63c88bb66027f37d0d614d6f9c24603c42947664ac4398c6c52383469b4f9777e5ec7206210f3e5a796bf45c53268e25f39ac261af3bfa2ee755beb8b67ab3ac8df6c629c1176e9e3b965e9369f9b3b92ad7c20955641d99526fe7b9fe8c850820275cd964849250090733ce124ecf316624374bd18b7c358c06e9c136ee1259a9245abc55b964d689f5a08292d28265658ebb40cbfe488a2228275590ab9f32a34109709c1c291d4a23337274c7a5a5991c7a87b81c974ab18ce77859e4995e7c14f0371748b7712fb52c5966cd63063c4f3b81b47c45dde83fb3a2724029b10b3230214c04fa0577fc29ac9086ae18c53b3ed44e507412fca04b4f538a51588ec1f1029d152d9ae7735f76a077aa9484380aed9189e5912487fcc5b7c7012d9223dd967eecdac3008a8931b648243537f548c171698c5b381d846a72e5c92d4226c5a8909884f1c4a3404c1720a5279414d7f27b2b982652b6740219c56d217780d7a5e5ba59836349f726881dea18ef75c0772a8b922766953718cacc14ccbacb5fc412a2d0be521817645ab2bf6a4785e92bc94caf477a967876796c0a5190315ac0885671a4c749564c3b2c7aed9064eba299ef214ba2f40493667c8bd032aec5621711b41a3852c5c2bab4a349ce4b7f085a812bbbc820b81befe63a05b8bcdfe9c2a70a8b1aca9bf9816481907ff4432461111287303f0bd817c05726bfa18a2e24c7724921028032f622bd960a317d83b356b57f4a8004499cbc73c97d1eb7745972631c0561c1a3ab6ef91bd363280a10545da693e6d58aed6845e7cc5f0d08ca7905052c77366d1972ccfcc1a27610cb543665aa798e20940128b9567a7edb7a900407c70d359438435e13961608d552a94c5cda7859220509b483c5c52a210e9c812bc0c2328ca00e789a56b2606b90292e3543dacaa2431841d61a22ca90c1ccf0b5b4e0a6f640536d1a26ab5b8d2151327928ce02904cf1d15e32788a95f62d3c270b6fa1508f97b9155a2726d80a1afa3c5387a276a4d031a08abf4f2e74f1a0bb8a0fd3cb0ac923a76d541ca65fdec9c788a407326c7db508119f617f43b6e8a6f48a398702e051c20c31de77a1ba6777829f5539c886e3e14ded294d56ae5e88ac06ab09'),
                    c=unhex('19c592505907c24c5fa2ebfa932d2cbb48f3e4340a28f7eba5d068fcacabedf77784e2b24d7961775f0bf1a997ae8ba9fc4311be63716779c2b788f812cbb78c74e7517e22e910eff5f38d44469c50de1675ae198fd6a289ae7e6c30a9d4351b3d1f4c36eff9c68da91c40b82dc9b2799a33a26b60a4e70d7101862779469f3a9daec8e3e8f8c6a16bf092fba5866186b8d208fdeb274ac1f829659dc2be4ac4f306cb5584bad1936a92c9b76819234281bb395841c25756086ea564ca3e227e3d9f1052c0766d2eb79a47c150721e0dea7c0069d551b264801b7727ecaf82eecb99a876fda090bf6c3fc6b109f1701485f03ce66274b8435b0a014cfb3e79cced67057b5ae2ad7f5279eb714942e4c1ccff7e85c0db43e5d41289207363b444bb51bb8ab0371e70cbd55f0f3dad403e105176e3e8a225d84ac8bee38c821ee0f547431145dcb3139286abb11794a43a3c1b5229e4bcfe959c78adaee2d5f2497b5d24bc21fa03a9a58c2455373ec89583e7e588d7fe67991ee93783ed4a6f9eeae04e64e2e1e0e699f6dc9c5d39ef9278c985e7fdf2a764ffd1a0b95792ad681e930d76df4efe5d65dbbd0f1438481ed833ad4946ad1c69ad21dd7c86185774426f3fcf53b52ad4b40d228ce124072f592c7daa057f17d790a5bd5b93834d58c08c88dc8f0ef488156425b744654eaca9d64858a4d6ceb478795194bfadb18dc0ea054f9771215ad3cb1fd031d7be4598621926478d375a1845aa91d7c733f8f0e188c83896edf83b8646c99e29c0da2290e71c3d2e970720c97b5b7f950486033c6a2571ddf2bccdabb2dfa5fce4c3a1884606041d181c728794ae0e806ecb49af16756a4ce73c87bd4234e60f05535fa5929fd5a34473266401f63bbd6b90e003472ac0ce88f1b666597279d056a632c8d6b790fd411767848a69e37a8a839bc766a02ca2f695ec63f056a4e2a114cacf9fd90d730c970db387f6de73395f701a1d953b2a89dd7edad439fc205a54a481e889b098d5255670f026b4a2bf02d2bdde87c766b25fc5e0fd453757e756d18c8cd912f9a77f8e6bf0205374b462'),
                    k_expected=unhex('0bf323338d6f0a21d5514b673cd10b714ce6e36f35bcd1bf544196368ee51a13'))
        # Decaps test from test group 2, test case 26 (accept)
        decaps_test('mlkem768',
                    dk=unhex('b09125afb3cfb5295581373ab6885284d9706318280d223edc987fd14410dbe82e6ac89adfab70e67ca4b1c641ad037fd8c47870f159ec79cdcd52605b9890499bb6dbd8347f342c61436b642c0ddf4617db06198b8285dce4c09d9775a2f41c8cd18af8e75f57d4127df94d901ac83bacbd584cc50c43750f49b357f59350875c9b475480a8aaa168592ddb158614a639813566d205368c6c39f0413ca3230df60d44008282b682ac66b76c3c95f00b2a555035529c86ef3905b4a3968fea7802b6c5eecb08e8f0c42d7ab7cd21a62fb136412a1840b52c99970ccf51892f73497c3775be2189f7fc25e7c74d81fc217683292aa4866ddb04469855323a0810f0893de5c7f94a9c0b5337db83c44891b2e694695b76575032bf51761682958bd4f97be9a355b4a85bb6858b7e5a5ef653ab781056af9187d811c3a8936e5706503db57062410bcc9421f1ab867a657856c411c4e025ecb3c387729ae8e112f330b988e22f47c35c280750d21b107687af7b329ef3cb5289f06fb7d44548391e97ba6dd499b5907c54958413d92aa99d5646cf47a8f48cb70a07ad056b4eefe6c8c46645f7028a32410558638c48e83ac1570160c3833bf64052f5b7df4364d3e0b24e790aa7c98cee0441e6731d9de22d156c61e1c740397672ef54724f01b9d49923aa321f86b98823f21360138392b90c69434635275f9bfbb9b8a99e8e1b7f4ec25f75dbce33c13f750170bd6722efe496e7463e16aaa5867b869a96ad41b22bd2556c924596fd778d79a102f6e46d8eb18fefac8db19993e5414ac816705286892492c8c9e852d6145dff0c10e4a6703a459e7e732a6dfa2766a622b0622bfedb8f41c125f61b2ec264853b9ccc165979f6a263beb148905aac7618a70e829e23f28696f92ef6fa07c102cdbdb1288ba5cff3a81abba15974535fe3106a80068f14e98964572350a7112b1601c196710c096ccf164fbce1aabac9c5b9535070e61ab8068d611ca765fabb6412607dab30c4fc6ad073731fdc4c48b88e267c47b439ad2560c30561815ceb1f52c896489944bbbab52b1b1d1680a1057964dafa600c93a39a447ddbb0adf911afe3e823d8acc7cc04659f625f2c1837bb175282542cd22601f621581ab5a6c0384e087ccd32a5380b522fdd3a4202b5b41c85caff2903b2dc2645703d9bc711fbb404c0c0376187ac588aaf5718522d2273a9408dabcbc9701698d2da172aa6267a4c9693a24011c2265a2b6dc8e96304a98ddc5319a3140c399a08412c20f48537870bb84c32a094457895511ff7ec421de01a64b78534653f78327441b90cd115939dfaafa95b40d0a63d62d12eb5c9096018cc83871e44e6cd0be26d16b7b5a209b8e6471d2954adf9fabd0153707c9caa2bcc38ded841c791a0eb597eeee2c518d926edb28ab53caa5b7746466931b0ac9150688bf37049c1f82bcf648332434cd0a92fd2c958353a26cb65cb499057109b2d688cc43c4b385da7c50868af1b8075e57088f5db12dfa493eacb6dc4ec6e205baa2a89858ec2823c00553714cde47a96e36c7c198b3ec57ccf74d92cddb86aa0a8b8b5ca9d52bb60aba79f4f72b0125532ceb7a9077480d2bb60df51a989d2cb65f94dcbfc890efc7d0e5a7a38344d1641a3d0b024d50797a5f23c3a18b3101a1269069f43a842bacc098a8821271c673db1beb33034e4d7774d16635c7c2c3c2763453538bc1632e1851591a51642974e5928abb8e55fe55612f9b141aff015545394b2092e590970ec29a7b7e7aa1fb4493bf7cb731906c2a5cb49e6614859064e19b8fa26af51c44b5e7535bfdac072b646d3ea490d277f0d97ced47395fed91e8f2bce0e3ca122c2025f74067ab928a822b35653a74f06757629afb1a1caf237100ea935e793c8f58a71b3d6ae2c8658b10150d4a38f572a0d49d28ae89451d338326fdb3b4350036c1081117740edb86b12081c5c1223dbb5660d5b3cb3787d481849304c68be875466f14ee5495c2bd795ae412d09002d65b8719b90cba3603ac4958ea03cc138c86f7851593125334701b677f82f4952a4c93b5b4c134bb42a857fd15c650864a6aa94eb691c0b691be4684c1f5b7490467fc01b1d1fda4dda35c4ecc231bc73a6fef42c99d34eb82a4d014987b3e386910c62679a118f3c5bd9f467e4162042424357db92ef484a4a1798c1257e870a30cb20aaa0335d83314fe0aa7e63a862648041a72a6321523220b1ace9bb701b21ac1253cb812c15575a9085eabeade73a4ae76e6a7b158a20586d78a5ac620a5c9abcc9c043350a73656b0abe822da5e0ba76045fad75401d7a3b703791b7e99261710f86b72421d240a347638377205a152c794130a4e047742b888303bddc309116764de7424cebea6db65348ac537e01a9cc56ea667d5aa87ac9aaa4317d262c10143050b8d07a728ca633c13e468abcead372c77b8ecf3b986b98c1e55860b2b4216766ad874c35ed7205068739230220b5a2317d102c598356f168acbe80608de4c9a710b8dd07078cd7c671058af1b0b8304a314f7b29be78a933c7b9294424954a1bf8bc745de86198659e0e1225a910726074969c39a97c19240601a46e013dcdcb677a8cbd2c95a40629c256f24a328951df57502ab30772cc7e5b850027c8551781ce4985bdacf6b865c104e8a4bc65c41694d456b7169e45ab3d7acabeafe23ad6a7b94d1979a2f4c1cae7cd77d681d290b5d8e451bfdcccf5310b9d12a88ec29b10255d5e17a192670aa9731c5ca67ec784c502781be8527d6fc003c6701b3632284b40307a527c7620377feb0b73f722c9e3cd4dec64876b93ab5b7cfc4a657f852b659282864384f442b22e8a21109387b8b47585fc680d0ba45c7a8b1d7274bda57845d100d0f42a3b74628773351fd7ac305b2497639be90b3f4f71a6aa3561eecc6a691bb5cb3914d8634ca1e1af543c049a8c6e868c51f0423bd2d5ae09b79e57c27f3fe3ae2b26a441babfc6718ce8c05b4fe793b910b8fbcbbe7f1013242b40e0514d0bdc5c88bac594c794ce5122fbf34896819147b928381587963b0b90034aa07a10be176e01c80ad6a4b71b10af4241400a2a4cbbc05961a15ec1474ed51a3cc6d35800679a462809caa3ab4f7094cd6610b4a700cba939e7eac93e38c99755908727619ed76a34e53c4fa25bfc97008206697dd145e5b9188e5b014e941681e15fe3e132b8a3903474148ba28b987111c9bcb3989bbbc671c581b44a492845f288e62196e471fed3c39c1bbddb0837d0d4706b0922c472e31df613da9a1dd33b5d2d8939684b89f7649e1c59b959ffbe972786c477f66177dbf3b059173fd06afcd90e80e862174fc57f97607bbff5b73d6360fb5c37'),
                    c=unhex('56b42d593aab8e8773bd92d76eabddf3b1546f8326f57a7b773764b6c0dd30470f68dff82e0dca92509274ecfe83a954735fde6e14676daaa3680c30d524f4efa79ed6a1f9ed7e1c00560e8683538c3105ab931be0d2b249b38cb9b13af5ceaf7887a59dba16688a7f28de0b14d19f391eb41832a56479416ccf94e997390ed7878eeaff49328a70e0ab5fce6c63c09b35f4e45994de615b88bb722f70e87d2bbd72ae71e1ee9008e459d8e743039a8ddeb874fce5301a2f8c0ee8c2fee7a4ee68b5ed6a6d9ab74f98bb3ba0fe89e82bd5a525c5e8790f818ccc605877d46c8bdb5c337b025bb840ff471896e43bfa99d73dbe31805c27a43e57f0618b3ae522a4644e0d4e4c1c548489431be558f3bfc50e16617e110dd7af9a6fd83e3fbb68c304d15f6cb700d61d7aa915a6751ea3ba80223e654132a20999a43bf408592730b9a9499636c09fa729f9cb1f9d3442f47357a2b9cf15d3103b9bf396c23088f118ede346b5c03891cfa5d517cef8471322e7e31087c4b036abad784bff72a9b11fa198facbcb91f067feaf76fcfe5327c1070b3da6988400756760d2d1f060298f1683d51e3616e98c51c9c03aa42f2e633651a47ad3cc2ab4a852ae0c4b04b4e1c3dd944445a2b12b4f42a6435105c04122fc3587afe409a00b308d63c5dd8163654504eedbb7b5329577c35fbeb3f463872cac28142b3c12a740ec6ea7ce9ad78c6fc8fe1b4df5fc55c1667f31f2312da07799dc870a478608549fedafe021f1cf2984180364e90ad98d845652aa3cdd7a8eb09f5e51423fab42a7b7bb4d514864be8d71297e9c3b17a993f0ae62e8ef52637bd1b885bd9b6ab727854d703d8dc478f96cb81fce4c60383ac01fcf0f971d4c8f352b7a82e218652f2c106ca92ae686bacfcef5d327347a97a9b375d67341552bc2c538778e0f9801823ccdfcd1eaaded55b18c9757e3f212b2889d3857db51f981d16185fd0f900853a75005e3020a8b95b7d8f2f2631c70d78a957c7a62e1b3719070acd1fd480c25b83847da027b6ebbc2eec2df22c87f9b46d5d7baf156b53cee929572b92c4784c4e829f3446a1ffe47f99decd0436029ddebd3ed8e87e5e73d123dbe8a4ddacf2abde87f33ae2b621c0ec5d5cad1259deec2aeff6088f04f27a20338b5762543e5100899a4cbfb7b3ca456b3a19b83a4c432230c23e1c7f107c4cb112152f1c0f30da0bb33f4f11f47eea43872bafa84ae22256d708e0604dade4b2a4dde8cccf11930e13553934ae3ece52f3d7ccc00287377879fe6b8ece7ef79423507c9da339559c20de1c51955999bae47401dc3cdfaa1b256d09c7db9fc8698bfcefa7302d56fbcde1fbaaa1c653454e6fd3d84e4f79a931c681cbb6cb462b10dae112bdfb7f65c7fdf6e5fc594ec3a474a94bd97e6ec81f71c230bf70ca0f13ce3dffbd9ff9804efd8f37a4d3629b43a8f55544ebc5ac0abd9a33d79699068346a0f1a3a96e115a5d80be165b562d082984d5aacc3a2301981a6418f8ba7d7b0d7ca5875c6'),
                    k_expected=unhex('2696d28e9c61c2a01ce9b1608dcb9d292785a0cd58efb7fe13b1de95f0db55b3'))
        # Decaps test from test group 3, test case 51 (accept)
        decaps_test('mlkem1024',
                    dk=unhex('673751cbb596541131c66398662cb4b0eb80796a88b28144a5bbc854f80d4b35be0ab241e4795f8fbba814f50fa80498cbe8bf68a0a583a4c5981b41df0667db614a628c3060697438e62c8d36026ee29c96b673bf1a194ee49481351f4d1748dd01cd023142f01057142b741cba8302e432f88c63d0b4b5767ac3a5a59afa3a321e65b1d1511807a06e16a04b2f1070e465586d4a9b68e2b42d57a356fa7bb3d04e51b193ff4c757cfa0f15924ea6e49afb83b2919c985869ada544338f44ae96a874c425af87bc73f3cb0fd2627b1539b1f19a77e36b7fc817851d39bd8a069a6c2202c17469d421a588e65daf450030b6674ec1c734aa25414b119e61b26efc90df81059d2b9599414f93692bf45a4b1c5cc09edb37b1b1433026aea6b0200722b819c7bc061c53a4304992fca2aee2324a324ab91c3e5d562096b8a141756940f15a2800c274ea4f65817e639c5d2a278c6a294f9db331f84ccb0a10309f530a06eb962573c86005c15bfc7531a143026396721297e25cb655a294964b2fe531905f2802376b8ace35ae3e2814bab7062bc1a840657dbfcb5f41bb55475697849a31e2222e995518ca7640ad4b9cee9820984138be0510ffd6ac225393a5f0cb030528cd2a0610e78a5cf1b073039a6d143068c53dbd15a1d4446da7b310ee795d1fb31b2f97008f83bdf348a593a3bdcbb571907b36d0978162c253e6f50106c463149834abfb0707d8ab4a4babc323598a085b309764b7c32c9db0c9f2d52ef2f00bace7846868c33b82afa430a4c2f67b698a60526a161cd62115dca767c203e3e2cc787031a73b5b7dba1eee5ab04b77bb569b952d9a15d198779804197d23c18e5b055f5c8087d742f64418d6505e70418abfc6b1bf7bb3de286599f4676cf87946d65144998afae1c689449e3f349fd0809afb856dde4a94a2c0258d56432f40c3da812d3fd3b72259a61d2882e0f50b355121e564c6bd33366f32bf4a5996b9998961354925a2bacdf48056118453ac3792a7879b71579adb65f5d83b1ed6c8c49836de379daa027e62b96f683c1688935cb3fccd64329267273e60c6cd59ba1b7fc911e2662527eccb7a474e5ef00ca9f789a3838e889242e7fb2b08f3790613c4eed3c912ec4eb029b971096b384727697b4ddc3b698c9a6da6971fa4c574ecd18eb1c84c0c5790153aa6b9db61d8bac0a680a37ed623582a7e8c0885ebb35af341477764368e0647b14553672316d0b90317c5b53aa747e61b4750db9e63cc3712900005ca24226b523e0a179582c85968c107857bb41521b7342b13dcac462a53be38446f2142519667b48b1c68fcafa4d3c7e3e5aff163c41f2c1b4dbac5456c30776078e7c3a713819f6b9aca55d77d60637183a723035730f94285c42ac3587637f66ac30f2c4039e60420967576e27b96c8c004d9585f33939ac44f0d195b35d472fc219076f12d0984ac844728d5d2266bb5cd8b325dda497b4f397bfe722c9d7684201a921f502271985cb3f31c04884c090b063631253dc454537031f2c82c10a1722de6c556464dc9d64389da37e469480c921065c79a30c83c867c952b30548a6b5bdfeb6ea6247480f163b427b17cf94889220fe934564dab90f5b6a11648870b654495a6691ae21fea86bdc8c49093fa07e926af3aba0e7cec21f613b49986c6c8a139eda70b7ed8211a3215e8c43ef8c151ae61740ef83b48276033614b58e9ceb992233cd21dff70c7a6f7171707a2add37acbf136a4eb4a79517fd0c8aff0b5126435c3100331f208a546c9a4044a8f0503c8ade9506a018b4ca7c6e8d70120017d38b13b52786a85a540d81b8e71c376b796a7215abf065086d3c80ee94b8f09e2a3ba13b82583b825388e87ba010af507173563789a1dcd088907c52bd7fc1c6930605f060f37978211c10fb5717e3fa291d20b5d43fb74cd4711394b0027e41c52b523797470532cbe123c92950720e5e255256577d4e156ebd4c698d813405c61430b978694acde78031e74ba1d8517dae2346f008411231fcce7bff75bc361e691e776049004097b36490d876288701b2d3a1743ab8753d47ac6200e2da7458d3a059681233872794e6720186b20108b1d1033971ce19ed67a2a28e499a360a4ad86ae4194034f202f8fa3626fe75f307a4cea4148219b958ea0b7886659235a4d1980b192610847d86ef32739f94c3b446c4d81d89b8b422a9d079c88b11acaf321b014294e18b296e52f3f744cf9634a4fb01db0d99ef20a633a552e76a0585c6109f018768b763af3678b4780089c1342b96907a29a1c11521c744c2797d0bf2b9ccdca614672b45076773f458a31ef869be1eb2efeb50d0e37495dc5ca55e07528934f6293c4168027d0e53d07facc6630cb08197e53fb193a171135dc8ad9979402a71b6926bcdcdc47b93401910a5fcc1a813b682b09ba7a72d2486d6c799516465c14729b26949b0b7cbc7c640f267fed80b162c51fd8e09227c101d505a8fae8a2d7054e28a78ba8750decf9057c83979f7abb084945648006c5b28804f34e73b238111a65a1f500b1cc606a848f2859070beba7573179f36149cf5801bf89a1c38cc278415528d03bdb943f96280c8cc52042d9b91faa9d6ea7bcbb7ab1897a3266966f78393426c76d8a49578b98b159ebb46ee0a883a270d8057cd0231c86906a91dbbade6b2469581e2bca2fea8389f7c74bcd70961ea5b934fbcf9a6590bf86b8db548854d9a3fb30110433bd7a1b659ca8568085639237b3bdc37b7fa716d482a25b54106b3a8f54d3aa99b5123da96066904592f3a54ee23a7981ab608a2f4413cc658946c6d7780ea765644b3cc06c70034ab4eb351912e7715b56755d09021571bf340ab92598a24e811893195b96a1629f8041f58658431561fc0ab15292b913ec473f04479bc145cd4c563a286235646cd305a9be1014e2c7b130c33eb77cc4a0d9786bd6bc2a954bf3005778f8917ce13789bbb962807858b67731572b6d3c9b4b5206fac9a7c8961698d88324a915186899b29923f08442a3d386bd416bcc9a100164c930ec35eafb6ab35851b6c8ce6377366a175f3d75298c518d44898933f53dee617145093379c4659f68583b2b28122666bec57838991ff16c368dd22c36e780c91a3582e25e19794c6bf2ab42458a8dd7705de2c2aa20c054e84b3ef35032798626c248263253a71a11943571340a978cd0a602e47dee540a8814ba06f31414797cdf6049582361bbaba387a83d89913fe4c0c112b95621a4bda8123a14d1a842fb57b83a4fbaf33a8e552238a596aae7a150d75da648bc44644977ba1f87a4c68a8c4bd245b7d00721f7d64e822b085b901312ec37a8169802160cce1160f010be8cbcace8e7b005d7839234a707868309d03784b4273b1c8a160133ed298184704625f29cfa086d13263ee5899123c596ba788e5c54a8e9ba829b8a9d904bc4bc0bbea76bc53ff811214598472c9c202b73eff035dc09703af7bf1babaac73193cb46117a7c9492a43fc95789a924c5912787b2e2090ebbcfd3796221f06debf9cf70e056b8b9161d6347f47335f3e1776da4bb87c15cc826146ff0249a413b45aa93a805196ea453114b524e310aedaa46e3b99642368782566d049a726d6cca910993aed621d0149ea588a9abd909dbb69aa22829d9b83ada2209a6c2659f2169d668b9314842c6e22a74958b4c25bbdcd293d99cb609d866749a485dfb56024883cf5465dba0363206587f45597f89002fb8607232138e03b2a894525f265370054b48863614472b95d0a2303442e378b0dd1c75acbab971a9a8d1281c79613acec6933c377b3c578c2a61a1ec181b101297a37cc5197b2942f6a0e4704c0ec63540481b9f159dc255b59bb55df496ae54217b7689bd51dba0383a3d72d852ffca76df05b66eeccbd47bc53040817628c71e361d6af889084916b408a466c96e7086c4a60a10fcf7537bb94afbcc7d437590919c28650c4f2368259226a9bfda3a3a0ba1b5087d9d76442fd786c6f81c68c0360d7194d7072c4533aea86c2d1f8c0a27696066f6cfd11003f797270b32389713cffa093d991b63844c385e72277f166f5a3934d6bb89a4788de28321defc7457ab484bd30986dc1dab3008cd7b22f69702fabb9a1045407da4791c3590ff599d81d688cfa7cc12a68c50f51a1009411b44850f9015dc84a93b17c7a207552c661ea9838e31b95ead546248e56be7a5130505268771199880a141771a9e47acfed590cb3aa7cb7c5f74911d8912c29d6233f4d53bc64139e2f55be75507dd77868e384aec581f3f411db1a742972d3ebfd3315c84a5ad63a0e75c8bca3e3041e05d9067aff3b1244f763e7983d48ba34134bab88d635d8cf8ff5d686058fa68b6c2feeaa5fa4de65757086c0125e937bcc0d02faa8988ae7169df07f6a771e6e7fe3ab65e965c63c3e40ed909'),
                    c=unhex('e2d5fd4c13cea0b52d874fea9012f3a51743a1093710bbf23950f9147a472ee5533928a2f46d592f35da8b4f758c893b0d7b98948be447b17cb2ae58af8a489ddd9232b99b1c0d2de77caa472bc3bbd4a7c60dbfdca92ebf3a1ce1c22dad13e887004e2924fd22656f5e508791de06d85e1a1426808ed9a89f6e2fd3c245d4758b22b02cade33b60fc889a33fc4447edebbfd4530de86596a33789d5dba6e6ec9f89879af4be4909a69017c9bb7a5e31815ea5f132eec4984faa7ccf594dd00d4d8487e45621af8f6e330551439c93ec078a7a3cc1594af91f8417375fd6088ceb5e85c67099091bac11498a0d711455f5e0d95cd7bbe5cdd8fecb319e6853c23c9be2c763df578666c40a40a87486e46ba8716146192904510a6dc59da8025825283d684db91410b4f12c6d8fbd0add75d3098918cb04ac7bc4db0d6bcdf1194dd86292e05b7b8630625b589cc509d215bbd06a2e7c66f424cdf8c40ac6c1e5ae6c964b7d9e92f95fc5c8852281628b81b9afabc7f03be3f62e8047bb88d01c68687b8dd4fe63820062b6788a53729053826ed3b7c7ef8241e19c85117b3c5341881d4f299e50374c8eefd5560bd18319a7963a3d02f0fbe84bc484b5a4018b97d274191c95f702bab9b0d105faf9fdcff97e437236567599faf73b075d406104d403cdf81224da590bec2897e30109e1f2e5ae4610c809a73f638c84210b3447a7c8b6dddb5ae200bf20e2fe4d4ba6c6b12767fb8760f66c5118e7a9935b41c9a471a1d3237688c1e618cc3be936aa3f5e44e086820b810e063211fc21c4044b3ac4d00df1bcc7b24dc07ba48b23b0fc12a3ed3d0a5cf7671415ab9cf21286fe63fb41418570555d4739b88104a8593f293025a4e3ee7c67e4b48e40f6ba8c09860c3fbbe55d45b45fc9ab629b17c276c9c9e2af3a043beafc18fd4f25ee7f83bddcd2d93914b7ed4f7c9af127f3f15c277be16551fef3ae03d7b9143f0c9c019ab97eea076366131f518363711b34e96d3f8a513f3e20b1d452c4b7ae3b975ea94d880dac6693399750d02220403f0d3e3fc1172a4de9dc280eaf0fee2883a6660bf5a3d246ff41d21b36ea521cf7aa689f800d0f86f4fa1057d8a13f9da8fffd0dc1fad3c04bb1cccb7c834db051a7ac2e4c60301996c93071ea416b421759935659cf62ca5f13ae07c3b195c148159d8beb03d440b00f5305765f20c0c46eee59c6d16206402db1c715e888bde59c781f35a7cc7c1c5ecb2155ae3e959c0964cc1ef8d7c69d1458a9a42f95f4c6b5b996345712aa290fbbf7dfd4a6e86463022a3f4725f6511bf7ea5e95c707cd3573609aadeaf540152c495f37fe6ec8bb9fa2aa61d15735934f4737928fde90ba995722465d4a64505a5201f07aa58cfd8ae226e02070b2dbf512b975319a7e8753b4fdae0eb4922869cc8e25c4a5560c2a0685de3ac392a8925ba882004894742e43ccfc277439ec8050a9aeb42932e01c840dfcedcc34d3991289a62c17d1284c839514b93351dbb2dda81f924565d70e7079d5b8126caab7a4a1c731655a53bcc09f5d63ec9086dea650055985edfa8297d9c95410c5d1894d17d5930549adbc2b8733c99fe62e17c4de34a5d89b12d18e42a422d2ce779c2c28eb2d98003d5cd323fcbecf02b5066e0e734810f09ed89013c00f011bd220f2e5d6a362df90599198a093b03c8d8efbfe0b617592faf1e64220c4440b53ffb47164f369c95290ba9f3108d686c57db645c53c012e57af25bd6693e2cc6b57651af1591fe5d8916640ec017c253df0606bb6b3035fae748f3d4034223b1b5efbf5283e778c1094291cf7b19be0f317350e6f8518fde0efb1381fb6e16c241f7f17a5210693a274159e7fac868cd0dc4359c3d9eefea0d9e31e43fa651392c65a543a59b3eee3a639dc9417d056a5ff0f160beee2eac29a7d88c0982cf70b5a46379f21e506aac61a9bb1b8c2b9dab0e44a823b61d0aa11d94f76a4a8e21f9d4280683208f4ea911116f6fd6a97426934ec3426b8c8f703da85e9dcf99336136003728b8ecdd04a389f6a817a78bfa61ba46020bf3c34829508f9d06d1553cd987aac380d86f168843ba3904de5f7058a41b4cd388bc9ce3aba7ee7139b7fc9e5b8cfaaa38990bd4a5db32e2613e7ec4f5f8b1292a38c6f4ff5a40490d76b126652fcf86e245235d636c65cd102b01e22781a72918c'),
                    k_expected=unhex('7264bde5c6cec14849693e2c3c86e48f80958a4f6186fc69333a4148e6e497f3'))
        # Decaps test from test group 4, test case 77 (reject)
        decaps_test('mlkem512',
                    dk=unhex('69f9cbfd1237ba161cf6e6c18f488fc6e39ab4a5c9e6c22ea4e3ad8f267a9c442010d32e61f83e6bfa5c58706145376dbb849528f68007c822b33a95b84904dcd2708d0340c8b808bcd3aad0e48b85849583a1b4e5945dd9514a7f6461e057b7ecf61957e97cf62815f9c32294b326e1a1c4e360b9498ba80f8ca91532b171d0aefc4849fa53bc617932e208a677c6044a6600b8d8b83f26a747b18cfb78beafc551ad52b7ca6cb88f3b5d9ce2af6c67956c478cef491f59e0191b3bbe929b94b666c176138b00f49724341ee2e164b94c053c185a51f93e00f36861613a7fd72febd23a8b96a260234239c9628f995dc13807b43a69468167cb1a8f9dd07ee3b33238f63096ebc49d5051c4b65963d74a4766c226f0b94f1862c2124c8c749748c0bc4dc14cb34906b81c5524fb8100798542dc6cc2aa0a708575eabcc11f96a9e61c017a96a7ce93c42091737113ae783c0ae8755e594111edfabfd86c3212c612a7b62afd3c7a5c78b2f07344b789c2b2dbb5f4448be97bba4233c0039c0fe84300f9b03ac99497e6d46b6e95308ff84790f612cf186ec16811e80c179316a63b25703f60b842b61907e62894e736647b3c09da6fec5932782b36e0635085a3949e694d7e17cba3d9064330438c071b5836a770c55f6213cc1425845de5a334d75d3e5058c7809fda4bcd78191da9797325e6236c2650fc604ee43a83ceb34980084403a33259857907799a9d2a713a633b5c904727f61e42520991d655705cb6bc1b74af60713ef8712f14086869be8eb297d228b325a0609fd615eab7081540a61a82abf43b7df98a595be11f416b41e1eb75bb57977c25c64e97437d88ca5fda6159d668f6bab8157555b5d54c0f47cbcd16843b1a0a0f0210ee310313967f3d516499018fdf3114772470a1889cc06cb6b6690ac31abcfaf4bc707684545b000b580ccbfcbce9fa70aaea0bbd9110992a7c6c06cb368527fd229090757e6fe75705fa592a7608f050c6f88703cc28cb000c1d7e77b897b72c62bcc7aea21a57729483d2211832bed612430c983103c69e8c072c0ea7898f2283bec48c5ac81984d4a5a83619735a842bd172c0d1b39f43588af170458ba9ee7492eaaa94ea53a4d38498ecbb98a5f407e7c97b4e166e397192c216033014b878e938075c6c1f10a0065abc3163722f1a2effec8d6e3a0c4f7174fc16b79fb5186a75168f81a56aa48a20a04bddf182c6e179c3f69061555ef7396dd0b7499601a6eb3a96a9a22d04f1168db56355b07600a20370637b645976bbd97b6d6288a0d3036360472e3ac71d566db8fbb1b1d76cb755cd0d68bdbfc048eba2525eea9dd5b144fb3b60fbc34239320cbc069b35ab16b8756536fb33e8a6af1dd42c79f48ad120ae4b159d3d8c319060cce569c3f6035365585d34413795a6a18ec5136ab13c90e3af14c0b8a464c86b9073222b56b3f7328aea798155325911250ef016d72802e3878aa50540cc983956971d6efa352c02554dc760a5a91358ea56370884fd5b3f85b70e83e4697deb1705169e9c60a74528cf15281cb1b1c457d467b5f93a60373d10e0cf6a837aa3c9596a72bec29b2d7e58653d533061d381d51759752217eb46cac7807c4ad38b611644acf0a3f26b6b084ab47a83bf0d696f8a4768fc35bca6bc7903b2a237c27749f5510c863869e6ae56bb2afe4771c9221874f50f5b14baad5993b49238fd0a0c9f79b7b4584e41301f7a885c9f91819bea00d512581730539fb37e59e86a6d19ca25f0a811c9b428ba8614aa4f94807bc031cbcc183f3bf07fe2c1a6eba80d5a706ee0dab27e231458025d84a7a9b0230501116c290a6bb50626d97b939850942828390b0a2001b7853ad1ae9b011b2db36caeea73a2328e3c56485b491c299115a017c907ab54317260a593a0d7ba6d06615d6e2ca84b860eff3ccb597211bfe36bdef8069afa36c5a73392722650e4957dca597acba5605b63c163cfa94b64ddd62301a4332083361972589db0599a694dd4547a5ee9196577c22ed427ac89bb8ba3753eb76c41f2c1129c8a77d6805fa719b1b6ca11b740a78a3d41b5330526ab87d58d5925315a1485edc647c1604eb38138de637ad2c6ca5be44e1008b2c0867b229ccc36619e2758c4c2029eaeb26e7a803fca305a59cd585e117d698ece011cc3fce54d2e114545a21ac5be6771ab8f13122fad295e745a503b142f91aef7bde99998845fda043555c9c1ee535be125e5dce5d266667e723e67b6ba891c16cba174098a3f351778b0888c9590a9090cd404'),
                    c=unhex('5c26d456c6c7b0e8df0b125e5d5428fe393655127a5e05bdd1bcac14c47493783097b6185058fa700555dd8af10f0f979a39a603826ffeb0b44e9487539f3f1a07c673e96640ddf754c8b98cd83473568b49d095f682c1acf0e160ab93eb41a16a57d53b419620d351c837315080d530845cf8d63cfccdb6e9dfbe220a2c14221aa392e6337fa364df0d2e0398f15ac3dc822b5dd7217081107a45c8cb8eaca51e034117962aee7ec0ee212fa67a5d4b07d355a0981e4285116ecf5ca9fab6e3105e4de4aec5e32938a1eb91e65ce7b39c3b9829aa1e72b8092c3622e519ee092fac8106d6597ceb941c763288723cb55044a36d4181052a78b424b0de1b0260f624a8d3b317095371ee9beea9272250d598ac63c2138d23f99087777a902eba2163171a07546b72fce7f86ee3b1dc1b8eac85440b8d241742c3771f91bf981909e4f3e2505c594761259ed3aada6aa09181b99037a395d66e6ee4bbef97de6ba36c53a1808cba50938038c151603105bd6a4199ea44bf4b08961672598cb708f896e03cd9b8f8ad89decfbe6be0ef0006b7bd2f4aa6eb21c0218ede601d46924cf391ae3a44e43d96ebe84a630937c3409ef0710970c27e3add4e64dc64e83942abea9ccf498ef1fe72b254043d2775a37e0b5ddd3f596ea131e0734afa9d0223f4cd9d1ab7304ca979ad37f717bedc3a9526f8fc94433fe4614f82e709456f39bee7bacc84e5a70114af1c2ac8b9b3faa81c8f35f5a5d24189e1a457f58166473f5f1df0170aab5e4ac8fc719f945ccbe6f2fed24b23321d95c4c850b278b8c4ea02e3098d5a599aa3d842cf889b7f284ac5e6e66386d63f2c860b997966b4df2c32288a50045012b7362727b856af4f8258509b563758752ffbb1040f3c2ad8b0ded64fc15c95c1a16de0dae6625a9effce190fc7f3261d844c114913c6b1152a258a37761b81879b59c37a1dfac07c3e934510b45da44c2581a79dafbf00fabb207306269d9b74b93f4367b3ba22ccc51b362de16e49d9fdbf8cff84f6ce6892ca2245d34ceb9c8759e702832b66a572de9f3016a38f7328700f96b2e947'),
                    k_expected=unhex('a4a24e182fea12ff128ab2d4afe6569817513ffc547db70636752c9c66c002b8'))
        # Decaps test from test group 5, test case 86 (reject)
        decaps_test('mlkem768',
                    dk=unhex('1e4ac87b1a692a529fdbbab93374c57d110b10f2b1ddebac0d196b7ba631b8e9293028a8f379888c422dc8d32bbf226010c2c1ec73189080456b0564b258b0f23131bc79c8e8c11cef3938b243c5ce9c0edd37c8f9d29877dbbb615b9b5ac3c948487e467196a9143efbc7cedb64b45d4acda2666cbc2804f2c8662e128f6a9969ec15bc0b9351f6f96346aa7abc743a14fa030e37a2e7597bddfc5a22f9cedaf8614832527210b26f024c7f6c0dcf551e97a4858764c321d1834ad51d75bb246d277237b7bd41dc4362d063f4298292272d01011780b79856b296c4e946658b79603197c9b2a99ec66acb06ce2f69b5a5a61e9bd06ad443ceb0c74ed65345a903b614e81368aac2b3d2a79ca8ccaa1c3b88fb82a36632860b3f7950833fd0212ec96ede4ab6f5a0bda3ec6060a658f9457f6cc87c6b620c1a1451987486e496612a101d0e9c20577c571edb5282608bf4e1ac926c0db1c82a504a799d89885ca6252bd5b1c183af701392a407c05b848c2a3016c40613f02a449b3c7926da067a533116506840097510460bbfd36073dcb0bfa009b36a9123eaa68f835f74a01b00d2097835964df521ce9210789c30b7f06e5844b444c53322396e4799baf6a88af7315860d0192d48c2c0da6b5ba64325543acdf5900e8bc477ab05820072d463affed097e062bd78c99d12b385131a241b708865b4190af69ea0a64db71448a60829369c7555198e438c9abc310bc70101913bb12faa5beef975841617c847cd6b336f877987753822020b92c4cc97055c9b1e0b128bf11f505005b6ab0e627795a20609efa991e598b80f37b1c6a1c3a1e9aee7028f77570ab2139128a00108c50eb305cdb8f9a603a6b078413f6f9b14c6d82b5199ce59d887902a281a027b717495fe12672a127bbf9b256c43720d7c160b281c12757da135b1933352be4ab67e40248afc318e2370c3b8208e695bdf337459b9acbfe5b487f76e9b4b4001d6cf90ca8c699a174d42972dc733f33389fdf59a1daba81d834955027334185ad02c76cf294846ca9294ba0ed66741ddec791cab34196ac5657c5a78321b56c33306b5102397a5c09c3508f76b48282459f81d0c72a43f737bc2f12f45422628b67db51ac1424276a6c08c3f7615665bbb8e928148a270f991bcf365a90f87c30687b68809c91f231813b866bea82e30374d80aa0c02973437498a53b14bf6b6ca1ed76ab8a20d54a083f4a26b7c038d81967640c20bf4431e71dacce8577b21240e494c31f2d877daf4924fd39d82d6167fbcc1f9c5a259f843e30987ccc4bce7493a2404b5e44387f707425781b743fb555685584e2557cc038b1a9b3f4043121f5472eb2b96e5941fec011ceea50791636c6abc26c1377ee3b5146fc7c85cb335b1e795eec2033ee44b9aa90685245ef7b4436c000e66bc8bcbf1cdb803ac1421b1fdb266d5291c8310373a8a3ce9562ab197953871ab99f382cc5aa9c0f273d1dca55d2712853871e1a83cb3b85450f76d3f3c42bab5505f7212fdb6b8b7f6029972a8f3751e4c94c1108b02d6ac79f8d938f05a1b2c229b14b42b31b01a364017e59578c6b033833774cb9b570f9086b722903b375446b495d8a29bf80751877a80fb724a0210c3e1692f397c2f1ddc2e6ba17af81b92acfabef5f7573cb493d184027b718238c89a3549b8905b28a83362867c082d3019d3ca70700731ceb73e8472c1a3a093361c5fea6a7d40955d07a41b64e50081a361b604cc518447c8e25765ab7d68b243275207af8ca6564a4cb1e94199dba1878c59bec809ab48b2f211badc6a1998d9c7227c1303f469d46a9c7e5303f98aba67569ae8227c16ba1fb3244466a25e7f823671810cc26206feb29c7e2a1a91959eeb03a98252a4f7412674eb9a4b277e1f2595fca64033b41b40330812e9735b7c607501cd8183a22afc3392553744f33c4d202526945c6d78a60e201a16987a6fa59d94464b56506556784824a07058f57320e76c825b9347f2936f4a0e5cdaa18cf8833945ae312a36b5f5a3810aac82381fdae4cb9c6831d8eb8abab850416443d739086b1c326fc2a3975704e396a59680c3b5f360f5480d2b62169cd94ca71b37bc5878ba2985e068ba050b2ce50726d4b4451b77aaa8676eae094982210192197b1e92a27f59868b78867887b9a70c32af84630aa908814379e6519150ba16439b5e2b0603d06aa6674557f5b0983e5cb6a97596069b01bb3128c416680657204fd07640392e16b19f337a99a304844e1aa474e9c799062971f672268960f5a82f950070bbe9c2a71950a3785bdf0b8440255ed63928d257845168b1eccc4191325aa76645719b28ebd89302dc6723c786df5217b243099ca78238e57e64692f206b177abc259660395cd7860fb35a16f6b2fe6548c85ab66330c517fa74cdf3cb49d26b1181901af775a1e180813b6a24c456829b5c38104ece43c76a437a6a33b6fc6c5e65c8a89466c1425485b29b9e1854368afca353e143d0a90a6c6c9e7fdb62a606856b5614f12b64b796020c3534c3605cfdc73b86714f411850228a28b8f4b49e663416c84f7e381f6af1071343bf9d39b45439240cc03897295fea080b14bb2d8119a880e164495c61bebc7139c11857c85e1750338d6343913706a507c9566464cd2837cf914d1a3c35e89b235c6ab7ed078bed234757c02ef6993d4a273cb8150528da4d76708177e9425546c83e147039766603b30da6268f4598a53194240a2832a3d67533b5056f9aaac61b4b17b9a2693aa0d58891e6cc56cdd772410900c405af20b903797c64876915c37b8487a1449ce924cd345c29a36e08238f7a157cc7e516ab5ba73c8063f726bb5a0a0319e57127438c7fc601c99ccaae4c1a83726fdcb5045ed1a82a985ea995396d77272c66ce493289f6110910f37c2741ce47026a6f8261999c6482572b1693912ef12eebea7acf9234fb409f2a6090e6b0bfd895469d0b2a921bb723f87a33ea5465ab90f514b67698c0768b6ca498b022c512fa0875f054aa2265867e31c0e522651e024a07d60dd9f633166921f4126bc2b6aa01cc15a09b85bff8218c5aae95bc1ffb26ae5a137670f04910ca9d7241b6660c394c5455917746a26682fb71a432ea9530e839bdeb07433004f45a0ddaa0b24e3a566a540815f281e3fc259ac6cbc0acb8d62268b603bc676ab415c474bb94873e4487ae31a4e3845c79901550890ee8784eef904fee62ba8c5f952c68413052e0a7e3388bb8ff0ad602ae3ea14d9df6dd5e4cc6a381a41da5c137ecc49df587e178eaf47702ec623780691a3233f69f12bd9c9b9637c51378ad71a831055277254cc63c5ad4cb76b4ab82e5fca135e8d26a6b3a89fa5b6f'),
                    c=unhex('74a26c7d27146a22c7eab420134e973799cec1da2df61ae0fa7905a3a47485a063076bfa22d6e4fe5059de0a32e38f11abd63f990e91bd0e3a5bc6e710dfe5dc0f6d4a18147ebc2e2d9b179374d83692c53efbd45f28a2a928c2494f903576c410eb1773895ebeadb119960eebda9c3c710795a6d9b781fc58b30d08107f4e20944a382afb079f31d21724f2c26e6a53412f0a908be7586f2b3d6d7c1dea0270e98aa209244bd88ed68aae01432342ba5f49e015cb476b5b78d15ea77a354cc9e9fd07137d8760be42fd4746c62c02028e7b405ddc95df3d021921cfeddb3d961b957eca302a263dab2dc117beb3e79efacfcf936dfc09fc0d19c358d724fa381ea06ca067c384e944302c3907ab15a1da4b41352692add59b061541f07eff25ec42f46e1a0e370cad06ff3fd997d4d2c5648af762231b382d0593401936cba21551a2ae30d8e8effcf43916b83138bb5e610364429879fa9cdd5b7d3cf2feabaa1dc8d50ce69402e21103e795df7074d1fcf65f8a4e18986d5417780602c63be5a044863384bd3d8ffb685eac567ed8349dcf2ceb702b7375b145729998049d13e2cd466cf2231b9d3a20018ee908f8514a6c6a89df7232f91fcd84b81ebc8bc539e9a37a4324755564be1bf4fa1fb4571e0abbc9b52f9d090c33be599de6c8532c7cb7ec8b4e2d3c07505280e99923865903ffd18bc13b9c8164aa1eae84e38d3f57fdb8801785f105a6a8574bd2fe9bf305848e525330bc2d24f0257e47a4950f433a9233e8cdeba81dbae7d8c1a06d01f70de6ef663207d84952827bab3d451cbea0990007fbdb4240fe899a706f7c1563e05c70be9d575189ef83e0cf76195f6652491cce04f1ce2092170a92e0dd7301246a4c44fc0b4ee6aaa63fc7027840abd2ec25f654589738cd38b9e10b975cfb6c1d2eb4da97736998f84fdddd810d72da3c5ab13507420ddbfaa4f7750c1fae9c7dfb30f40a12aea689fc78da900020e3abb32a364d5c6b3c7544a1b5734a41e95c8314b448cd0b738d829af772a8f81c51adba2d85f326c8f5d6961cf12d44a9bedea00d1df5b48f429b1ce0c15ea5f5bc10b017247ba2c6be922b0563b8e9698677cb6c45ccf2081bf84219d2904c11ff92199f8aefad62d8608e200802c5a07202cc820e9e520e31bf36a83002eca4018b0b3a398801562aa86c77ab0d50a8fbc3768b0a643b97e7f9072168de29b8175999c9aa48d301a3f0303172e9c7d4f16329d5ca9d42397c3982e10c9da42de88bd6c2ab91c1e71e778e58bb8f801f207a88a9b47f9c687afbba34eda6d2899e4fa0008aa2b539711753dc7c07f614e814f683d6c037562ae1fbbe6d7d5fa54b7a6d9451e11b01aaccc3bf2ed64742dd100e0eab2df6cccf937b6d5981eca0e01f3245cf26a72ad1adf066c8f5430d72f509963a657d85e554c14e26e8bec5d5f3ab998c9b29f16b04747d80749b30e51fd2a7f690c22f9986aaf6358d6fab8ded54971b32641de2b258590eeaa6bf1f32324a7c4c983f49466d86'),
                    k_expected=unhex('3d23b10df232a180786f61261e85278251746580bebca6acbad60aef6952be69'))
        # Decaps test from test group 6, test case 97 (reject)
        decaps_test('mlkem1024',
                    dk=unhex('8445c336f3518b298163dcbb6357597983ca2e873dcb49610cf52f14dbcb947c1f3ee9266967276b0c576cf7c30ee6b93dea5118676cbee1b1d4794206fb369aba41167b4393855c84eba8f32373c05bae7631c802744aadb6c2de41250c494315230b52826c34587cb21b183b49b2a5ac04921ac6bfac1b24a4b37a93a4b168cce7591be6111f476260f2762959f5c1640118c2423772e2ad03dc7168a38c6dd39f5f7254264280c8bc10b914168070472fa880acb8601a8a0837f25fe194687cd68b7de2340f036dad891d38d1b0ce9c2633355cf57b50b896036fca260d2669f85bac79714fdafb41ef80b8c30264c31386ae60b05faa542a26b41eb85f67068f088034ff67aa2e815aab8bca6bf71f70ecc3cbcbc45ef701fcd542bd21c7b09568f369c669f396473844fba14957f51974d852b978014603a210c019036287008994f21255b25099ad82aa132438963b2c0a47cdf5f32ba46b76c7a6559f18bfd555b762e487b6ac992fe20e283ca0b3f6164496955995c3b28a57bbc29826f06fb38b253470af631bc46c3a8f9ce824321985dd01c05f69b824f916633b40654c75aaeb9385576ffde2990a6b0a3be829d6d84e34f1780589c79204c63c798f55d23187e461d48c21e5c047e535b19f458bba1345b9e41e0cb4a9c2d8c40b490a3babc553b3026b1672d28cbc8b498a3a99579a832feae74610f0b6250cc333e9493eb1621ed34aa4ab175f2ca231152509acb6ac86b20f6b39108439e5ec12d465a0fef35003e14277a21812146b2544716d6ab82d1b0726c27a98d589ebdacc4c54ba77b2498f217e14e34e66025a2a143a992520a61c0672cc9cced7c9450c683e90a3e4651db623a6db39ac26125b7fc1986d7b0493b8b72de7707dc20bbdd43713156af7d9430ef45399663c2202739168692dd657545b056d9c92385a7f414b34b90c7960d57b35ba7dde7b81fca0119d741b12780926018fe4c8030bf038e18b4fa33743d0d3c846417e9d5915c246315938b1e233614501d026959551258b233230d428b181b132f1d0b026067ba816999bc0cd6b547e548b63c9eaa091bac493dc598dbc2b0e146a2591c2a8c009dd5170aae027c541a1b5e66e45c65612984c46770493ec896ef25aa9305e9f06692cd0b2f06962e205bebe113a34ebb1a4830a9b3749641bb935007b23b24bfe576956254d7a35aa496ac446c67a7fec85a60057e8580617bcb3fad15c76440fed54cc789394fea24452cc6b0585b7eb0a88bba9500d9800e6241afeb523b55a96a535151d1049573206e59c7feb070966823634f77d5f1291755a243119621af8084ab7ac1e22a0568c6201417cbe3655d8a08dd5b513884c98d5a493fd49382ea41860f133ccd601e885966426a2b1f23d42d82e24582d99725192c21777467b1457b1dd429a0c41a5c3d704cea06278c59941b438c62727097809b4530dbe837ea396b6d31077fad3733053989a8442aac4255cb163b8ca2f27501ea967305695abd659aa02c83ee60bb574203e9937ae1c621c8ecb5cc1d21d556960b5b9161ea96fffebac72e1b8a6154fc4d88b56c04741f090cbb156a737c9e6a22ba8ac704bc304f8e17e5ea845fde59fbf788cce0b97c8761f89a242f3052583c6844a632031c964a6c4a85a128a28619ba1bb3d1bea4b49841fc847614a066841f52ed0eb8ae0b8b096e92b8195405815b231266f36b18c1a53333dab95d2a9a374b5478a4a41fb8759957c9ab22cae545ab544ba8dd05b83f3a613a2437adb073a9635cb4bbc965fb454cf27b298a40cd0da3b8f9ca99d8cb4286c5eb476416796070ba535aaa58cdb451cd6db5cbb0ca20f0c71de97c30da97ec7906d06b4b939396028c46ba0e7a865bc8308a3810f1212006339f7bc169b1666fdf475911bbc8aaab41755c9a8aabfa23c0e37f84fe46999e030494b9298ef9934e8a649c0a5cce2b22f31809afed23955d87881d99fc1d352896cac9055bea0d016ccba7805a3a50e221630379bd01135221cad5d9517c8cc42637b9fc0718e9a9bb4945c72d8d11d3d659d83a3c419509af5b470dd89b7f3accf5f35cfc322115fd66a5cd2875651326f9b3168913be5b9c87ae0b025ec7a2f4a072750946ac61170a7826d9704c5a23a1c0a2325146c3bc1858826c6b39279c2da7438a370ed8a0aa5169e3bec29ed88478732758d454143e227f8595883297842e6af133b17e4811b0f5713ac73b7e347423eb92822d2306fa14500a7207a0672672046544acc4ea9c16ed7421a069e0d737a98628519c6a29a424a868b46d9a0cc7c6c9ddd8b8bcbf422c8f48a73143d5abb66bc55499418430802bac544463cc7319d17998f29411365766d04c847f3129d9077b7d8339bfb96a6739c3f6b74a8f05f9138ab2fe37acb57634d1820b50176f5a0b6bc2940f1d5938f1936b5f95828b92eb72973c1590aeb7a552ceca10b00c303b7c75d402071a79e2c810af7c745e3336712492a42043f2903a37c6434cee20b1d159b057699ff9c1d3bd68029839a08f43e6c1c819913532f911dd370c7021488e11cb504cb9c70570fff35b4b4601191dc1ad9e6adc5fa9618798d7cc860c87a939e4ccf8533632268cf1a51aff0cb811c5545cb1656e65269477430699ccdea3800630b78cd5810334ccf02e013f3b80244e70acdb060bbe7a553b063456b2ea807473413165ce57dd563473cfbc90618ade1f0b888aa48e722bb2751858fe19687442a48e7ca0d2a29cd51bfd8f78c17b9660bfb54a470b2ae9a955c6ab8d6e5cc92ac8ed3c185daa8bc29f0578ebb812b97c9e5a848a6384de4e75a31470b53066a8d027ba44b21749c0492465f9072b28376c4e290b30c1863f9e5b79996083422bd8c272c10ecc6eb9a0a8225b31aa0a66e35b9c0b9a79582ba20a3c04cd29914f083a0158288ba4d6eb62d87264b912bca39732fbde536a377ad02b8c835d4a2f4e7b1ce115d0c860beaa7955a49ad689586a89a2b9f9b10d1595d2fc065ad018a7d56c614471f8e946fe8ab49e8226591119fcadb4f9a861631378736b6688b782d58e97e4572753a9664b6b8536812b25911aa76a242375433192738eee762f6b84315bb3436231e0a9b277ed28ae0050728346457e13405062db2804b8da60bb5c793d4cc0e101cba2d9182fd7124ff52bf4ca28292ac26d678088953971dba0b6fec2c9659353291c70c5b9245a0ca253304afd3c95102bea66875c6201680b4bda38687b648c28eb37478e3bc00ca8a3cc27204642b42b68fcbe7b21a366d0668a5029a7deef94cdd6a95d7ea8931673bf7112d4042107b1b8b9700c974f9c4e83a8facd89bfe0ca3cc4c2fce80a03d3576c222a792b72b1f070ab7f6b6f2b5ca2af5054afa70a896990159b45d1003e2a05648675e596016f1b71dd0f7bda7e2097fc73b3a143d12c726020ac34958ad7062b92b9abf3ca6be5ae29f57135e625a367971837e6363d1532094e022a23467cf932e1f89b5b0803c1ec99b585a78b5865096746f32258214ecb38065c97f455e155acc2dd005a9c76bed59cda73837d303504e6c976a606a2be7bbec5948b91a349e8936688cc0279754b743abc58666b19b6c3260051f19206bb962bb6633eb0048e32baacc5b020d02c86ca9770ad469db54a106ac73a35b8057422b3db202c5a5b4e3d535f0fc99326c4b8b7b16f1cb5af96803fa8c195fc0bceddaaf012a51728b76489082373c91e92c87acca795160782e3b0dd643544bb96abc2708d49b759cf057aa223bafd96a330baf39810fe8671b4343c297da1e1969c996216ab5106da668941b160d4477017136cbca5b5a8d44c4a8b1cf3ef79785e5aa25c3a1ad6c24fd140f79207de5a499f8a1534ffa804aa7b3889cbe25c0414704aa57897f17862364eca56258007248813912b836497f0359c2f7238a05d305a0ea152e72b44417a868134e91b3ca7931232fd4c25f8c2a492a339cdc0a138967211451f2562678fa14080a34436c42b07865ac036a81e97a7787a938025caf813450368bed0c94b1857604526405d27a1c1abc81b5b6ec13c71930a97d9232cf7021ef87a4d155328e62b583a83b4af21f9f5750f8575150424f63b899d71cad267c09e4467146e16e9b6c653f008c311375e2e006d4076a546b82f5314222f7c654317e79ec6035b73faf491757e61c828326d53044541c4d4537abd3ea1e67998c3382974ca78ae1b1960e4a9226b0219ab070f0d7aa66d76f9316adb80c54d6499771b471e8168d47bcaa08324ab6ba92c3a70275f24fa4dc10e251633fb98d162bb5537202c6a553ce7841c4d40b873b85ca03a0a1e1cfade6ba5180ab1323ccba9a3e9c53d37575ab1fd9e7316c6feecb0a14df6f2da56c2f56f55a89635cfcfda47927af1f0a47b2d4e4e61634b1b51d37a3a307a972420de1b7a481b83e583b6af16f63cb00c6'),
                    c=unhex('4f90106ff7c3dc4e47417f31ab56b1c5e426c1ecd5878aad2b705e75062da5fa6f4d18b704c941c6c6d941fd21191a69210bc39e24950d9f851b6de8ce30023dc7536439104d42245f3e04e6aa6763f8ac97adbd04cc69547bce0bf290ffb5d12946301174af1b0868c14d4293fa9dcc5b23f809b02cc78defe7f27935b9b681e531fc21ccb2af8ef6144d8498e63e0ee48af8d4cef7ac1f669ac740b06f79ddb58e794f2fc2ca832e05a0374c18a4f2cc78343eea064abc5f468f4dd11e0b6e8fa1d18a221d8241450c05eb9edf90d9d7f666ac82e7fd44af9328e0bc6004d5b114e80e9b980d18e081d771dfcb2acfd40142a2eb33234f75733eab7d8ee8a5a6f796681a4a8af85cce86971b821d4ad8371049e94e280b77b15d111a42aeadfc08d4f804bd78885443e81a393df7c8754c460915846e09a0596587460038f55d06ec21434a1c2df44d0c16706e8d2b83f0e7833976ef05bf1d9f0ddc9a37597e401b817c2bec8e02eb9df7591e239f25f8648e7f2f4f673093bd9cb703da32b353f58514c6ab55748b194e52f153d52f5f33fe95c5f9f65ea97ba721e8ddf333b64d233a867a12701e00c5d8a9b5ae344f3d847c27c079dcc9c3b40ec4604a9f041e7987e8b930c658b9a132de4e422c0e27553a2a0eab8c859eb0e5677e83272725c5c1652e61b9bbf5c9c59bc2357a4d1db9c607f34dc1ba074b84dfc69e4097a7ad2ba9a58000027296ad39fc1ce218a5eec7adfa8aa3b9100b0b603cfc83c152589e12e6bd9ee10c49131a701d315dfec38e018328916f9ffaa7305cfb66781707d2d1020eb782f9f003db4e46b87d693f62e8bde170141ff71f26ddf5310c00c9163655f5217dd2c8b0466ac89db55bd7fb3b0964bc9009e9686185117dcb50d6d0297753cf7f1217e819ee60e3f0faec4a5af0c2ea83ccde15cf045c6961de8ff6235c9d93ba4c89b7a82a7471fcfb0b8ead54d56e8a1de21b3933ac5b4a0689eef3598926e17bbb16aec61ec30a2ccc0e0323ec282887c108c3a4e83e3666493d8653d0e92443808c79d770bff48a49e65ae089fec790bba4c66354ef67a334c1ea5c6c5707b6928ebd1bdb6a940fa242c6ebd7f3e71272421c9082841a6cad2894bb8ac85f105d8bbc9e6f0a3df0d7c46f6e2f4cab904ed157afa85d4a852220a9636e1e8821643a9e4028d87a430432f09354b3973182385cf5abfc8f84982bee0bcbf5d18637399163a09eb45711e07c4458498c76979107cf91b3fc590ea4ad715d656d5e56dc32146580101c952e02ed7017960d54caaccc70607196980adbdaea420a52c0559ed23c9514f8ca7ab7f3baafd2fab58960a64128d5a50e9ad8db7d23a90ce64c1bc349d118d3603358377f84ff5a64457fa1cf41b27094bca72360bd429415b9ef9accb7a5d7b9e5f5fdca8fcfa4592e91d7e5120df7e3c6675af2211bb94d856a5d2285fbbb36984a1345590930b13232565d54812a9345324c232653190323cc67c840e478d09e6ddbcf999f7aa3b556f80332e67aca41ec0661088d7696bb64e9a98a0749faa9854d9b48754023bacaf3c8081a46157c6453bdc89341d3092f3b5337874ce5de559a56a2ffb7f401f6e28eecaf4fde5b60dea73d6b2182ef68e07a8297f3c959e17139b5dedc72c7a0e103aff866e89d1f62a1f6b97b61bc059bde5a2a06087ef783a441f23dd191c692d03c097ff9ee831f7715c6e508bf475e79a8353e84b06a9356045c8fd09fba35879069b9a3f478fbd051143c13d753bc45f3040e85985efd6b149efa9455a18e2894e6ea0be58f451ff1156f93cc7117b5d091e9dd50d41bfccd44f2c4eb7812aefd13c8b68d7f0103bb6ca38d233b6aadd01845b7e44d13c1cb1577d6c4354b063991344787f8c0be667a7440b98917ad64cc2ef2bc82efc3398b3b1b238540756ce9fc5edd26cc20e761d592a1a0530aa8befcfe8dadbac99a417ca0827f4983ff5be656669f2b5f985ff6b16c44bbea131d1fcc70fc53bf31ef225d1f5d41863b51b57ea65c6164f7531ae492efa64161b7daba3ef4586f3459be8a962367dc276597b98e91ff594efe8849bad4cf91b9e5f244cf03ca9615be128e96958533544a56e735994b92e4ef0d5fab54b78ec66641c7463f225d261c144f00a0270741d7a511994833635a8a9b670cbfbef239bf83327e247943b205da68db94e3f3'),
                    k_expected=unhex('7545cc458e0a274a83b13554224f0bd01d57cc4775ad12468d3fee5b08c93a6a'))

    def testMLDSA(self):
        # As of 2026-12-15, a set of ML-DSA test vectors live in a git
        # repository at https://github.com/usnistgov/ACVP-Server
        #
        # Within that repository, the three useful files (as of commit
        # c719d09ba78c58c8a2083f0967c23fafb2e088bc) are:
        # gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        # gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        # gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json
        #
        # containing, respectively, tests of key generation, signing,
        # and verification. (The verification tests include negative
        # ones - wrong signatures expected to be rejected.)
        #
        # The full set of test cases is too large to transcribe into
        # here. But you can run them in full by setting the variable
        # names below to local pathnames where those two files can be
        # found.
        keygen_json_path = None
        sign_json_path   = None
        verify_json_path = None

        def keygen_test(params, seed, pk_expected, sk_expected):
            pk_got, sk_got = mldsa_keygen_internal(params, seed)
            self.assertEqualBin(pk_got, pk_expected)
            self.assertEqualBin(sk_got, sk_expected)

        def sign_test_mu(params, sk, mu, seed, sig_expected):
            if seed is None: # for tests of deterministic signing
                seed = bytes([0] * 32)
            ok, sig_got = mldsa_sign_internal_mu(params, sk, mu, seed)
            self.assertEqual(ok, 1)
            self.assertEqualBin(sig_got, sig_expected)

        def sign_test_msgint(params, sk, msg, seed, sig_expected):
            if seed is None: # for tests of deterministic signing
                seed = bytes([0] * 32)
            ok, sig_got = mldsa_sign_internal_msg(params, sk, msg, seed)
            self.assertEqual(ok, 1)
            self.assertEqualBin(sig_got, sig_expected)

        def sign_test_ext(params, sk, msg, ctx, seed, sig_expected):
            if seed is None: # for tests of deterministic signing
                seed = bytes([0] * 32)
            ok, sig_got = mldsa_sign_external_with_seed(
                params, sk, msg, ctx, seed)
            self.assertEqual(ok, 1)
            self.assertEqualBin(sig_got, sig_expected)

        def verify_test_mu(params, pk, mu, sig, ok_expected):
            ok_got = mldsa_verify_internal_mu(params, pk, mu, sig)
            self.assertEqual(ok_got, ok_expected)

        def verify_test_msgint(params, pk, msg, sig, ok_expected):
            ok_got = mldsa_verify_internal_msg(params, pk, msg, sig)
            self.assertEqual(ok_got, ok_expected)

        def verify_test_ext(params, pk, msg, ctx, sig, ok_expected):
            ok_got = mldsa_verify_external(params, pk, msg, ctx, sig)
            self.assertEqual(ok_got, ok_expected)

        if keygen_json_path is not None:
            with open(keygen_json_path) as fh:
                keygen_json_data = json.load(fh)
            for testgroup in keygen_json_data['testGroups']:
                # Convert "ML-DSA-44" from the JSON to "mldsa768"
                params = testgroup['parameterSet'].lower().replace('-', '')
                for testcase in testgroup['tests']:
                    with self.subTest(testgroup=testgroup['tgId'],
                                      testcase=testcase['tcId']):
                        keygen_test(
                            params, unhex(testcase['seed']),
                            unhex(testcase['pk']), unhex(testcase['sk']))

        if sign_json_path is not None:
            with open(sign_json_path) as fh:
                sign_json_data = json.load(fh)
            for testgroup in sign_json_data['testGroups']:
                # We don't support the pre-hashed variant
                # (HashML-DSA), so skip those tests
                if (testgroup['signatureInterface'], testgroup['preHash']) == (
                        'external', 'preHash'):
                    continue
                params = testgroup['parameterSet'].lower().replace('-', '')
                for testcase in testgroup['tests']:
                    with self.subTest(testgroup=testgroup['tgId'],
                                      testcase=testcase['tcId']):
                        if testgroup['deterministic']:
                            seed = None
                        else:
                            seed = unhex(testcase['rnd'])
                        if testgroup['signatureInterface'] == 'external':
                            sign_test_ext(
                                params, unhex(testcase['sk']),
                                unhex(testcase['message']),
                                unhex(testcase['context']), seed,
                                unhex(testcase['signature']))
                        elif testgroup['externalMu']:
                            sign_test_mu(
                                params, unhex(testcase['sk']),
                                unhex(testcase['mu']), seed,
                                unhex(testcase['signature']))
                        else:
                            sign_test_msgint(
                                params, unhex(testcase['sk']),
                                unhex(testcase['message']), seed,
                                unhex(testcase['signature']))

        if verify_json_path is not None:
            with open(verify_json_path) as fh:
                verify_json_data = json.load(fh)
            for testgroup in verify_json_data['testGroups']:
                # We don't support the pre-hashed variant
                # (HashML-DSA), so skip those tests
                if (testgroup['signatureInterface'], testgroup['preHash']) == (
                        'external', 'preHash'):
                    continue
                params = testgroup['parameterSet'].lower().replace('-', '')
                for testcase in testgroup['tests']:
                    with self.subTest(testgroup=testgroup['tgId'],
                                      testcase=testcase['tcId']):
                        if testgroup['signatureInterface'] == 'external':
                            verify_test_ext(
                                params, unhex(testcase['pk']),
                                unhex(testcase['message']),
                                unhex(testcase['context']),
                                unhex(testcase['signature']),
                                testcase['testPassed'])
                        elif testgroup['externalMu']:
                            verify_test_mu(
                                params, unhex(testcase['pk']),
                                unhex(testcase['mu']),
                                unhex(testcase['signature']),
                                testcase['testPassed'])
                        else:
                            verify_test_msgint(
                                params, unhex(testcase['pk']),
                                unhex(testcase['message']),
                                unhex(testcase['signature']),
                                testcase['testPassed'])

        # We replicate a small number of those test cases here, for
        # ongoing checks that nothing has broken.

        # Keygen test from test group 1, test id 1
        keygen_test('mldsa44', unhex("0b12fa1c4d28bc2ee27d7973ae400991b26c7d97497b4f4eef66d2d945bdd22b"), unhex("5b682f2dd89853916b342e63945ab7e29073e3813a8766bfdfbee9a9f900a5668349634b2c536f806fcbf0a8679e118591c501c214c4a4fef58b6f91b17c7d5203993ce83a39fbfe2e13b468b639beaff8cf7642a3b8bef2c610cd97092ef4caf32c453a07373c60971121dce9c4eae4a5b2ef6bb7978173748abcf8f32e58599369ef590d28b8ffb6daa6c00b9e2e1f9e90346f7b7c7ecce75fdf0d430cae451e3277c8fd4855f8e7f69977eb3b22276c4347deba3c8d83575a329c70a6eb8d7f5a44c8e3a48487e49f7fa0610795fabd0b8db4839d04f665b2f3e5423e2ffe3bd642fc59ac311f91991211581218c510bb90626bfa2097038493382f296262a86a2986168977b4018ea89697fd0c93bfab2b84c694703aed0032465283ff7cf9663a9ec00832ce04f9b2bd9f184d120cc90d791c3d27662b3ef73ea9931ed2361eb8e3024506fba95f6182001e0420fb840a5d6f6e3f69032c0d14c7a89c41d199b0e87496746449ab69746d7cb83670dd09dac3968f6c9d57d99711e3c176ae29716807d162ce9ecb2d5122fc2ebc623a8ce5538c77331d5ee6032abe1f8dd3f5577c6e7d16023824ebebf00b2ea045cba3830b856d8759dc4474d104cc79f7dd131a0fd955de21e173ff01e2c2adc132b3cbd5f5cab829c414c0fc1698a283d64f381c88f6a0e177e2c47af3ac004839303783aa5c531383059dda5e42effaa5b2ede59609abe2880a49373349d7e1c63f312acba1a62f864ba024b493302dacd416f263d5b5f99d462f6c8d0883132cbeb2e2658232e76b93a0912cd243c82c8045add731a1878bb46b4f334b6d576a3c708b09cfacc6fd86160dbb2e88287ef6cc27a7e282eaf9209ff74a2c6892f38afd892f5e3b2366e4f5b1a060b0169ead3e3e613c55880a6e32f1561b32a9f8682b7a5c3d593eac2c2c8e5b0f493eed0c1d970f0b9f930937432e4080923ca35b9a1a0d78b3eff761b38c72b87d2cfbbd862c6561212cae612d4a165e028f2bf83bac86e5bcfd4b5ee0b239f78a7d9226b7ac8377c21686e0bb6c4d6027486ba149444a564193846430d137145df8bc0cb1d3a414025cf3a4bc56221cd4360be102850fd36a916a3b5e96bcee4b74042c3b2b568c5d7dc4c19ca97e1c4c56c7d7e3a2e96846da5ba35b5998bace1b8fffaeb2e1d1f5492bac0953614bb69481541e20362c9b6e9c25ebb47356bd0a1221cd89f5ec55d63ece968169350ef98c4473a96c2747c2816956d1f6562efd2498135538df05584e014d3341c1a0d53f3c7276680dc4bcc7e0c5d85f7f683ae5fe54134a8f3eef99b4d4a25e1c33dc29980d8f38a2663e8ec8909e3a51605479b750d96fb286dc2f3dede7ff06adc610088278af8d572f14ec93f2759d002f5599bcc2b941a5c7811e70edd5f212e73611d37f0670fc2b1638bc36310f9737628bc27c5ea13086a3da07fb70f04250decc1f59ee5b2ade183d070ea810f555d112c7c2dd2ca213b1806dc5eb2d03958c59dfdf102676e35992db229c5690f93f4170b82190a6347f3f557a18dfdd0ab3ceb181dcbfade25b4e7533031b1dddfe6e7b500386ef3af1375f1d188bdb81700f1cea6deb75bd4c90a209fe7d47cff3b4bc92df70a07b21b78f18ec32bfa232da9d3ea2e51a90172aaa97eb07461b468a04749267a14f05b9b7d957d407542fbe21fa0d9a5abb4c82ddd84b102963fbceacc31236914e4fe53d5b8ca126f7bec7148ec58b0b088915c6180abab895f106c98290bc500b369bc700c6a767155163d76e88d6883795e62222aac4d477086c6cb38abb254ccae01846cf68e5ab563cda809abbcb8ea8c2f83c5ebd00"), unhex("5b682f2dd89853916b342e63945ab7e29073e3813a8766bfdfbee9a9f900a56632e694a90ddf47fd3fda7b44013747b5af0b234d1b96744e19cd4ba3679f79c979f5a256dd7d62f0c96c81ed9360659db876f2108a83cc771bb2efb12e43ce7152477a7418fa3d7c8d6bfbeea596f0d93340bc375769b4c75c77d6fa1895bf49930449d4800c4a446e0a830012462949a84d59c610632600a1c440c3340ad49230488048639400183400db82505a2892e0188050a86450242490a424dc864910136a18b4085a384d841691900891ca40899488080c328693283023458c04384888968de1986d581831d4a2458c242513426c4c1285e4060c98a22dd4280910c3210106462287800c47458a149111b99042a4909c284449266500917103064cc00052d1c04044b08dc2089219c90589200914022049144518228624b745430484c8c6118aa4299b42440b01714ab6311bb38440c664e0a010c1a68810374d0a95898c184010352608066de3340cda340ec0c668c4387160162dc0404220254c00b331d1c645d8284a440068d9c82ca2c409c142809bc26d22840d21356849426489480900162440006a42c66140146adb468114446aa40829d88681a3c224e12029a432289342698a468cc4b030c196700a288d4aa41089480652b051630664cbc244c13630514489213242c00010d1183214b86c21182119b12c0a8105cc2424e0380458222c9324911a888ca32664dcc0480b490d220592dba42c0c4891e0c811e3c4044c16280c15885b9009491612e1080818205253082e1427094212914296501b937114c821e0122292004402a74449068a9ac4105328281c4992e48605db824c99460161400413c06c44868011170e61084c12328564202842063289a20414478918932d94168d93104d548064e3c048a2384903094618138950240c1225282143202006684bb684c8886cda988840444e0033044410495a0429c832701485689022304ba26c0c216a0ba06418a0800a1264221684e1880c80c8601a415291a22810314e01024910298420079148244adbb644133124c3426848304020888861220c2340092222280a3666900662909621193580611262e4480c1920620ac04484446c08c1295b447243028113224d583806d9346a0cb530a3849143a28121c261594201c3126563264414034dd380301a396412c451a4162e08a128918470a11860412011a3a46861024dc9409013a608228720e1b8658a044a643860fb05f2ae82f538770b404789e75b2df34ae0290d2e4135c611eae7269fbbf68c75031d49926ed6538759ac0044ff21bdeb1cca3039a7e642ecfcc1f57afd2c19776048ea16481d55365e4f381f38d96df9af9d707c096bf179c3a011afd3b0e62e3894d449e94622468e843174b1c639e72d43c928d43beb9b02ec13faca6831680ac45ac1d4e88f4f0d6b73b464cc6b9f59f61007152abf3311fb3b29908362659e8389ef9902e67f74d91f615a5fbfcf7be33833a5ac89c8037d0c7d761fa335c2887c273aea151aac1224f52248a6303a8f5b2e4d8da0716f49658eb82d65e6ad0311344e7fb93657e6bb7a5b2a605710ffe37770e19ec72098f4fcd1c6fcb910d0a3ffcaf8a6841ac0218b297ae075185eb3832c8532820d1722df554e195f24630c76e29872faf738a3d98ef3bb4af506b0690a2d4ee0e828632d46a30afa58911047d260599b784ea593d7a85d1723c71e7add27eeb38e8745ebf859cfab0735d8cea8fe9a305c0624ce004e97a2b6bbd310c2325c03d5b5101dd356e3dc43619f716ed9ec475a3e8936dbb6419088b0820c1e9b6ea10fea040c12d7bea0dae374591682da5d31479673facce4ecbc081a277bde32633a6073516ff628a97252e8cc0021b8765387e708662dde16563fabdce2f3af96fc14d4fd37b5528f22adbfbe726ee26f658fe813f8c23b9739a4af4894252c516c4764f68a8396e36be79acb8228d8b64196b69ce8fc9663cfe305760ecd7ac8158404aa202f926ae052453bc983182a9e9aa267e91afc2bb9d26738d67e5668be4b5c4a9afa8b39d4b831b33fd28006fb9b76e5ba627abe82943009501f38c29b78639d6986553e26d2b485b52da11916705c78467bab74eed7215bf5024a45d1fbd681cb057b09a17a7e51a7a899a2a68baabcd69cbc8a56a162929b0b82fd3d781d30a8b465461ae69cc2cc048333834c8906b94c83ec625dcc45e6282c01f6a79425684d4dd904465e7894e87cab4f0a8fd71cad5d9b31a6e55b701cb3dcbcd29c33ea2345c56453a56da318704332dfcc8ae7634e95878e6b7d687facd87a21c811a0aae822e02bca0c815dd8de2fec719dde390a1caf04f487d1b8f15e8ed8ed0ef29df0d5ea52a1c87087c2484972ae301729bf1f73cf388510b9defbc6a20f23d5ba584eed0e16969b1e7f8b6b6c11309e8793a8ba2d65da1b28a5b77004759e7c0745b196a61081b0b0f031cbc8e55eba8e7770a22b5b86bb5221c0030ea03cb384920077051d86e16e640085e54832e98d98a525fc412bb8f5097176b775d35d62657d8c0536d352527105487881365c5aeaa69a0b40381563a138e5323b463ab45b30156a0d8241d65e79ad94a75d743ff25abdee77feb72aebd719b9bc1c390358d5168aec396edc5b76634b7f5dbc54d50ef119dc8b2875d97ea66ed2e64aaedb908016b276748db7864c30f4809492a7ef27f6b4cba9e618238bb82e6efbdaeac0f1787c58065accd964dfd120c1cc315e37b0b09ccdd0ed1a763e73b3f9dd01d60e46090d2128c191b5d7e9bcf3d4054c9e86dbba3e044f1f2d3c12a2207d5877a85f56722beb91c33d628a10159f43484cc816ea8214536a3b017a0421df531483932f179696669d964c5a40c5493fccbbb625926a246eeb5f37f00e8ce0e36506a44a5cef402f573a44fe9a18bd74800dfee99e4c41256b6f17d91da393d328540dbd4301d3ebcee21a31505a1309bfd16f3fda817edaf7f645465b64e7f848c17c3ebe49fedec2330d6aec2ab72dc953f978b6f60ccf169c4d3225550bcf404e793326b392a398a1aa2ab8c719b50568d8e9606e580c8cbeb2fdbc95df010a2c897f12b3713286f48b347aa9a8afc338992b5e0b5a591831741268c9f4da835498d09666483f2f4c0c35b70be1283c4375e30cc382386a4fd2472316efdca5afe950a4c085e01c040a329c5a2eec34aea0f2698722935391e9b5cf03ce7bfff64688596200fe3a0cc61a3bc31d334255ddf783f986b7c532e6bfcbeff473ba25e2f30529d3cc6af76d3abcb640ce4dc45ced64770564e0d9ec9c922e4bc0385a0ffe81ebab27ee0ce26707acef218b2a35d098432c0ac3b4e9fd9af65530fddd1da21062817f5d80a9987e57930789b51dc86691f183556eb2113e0b73337f5d285d34f1dd3b195a30a00bc7fbbf6b4aa71ea6fd75ce3529f91642c63bce98a58c242e9461db05b2bebd15a9439b76cefbabf1624291ac602e938de3fb815115e1f3fe5a150d4b8053c89dd1aa6d3236e02a03e0e3163ccfb1e80d5e9c9b4408cd44dfce1eaf7db0e1b22a8e2219fd75848990560b7d013ea8020ac7dd01"))
        # Keygen test from test group 2, test id 26 (chosen because it
        # contains a value on the rounding borderline of the
        # Power2Round subroutine in the spec, which caught a bug in
        # which I had rounded it the wrong way)
        keygen_test('mldsa65', unhex("89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7"), unhex("27e3aeb52f14ab40d7c3650e4958d93ab6258114c62e0f434f48d5ec942ae99d74e1fa22095f02cea057d9ca55c11b41dac0652cdbf1517a26c1b8e3239fa1e26c0c8bab539edd35eb6b1ea9a7160668aef5b415bacc7e898fb8366077475337ff0af04502e5e02dad95dc0a14193477e7c8ba3203661e16f27f141d2020fdbecef4405bc9105df2395b3787a47602264eb8a8d4c3584de42dc61671e02c1811e1cc4a93ad152a2132f481f72825ac9d9f038a34b9dfeb4322215fa9f752ac43c61d2336c935468d41eda38505d6b1434d1865dd5893c64bc84092a3eaef18da7358faa4a4f6439c83c68cbadd950ea30db26b8ea6791e8a445c843f13cc96c3f2ea98ee549d039269be42bd12253439db8c7ee7cd6f5de9c59f104d8f51d7d6605a93af170de5f2da0adc1697899cd0f7afd0edf7e19affe85b8a1b9a3057892de2fe365bfb0215477d61f801f7a70303766c4602366380689ac734a0258fb8649c3155d26c345c3c81fbd8262f27bd2eb9e8899f7046cf3a35c497504d50e6f65c2451690b1c912391a96a56767a553e8f3c8042ab6cb458c53e3c3de666f7a1b5382f7c730a6d2c6b00934edd9fb10c9de56d2dada0fa4029792874a8fd466b246e410b61f329380b15bdf2991e906292f9a4701f5418cbafefc1609e9b5c2bd4b53b6db4e7a5b1c196ba55e2e4d001ab3887790dc1ee0e5f6e3e38f2c0118d405004cbfd31d9fddc7eaa5f0830896e65339d5662c7c949c0bf3637dcab1d040a4ec244fd9149e1c0c3ac549dfa6eb9679e92c566b6237190fa3d841168b12ad6a9241efdce847c7093b5ffc5988f6630bf0690e62ccee5a27dcef1592f87400551286a6065970cdea163d9d56e7c19f6e2054c7ce707a97ebc7dc771da48d2f619fc26def0326d76beecc7b1b26e313b3363080d5fc864bd2a4e22160efbc874bd95eeef5ff3abba291e05fa6abdf8cb4bf471dce9928761788cc72dc9da9a984df9893b696d341910def2e9b487aaa1b1f2c9a0f0afd2d309ebb2dc9060b5c694c2743475a76f9222e90a886abf8aa6c24ced6846cdb44425a15b987f53355b06015de775c36fd73f9c52c3230943b923547f15800eaf09b42ff7f0c85167b0b0ba98c113a4ace7ed97e69dc5f33f302126bc0807f060a0c75697d0b159f2208c45ad43cf093fffc8053efed792bf4acb87ea8a50fe4c1255d1c5c41225f29f1f078971111975feae1def435f15f82b47308582f6a502f10f314b75d5bf60cbccae6066b254ee8f776f3212b060fff63003fad21ca351b12b73a086d00451a6fd945769adfdc4b9af0607265f76df719f274f778939bb0766294f92bbc525c15e034425ff02d70d335ab3c5e8beae7ef9b31f718b09d4104737851d9f2e3a51f0037e258d3bdcb918da88e015438a446a84ce509d4ec6cd68c6f114556f73f8dd873a141dd40fab39210db01785ca229e7af5152e6e4b22700570ec8166c21dbad71feb4090ee723ab97ba953580ab61a8857722cfac9da7b7f4fa8358d20f1c0b1da10c560ddc026f901b1762ddd5acbb37cf05fe5a599e581a1d704b5dd411abfeb00722c3cbea721aafb20ba1fdf21a9a9567e712a984383e684aa382173944c55e8b1551f96b9e65d988ccd4a1933fc3048b1b7f86e77ffd975e9a203ee75314e19811220a05d820a2132287151a565cc7294b7f9567bd6d38ed0338ae72804a3a59da2be03a2bb52b81379e68b79670dfa5564a296910eb4ea9bfb6fe9e87c0b2ff597d37e338d51f803832f78bc34f2a54487eef809de4f3848be768f72972e8b9ccd9daa327650e2ba651d1a5c6d8f610df2ad2e000cac68ef0e42ddcdd9fc4463b33a645f8fae92e9bebf95a6d06dbb0986b34f98088ef6b8b063eefc6aa5cc10504130d93426b29f3e3beff3e2b7c9ff8cec94a671b3804180bc2bf64e3316316b712b804591295c4dc859d481e8407c40e757ea5c264910bc9c2cbece4170f7366df8f5219db4ec7b822bd2e535051f8287e3edd362744dae47d3b7c1fe74ae17adb8595edb1210630e3a5653ba4358aefe270b09e7b76a96c2707a9b29fdb7771cacae7f7c78f2e2f18367a023609ff46590ed96f4dd6477ef20c3678d50412d17db22d0fd0374f0ae3b7caae317c84e6d1e61cd92e8374b50bcd60fb2b048b4e1a90e85a849170314cc45698e1abf1a98b9ac8617c4807977a6b9900197f6cda5ee8fd46680700c60440f8670649899060aaa019c9f840221ea35ed2ba6e127763e81a4ef8dd55f78d4d416161c1db0fac8524d6bbc089344b81b13919610e2dc0416a941db8324fc0baca501059a3fce2f77e99cb284c2a1807e73684ce0089919724c3e95afeb8ea787e248b18a586ed71a258748890c3e69a77e8269a88085f7d76205713d82dfa597d9417a0b26f90fa460273c7c92920e4c1f90af15b70d436f039c3f9d5f36446bf01d6bbea79351321c32a68b17e50144bd9261be0b1e4808f58730c482f134661c74079862b4f8c5d3a5d223cc5c71220bf14f00c2e3d9b1e5ad1ed6a0d24cd3477cb599432d89d5321bb89538a43b4e4345ad117387037aa348256c06abdea826100f7c8c3aa140a1dfd25afe928f86f317b455911a37b483c099ae7a6181861a986ff650864a34ce08442c61e2f8464c8406ea76d141cd69cb864bc03041ed1ce89c383ee97c7d92dde8ff126c80324128971e235f7427e396fcd2f49d28b54bd54261fd26f1b775890fc89f"), unhex("27e3aeb52f14ab40d7c3650e4958d93ab6258114c62e0f434f48d5ec942ae99d0675a5697ea5c22191c4f5a542894e6c7f7837d7e85402acd4833f3089a0f174ec8322f2beea8957e25ce5c8e5760bb277346a90af57b68cf4da149eacf0ec551af81a6347f4c4be98a05add279c2f377e50d89486a75d83fafdf6f52439376e701122208380455424338333264343572636777121205516748571718387572274536201735481154456706035274635754513444532225674133256603270870726285513066480750270183522632848742826646133287185405863866661387271021052611721804571648605160705225482565524151301437842477681082830540452141878457370600322354802822463544014131528165715352872506637743847623030428066424860070015116612357783023101532165647075242031428655438681351313334300012041173072885155565466651833525120872406108343403800616273158541700072260015735428742404786546211021873838850316382460622405325656831614634616521840328043686800240038068464016030376723201076322652328423302841331207322576634010407122856582784733442112816521473034446780277744253704714723817237581660145140545168178052852815203138434165717333845700075387403157502183075765151186714075568787431126517411578330672547154535428160004805435062412875540005705723028235714510741255812461276086880808030584281515026026341535687641585500132247770380800624875742814525003116684522076136752410028175703456217673855733505104467648234573853086247681106480865765278477610811834111312618525106155817102415364862082588426584145286632606685303100540158688248380272682724033004471851476322611235451861343605777341854362255616240430253322323420274416642437663148081701856223547441411740033467045338104742767035524732381381011610404047364146766554780446285278870404870847305746242222184817072711863104408820000783164044467812477441487167742786472138818350018337563775082561236546255417673368438508456360470434088565677037216327014234638444372125433608123350527788862342682084432523831730511583711574371646874437318663740034822457024145211038010830608367638662560770385771314505116547526268814722174285664632055270806484435545031677477422132288405735785303127015217647232435240307347032885777862742700824075876745636518417613251047845670816006064881626520711340055801507431141346016102870526884777741585685275010110130785362560636651024775014146204612181278265045063445303782454108602467077136478215568864754487464632510658715833135665136548625755846886457872456104884187488834475014557515880227178758112700433132525143404050745840820346562657124742215013535674517215707381823762045584672247862040811205805426416322472810370261687187060348636474055872468705364248172740702343462465251018536781564534010643762843818878857361633305842810704171241372182017571276084824120726304755730750535364103176683022733431044322376823747214134085683586574264425733148775684238621653586087725445171248721720113172477483668571012506787867654512165407106425523738533208601314714607644481221755775305348618281056821175805012554168476307254323312337185782125222460766526174202557301372353284712637504385372732341768748282422070857576147406416314134427722421256138488276534158014228130577782572105526600183488605570842170611664814738576762695ab6a016984296a16d4a83ca7797c1903435df49b9e46a46139bd9ecd7adf04c6aee284661257b1a2e1226a892dea0434d085e2a62802bf12b7fa0b6f1230afab86d0c54440af6653555cd4546e9bc8de7aa6aeb614a57967699f297139f9bad96873d281b1640c419ff0a9336fe9b1d30daaa3086ed51f3e53d51479e3cd06f2bb142a395faf623fc430bdf2f681f72da05c0fa3accf9cf2d29b9bc34ba7b46fe3765c669875c3193184a91c3218e3fb1e48c38ffb51e19ff58c147a22669bce5c4b42f9181ba60332c1bef175fc6efc1c03017092da8e9d331deee0e9aed26f1e35a999652a82a752da5028dbd71de6577badc3a057143795e75ab343a8b1e518afb1c1e9653500c052ffc0db06071aa75f4ad715407b4e986d6b0b5898beca27bb3d1c485523f7883f8f3c840cb00cddbecf7da93e7c389f7c4df88e1e2a3e492320bb847b19c497e19a5bbee16610dd390a2b45857d319eda09f06582e3fc2ea83c8f4959de168e3fecaa384fea3e49ef047fac7c05008d9b7fd73a7f47e034629f14b75fa0f01c22a6460abf2327495fc165f1f07fd22064f774e5afb6bd67597cad56dec01b5c5749a4b6f5357ed8b5a5108f8e655ebb5a011741d59850c21e166199089b05cf61f93451dcab9e718f3568ef124a9156c3b6d136b5f83fdd657300cdfcf2e9942129dff86425eeaeb1a92853459aaad2f90b0eee9a1dd25e03045dbd522fc6d3b4ddda855cce43649b47e1a8e732d6054d921070b5a8a95df0e24001bb57e02888950d084b4c084d24d9214538c7865151dfaee7c4360bd5d8aabaf89c52e3d3e6e70aa776287d703fa86f22ba27cbe860c654afdca0ee10724805f8764d9e1ee49fc08166fc7758bb88e59140f49dc1ff836fc04c04b38650f52aeb013e53aef4266a2ab71e662cd2f7ffd9a8c7b3d07ac8379ed09ec49db71f3a71cbd626902f616d394465808fe5bc08492ac1b78242bd898dd93c301f66c9acdd90bee0ebfe21fa3a2fbeca7bde8fc7f4b01df328657ee4a52221ece175b47a20d2bf3a55413f3dae45d1b8644ef81406a57bc01a23b9009bfc3cbc38c8c47d05ad9f4df5baec2c9a517d8021577e199bd95e7a2792ea2068187314e90003735f4480854d02ab97e5743f41bd4330cedbf60566f095ed447dda82e53b94c65f3544997e71fe435c5043b2a64074313edf2f8c01e352f852784e89cc4c6700c85f0f0f0d7f4cdf3eadd66091913eb2e46d330285bc869c2739ce3e1aacbd59ea49a5923d9fb7a849839d5ad1ba085c6804f9b3f477cfb04a924e5278fc33fc6421a61a0a8939fdee3ccbc386c90c3ac355534b1ae0efec2fa01e1697ca6badebb42c1b4ae6e8703abf153de89725ceec03c69e297de8f7770061406b708e3ab943cfd314cbc0dcb9ee232a21e7dc1bc524d3b618908f03eedd4b6ee65793d15628023e1d8fc8ffb6bbeab05bf24824928e93f0dc9c769917ea77c8dc8bb92a31764ca66f05e9fb3422b8964cffc6726ab68fd33fa2f707fc5aad3c2293704b49f5127d3a318f36d38c8c35ee1b45ea1b316d0edb8340367b009f122d23240a03711368ffe9b62e04ef7b53d7703de64dc4f0d4dc11f62bd97dde0e7aa2d214830efcf924d11a8678fab5c9129f2c8359f428b6f32805ded213c91133a3ca26f13795e247f143bce101f5f9d1a059018552fabe77fc5062d0cd27ebb7ac061be2391fe99eaf0f880d96e13f3021ebf9e5185e6cb6680a9b8716435965842c8760c1feafbf15948b663ca6f38fa50ac8bd9b1853ceb87b7d55e269f68a33b403490ceefef9bea116c8a58eae9bb7b959488348c9c8ff62315fad7f9f5ca182a0f4b3e460a78f2694274a03470bf9cc6ba166e2b94aa210d3f6a0238fcefb2cb17770f8b7d8e33b0b5ad7f4a455b687e5a18188a630c86f36873c5dd0f150d66fd5e59a6657f3e8fea0e5c3ebd995100900510cb7cc3a1325ca82c56e672064c5ab4ca21401b35888d5e6a2400d4722c98c8c8f0a973aec7ec99827b49d2e22412c9f82a6e3a1be2441bddfc5a7e680b5a427f59bde82cb2d8c7aea1a206642107437720cae08e6ac4cdb53f5513c6e8b638557c8cd48877d2844ec25bc42fd1fa5914ab241f6ba06edeed4a35d199cf39a7c9600306d112ceb5ffc63dc75941df80bb37d5e53eb78f49fb0570dac30c73e54a4eec87a4f3b6e0f687f55e03fba91e3606572496b45eb4e96040d17d7b52dc5f2e2b6842ea88c5866465b36d28cbc1603c5b54c32a5bdb1d663dd30b85bb21c2b26fcf689f02a8534c53c38b8ee93320102e5f814e35464fab6cc97c774b301fde743039ff2100228e4c04127e80d6d1852e134e47525988d9e0ced5d1536b6e250c21f3576d7da40c148f6e15b5a4d35d168bdfe8ac6e77fe9eff790e66c90cd6511150330ba8dd4f39ab643fbe08f39b4aa745d0b2863542c11ddc0757ccf0736752fab3722bb268272c17ba94952b5e249ffa1199bc38ada5aded317749d1f522d01552ec6408dd1e713dda410e01c293342b8f6c34c1a05d70523b7d52a78e24f149819f9c3f9a1f07c672a12aa566f2d4f1d7e72c9fae10231136d18a139cc19e0698855e01a6d9eda2486fcc3a408f46e5d2f4d164577af94afa80b06f8d37d3a38970e6d92353b4fa8b111c9d2b44be84f12a40236c95dae96f7ed59fd4ee27b2ec3dd77c0dd3d754687d82372de6e9b3e4d99aec1f83148bf4edfdd07fd36093d0791965456a91939cf01273d88e0a9f2fa1d6a9b490b0c2212732c30f7f2b9c074c48f1e5eb73461370344fdbb7dff9e7061f683f130f9f13ef274fd40dea23c9b8e31b3ccf6b62d2e73334e423bf1df5ccd3c5fb0f397dd5a578b99f8ecb10cffc36152fff30e9689f76b711763f8a2267f8e9e124530e3aa1c5bbdb4077481c90ef83c0a55c0586f2c41adc303edb4c047c59c1e9a766a9aee635937162f0c20b6656c6d564f27e9e14d6ff15dc127a2b180a43bb5227630ed23898ef287e8592ea175906615faad0b487701aa1027437a5db65fbb8640723bc6229e613c73dacbe26e54aabf8baa61f8f0031fcef1d4eec84ac133ccb390f05694c775616ed45229ee823661500d733f28be6513f69f918e38d53ab54e4d82411e324718ed69e989b38eff27d60912fe92bc214cfab46a64dc629656eb3023475734ba6c990554d02f54032bbf209d9f5f1be7ae4071b1dd299ed0ea2ea7259f5852edb904aa61d85fd90ff1512c2ed936121fa719460c4393b95c9a67b086ec846e5f9b45939518177a7dc3097660db0f1c61c1a21a78f25c51e3e439c07c70fa250011826400e35fa9598ad9446d612cb95a257e8a911e6dc6e4f34f397ce8c6aaecec954fda30c4637bdfd5617b7e886c5a0e3283a73f8ae21ab69388a42bde4c159ce4657505ae33251858bff36b2cd875f25bd8bf2207e7901bd6b839dce2a43cfcdaf4acb889c863afd3626d4cc7a80570b341d53c6b858060a382f28c99cfa429c1dcb7d9eb"))
        # Keygen test from test group 3, test id 51
        keygen_test('mldsa87', unhex("8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8"), unhex("305b403d0d357583ff2295503082d76b1786f5ed227420141692886788a0e0155b8f2a9f4169488af4a050c037c4be726bb865eb3c39b736968abc7686ff20fb00c06ccdf74a5ebd4219bed63b98bc1f41d86972b5c4fd94103e57043f1b41c96039d071966dd72e2121c22a6024fdfdc6fb7c50139b3ed15b5b478a94978c6bee0ad42aa07820a3e964b9b849d8763e8201d4f01d9c2b07a52e8681453b9f5fe4953e45cffd18ca8dad0b0fe087f15d3723b4e1818fc9ef2cd73d8f3835fc1714a6f13b3a222f3cdcbd253d0d6a78b54682c4ac6f1b6c840954872214e723fb52e2a89aacfa7caf4c3bcf7e518b8619bc4d485d712d707cef76cbc772c1ceb4cb2b52823b24a4556481f515391c5e645a31f38da1caf95c6d412c23a154fb0bcabddad0e6529d44aa6ab2f701c2a743f42244de019aba8083871fad8d7cc4beadaff66291fb54fe53cd10a85c0c20e9cdd919dcd5cbb44d1629c52da0079152647773bd33e9935e48dd1f9ec9b65b6d3b530273eb5bf8c4a2ec4fc306cddb5063190aac472b5241ad0c0767cd301b9e2586689bdfa59e8a06ec1f5fe6d5dea52ac1173c0cd432a94a337aa5b6169b3f81ec463107dd00b8d0870d4c5bd0dc6d3da1e88deb419775bccb247e057f9f70a0f5cd4aee6f5b353c7258214dd924c43cddd90106c40b2cacf12a67461a8ed2a88ed89aed01a57b338e47609380efab8e7da0dd166ee2e1bbcfa4fbfdaac0dff9373936ab03d17af0f7a92c88e21aa5f82b7f7a45880ec276f72d106ec3bbacb7ab8e85a1c653e3fdf40d836dfd5054f3560f976a842bf0c448c2d111b8b67a794de4c0a12eaab3bc8ff695a5f1e40e80a24e95e85d92f7ad4f0ecd8c565453eea7d70d1291c4608881a9f06e688d326cc9dd5b5b23cd66a3a6a22d22adcd4f6ef1bc6df7df95e8306e5a997cdc5855ccd19fd5446a4ecb52d431240e5c4540fff81199ef4cfffe03c47a91f99721d145366c2bc52e80611c303d0afad9159f788a8bc7ccddaf9793d3ddcd38624e0864e01579079727020a372a48b65232a33e83be838124682349407550f42ed8c82db1c6be6db66218d85b5e1e5b2278d0fe23234fd5f1186cf7340f6b63aa6c00ec9cd107683097d691ecb1f06910738758a7720b2b7dda82a6708fc816bedbb575002897a33bc72d457f5a7f5172a6da2d411a4048af1ccbe8c147f140e5bdf07712bdb3c92af593d54a7f5a9a77b8749d80300d22b4a012d7b3738ad2f117dc4473df33ded75bd3347f37e024bac19614b27c2d659d0d62e5fc14fb0ded899e8e727ebdb7b391e55f867aa05e18af8dd8df50bbf3068683c2bf0eb776dc2fd5d1bdb43986e4ec35c9b350b3aeed52acba8bbaf2e6afe4860c428a64a4665c48aef473ba3d2b515660f38d9d553437dfd1824e96d3e0be06a4b2305240779b861efc33a4f122c9a92ab8bda85279b395b59b35574f2bf9feef5c4a7f14b9d9f986df7f5f2f37f457436763392c74f048a53b2b19e59c332f5a8c616fac0ce9e5fd4683f1775a2fec29da360daf975bd7664f455e7456b78b74a8fa490cfed43d58201e571e18de76fdfad34f604b8cfa2b98c7729188b183f2327d4517c245f5763b7b29f12c599150225ce94d23ec90fafdd5de65ccdb40eeb7491977a0970312a319ce02f2b395822c04423c378219817eaabc53fe7d7751bfe4d5bf0a52fdbe3d1b155b699636132c0889ae975fa61bd844e3ead315e98e1dfa8b2a861588d3f8fa0c3960452fc00680eb17431546b438d27de5c20ee7a2f574e88029464e08d998143ab37d2e7ecb1eaa4382a4d93491e22b2f0fe15812360f70e88127b73998c685712aac08ddb608d2f7adf8e1619f177f89e28d36e63974607cbde77ff5452abfa0cf7aae5caa06ab424530ceca714b93614852da8c6bde5179730f8eecbdcf94dea7b617e2244935713cde8835672d903138a5cd2f5227809605ba041b7b502c11aaab701b90dcbb2ea08bb2719fd76ef19e623673dc91ef7245f748f60be0006202efa20af6ba23d76d3f9a67cd539153d02b0eb8ef2a81a180cced191167a52bb2eee6f02f035a2b40a2bcc5c511f8350b504ff3018b48ba876e56d3cd9eef35d16d15a3ff9599835ecb1952af0fdfcae4b9ca5ee7daded934c99d46bdd2656d6aabe6381a77033025702bbf435143a78b447c8f9abf65ac996083c7ee1096ec4b50fe616128087574b3e5fa88ba50f40ef44d1f43fe1ca944ad9a625a4ba74cb465e4bdd5f607a6bf0eec4a2c6704911c308c453d8c2948bb1b5af5062027fc4a941592665fc156eabb2e04f59385805804668541532624ff252a877e27f7ddaf2dc5f8bb9303efc1860a34e02156c03004a20dcbbed1e065bdba17ac37a6c833e87a3bafbbc2394c342748f50892e32057a7a849376ef2c917bf9cc3613d9e5f7844ac6b3ccbaed317aae30d8e26addcc742e3b7f33c7db64996143e4ca71b09f540fdd835c8a0cf7bdb64fc6e5a0d065e96ed852d2ead25f9e01ba24f4a9a71560900a57923244ad1f5a7089a2cc50dd5fac0d78d89f988e2242c171c792c2c2496e0c29c35dc0c1a085de815af5e5011718ec492e57a6efad95cfe2b7be0fa7ac25c5891973bb98f8d32bdaed2d305a6918c9ac4fa971002557f569cb30f15fd6ebd95adb7615374653fdb990059f5bd9c23623d3e770b51353e5dd84c5a1d9fc5a92afdfe26951b3341c8b9792c9f62ecdfdae437a3cc0f4e4716bcd968b54bb6a5d6888b499e842ef79bd242c0ad327e54fae0e15e5b33fc777bd389cf78b4f74a5cf81492b1a5d070981149df66512534fbf51e9581b5b01928882d3a8ce66dffa7a47764e8c22437e5a35431cce262c3e2809c906f96de57d4961ab8e776ea1798b51764cdeb287ef63f7b2a586dcf155ad4dcef57f0b49ea8bae8bc5ddd23c7433646618585c57c0d86e45e5d17acf1de5828197616c3e41c419abda8e14fb7899b4c5b41fdc7264aa89194f154abb48855a7d9fe62872a26fbeffea08b15993d70d1e4b1472b6399b7d4db8362d73d6fb01e5bf0dabee8b2b6d2f35be21d5f29c708ebcfd06c0d41b51f228f06175f3060a4262314d22d26bfc7b24388180301589dd41671322a46312d134a174cedabd9fef6ac3364972a5cb364d71ddaaf5e7a4d37d517fee094e5a0b34a3c4df9a89c2928ae6201c4e966f902ba1a9e3dfc4e05437d56ced090381a55a473e2900e10027128766a56151afcda276ab13b58b93c6ec0640f2a5d531c2a6dceaf8093b497949926d4475d5a8988e54ef45d762cecce9891f131e65920b7646fc017daad55c73ecce23087dfb59781fc3e6fc5418a2a3aeec9c193b387f08961b776ca80beadd889df7eab54c9798fd33ec7c0340707d40b846933e7f7487e20906005fe401982be6940efcc15a3b0bdcabcfd82fa96b57fdc805e4a88614a009f29d5193dffaf05965caff414ed09d4b075add758e25a4750fbc9c88266f89a4dfcc7209be62ec9f03b383ddef1d3de1e3f909ea7b54f4b43def2afeeaddba571234f3894f5053bb1f113fb3792e68eb2e65cb4e3c472f43133b10d0f9f59952352887539d431b620af256745f835a7f606f71e7b2e771522e2c085b283612686fa9ac88cca7589d6"), unhex("305b403d0d357583ff2295503082d76b1786f5ed227420141692886788a0e015b3757858aece385956065bd4f0cfb5c615b58ce05dc27cf393c76bf9120dc508fe8f7da650e52c5eb4169a047a88bd73e1bc965a5173ef9f5b03b35fca6c7ad1cd7ff3c7539fc6a7f0bd5c0a1dc733ad9db65a254b585155aab679423eb105d613142c48109059300ea3028400c050cb025023b62104c44c54368ec1a2801b130a02a60c401264da446a24066093084d04a080829889cb868c1284884a2606a3400554284048382dd1b0655a0624d0a84de41268920866028868881070e328115c1431d922285c322e1842644446829b0626a0980848c80c801011d9a84558228ea2068c49384d04a08118304d1c114edac004c9368c6238695cc00540c60904c42520188520380d6042911a107101484908180800a80d08a70cd4246d223361e1b8918098015b368552100152b68c012241da168d90a4409a142d8032204c002491904414874c91b87140804824892508328e904286009960104660192124cc02881a146848821019a48c22342a5b245013932913923022004508120094c24118b8910a272601c10d92984961468d203861a39890d996406182884b025182464021a47050080e52a261c0248d0bc4099a048e18374421174e9a146d1a1484d492509036295a204dca960520936904386c4b8064c94230e4424ac0285084428ed1062664046e8cc60459308d90884921c4891c832dd9486d63a0681a8121d312418082504ac468e4b684ca1485c0408608304813336e11224d18470202b74111a04d1b186d09136650282c88209013949122476adac465c82406208320d3a63183044003172e20928ddb902958464a5c2241c3244522485254406520412a1b9340a0400402419220c24984a210a4c6290806120942919c28444c0844a4349001387224806998368c9802428c069109c790218821008805cac865e388841a24225b3231618488c2902998126a4c424452164ae2c08c64980598b22da4244152469284384e40a4219ba60580140ec8062ea3b649c820600291111c134082800c60361022b60cd9028604b28421a64508290611190c24b7691b974918a83022494a4c3666dc984954a409c38645c4261198062a1b956c4198516326488a940004130243301251a43062164643a40c8b44681a432dd3a48400a5444340805a280e04990d08158a101421584085803450112269c42288da260e9c3622c91272429221c8186290942411100090a83148882d1ac96859208114b520128664481001a1986dd01288191049e1045118028921117083185102218091142942c08d41863080160ec1088e84026d5c324c9c966ca140300c334d88b831541601a436488340804912859c086153a0094bc00912263184124913072a14863182268c1cb7651a33498a0264e344520c03310849660c078119268e90104e1b2571d8924183122c08120c5922064cb6891a80601230714a047012278522c58824014924a445e446924112091ba8201c864841c450028185129984930626889661214621183712d9a6698b348a9896015b148824200d839830030140a44260d3928002108c1a462620380058c048214609c3484881348464b60c83b2854288841a104518474012001108446cc042100c431241364e5a460551c84c4892896242818c02260816821c4725ca248d19245044b82518a830e21820400846d0122910952949806d1909661c0842d21892cb340903023100867143b810c006495382910a252e0328090288111440701a837001135159168481446ac290604b2024a090494c00720c92519118295c1270d9823110b7059336899ca8911b31820a015283b2894cb20913c12952b88ca3064e41a6696096902084844b848c2433916432281c876c54849000050e50000610c410d1103248446588129203000a213380c9142c0b4829509061249568041461c230050a1028c438120488290829300b321014372d1483084a482614a22d98000c22089151a64cc1108901066644c02842042c60464d031012140169489048ca0228ccc690db224dc4a0200a18310410319b862840844c09392e1087281c4600c20021d0466e83365264446819410ec830416418100b15725394211b8724531241041626c4c6240386285a940da0366409888dc1948519b5919b4688017308fbad41e9dbef7c781c95ea9224f59172ae93c03e48dad51d59c86246acb1f99079c6b813680b5d8e9cba6e1be4b154e0cf47f50016e0ed3a89130916145d3f30629736bf6cff624623475a224f8a08ecd83b8269bbb4b8c09dd7ad52971ff80f876a29d3370cb2a672aee46ba70f70b97eac5501b115f0c65faf59717d61d08458b3586f3e27b60e3fc7babdce6222ac702675f56bd67e4d265ee46d1c23ba90dcb16cd5a48f510fd62d67fdb9cf626498db212ebd6eeaef1dc452ba50cc983541912b2592bd49c7b6b7670b917cc7c7b3817b3a8316258a7f2cdd005b8e96631d7afc3887835a15cbc9667dae01d4d4c314a728583ace35269d2bd2e09da306311d406d8999d980408fc2df3daf46b23f78c3f3567abda2c096f611d7459b3baedfba21495051d326e5dc35618c375a14036396e9c5f893f8d5fd9fcba232f7c20363aa2ca50d50735e393383a00cc2d038023939b349b0990f97f472879b0cb76c3f50c7079e130da2a0796aea66d0e9066ed9abcf9e720f9bff62d33868b7d56090c513d22d7ba42dd158b8e9b4d7c674dd782fa1788ee6c74fcc53aeaad94bd80e29b1d34be5c939fd92e7a79e3abc47727155472769917810ceb0281eadb88b2631a2bedb5da7d4d5472f5fe9b16dc2cf06b08de8e7a5d686ab0d2fbdd62bd4c80be4c5c2f578af810089e40bfe2fa4a4495575141c3ca96231e0f448ffa20bd50ccc247b8fe45c70a9536d009a48e25a813782b946aa02598bd819ef37754eb80b0e619626192ce6280e05c87bde1649b2fd0aec83950f917e67ae910cbb558c484452ed6bca80f54be38430f3edbc6622cca2762e5b77abf3720e00b49f3d580fee0968a82133bcf787eafe63fdd8e17d69ee8256c5dbb9335e3bcb2962603940d6bf3dee566a0ed79fa9d99bff5f73115560e1d022f6f1732f4099cf097e2f75141ae4f6584c487c15b4e669969fad8af29eece83aa4b731a11eb7f5ce93166c211e4bc77bf3f8b540ba4a31af44156999a934ba9fdde6aa44b95a3b465aef389ca462c0de4f5914476435e81ba1ce77e1bc6008cb487b2fe33e6f19e85bd5d41560849506eb7b3a8113e5db81884a86388b6a565c49ea6973edc563ea4f3a4c7f06bd34cb4f62eccee909ff743e3c68b0b49ee517fabb96cfb32e0aece1271f85034dd3eb03489bcbf77bb8a48140b42b4c8fa8ab15ba64fa2115da7cd02a30b72ddb7b2be60600ad2b01300237bc08ee6a1627a0a2018449cc3b488024556ebe3351b857a8a70104c8c14928871779f3f23387b220cf31be6385bcf8f445f6a2b0d3c53177bd1e5592824e564b8e1f91d4c882c2b1fd41c3848b260b8e8ef773fe04126d54fa340a78f0b165eff04f7b9733adaab34f1b364503359c1dea1f279599d5f829e60229212e125ff436dd7a69b1d30d94b60a2b2af1315d8249829b239d2ea8c14810d60234886087974f69187df246a8c5ead26d5484a1fe9dac5701dc44e86ae1f04e57c71123da60b910175517ead672951f9d65839a3293deaeccb6ecd44be2817cc3c3754fc5144f21f75230c8c13c18df360ae32b083b9eb9e72bb0803a827c47c3e358777f02211a77290e611601a94dc06d072f8400005aad4976cfc2fb4296ad3811e818321505f9598296f1f591871385811968c5b96dec200c2bc51fd17af82e280533c24f69a56070c8721cbf9e935d3d58235e99eabd0c0ed1d76c70e5615e5c49237a408dcc3ffa61af054a01b01de4486793f8a80189a1ae2780ee00bd363431d465be21c21f2360574375132f00757bff9598dc5f9a4f2311bca2ab0e05624be8d49bb027eb47664fcdca46c5b48f852614080430c1dca736dbb00f069e2045ba480969c595e23992f8e334bac1860bf4cb606056982d22b22279ccd5b2b86c1a98ce03b44ff5e479b1554f0778f6f7ec454732a27d0431a18364c923ce813c167ba4c0ddebbb75a20468f097a87964d7b13499d228fed1e0db9f214eda9dd57042a37d80c0842213783d3bf529891e312afe42f7d3b1687f468c158ff363bb2013ca13820c1217daa6ae4231eb21e4bf0f0f528d8867aa4b9dfb73d71d2091bd824eec672907bb164d5f3b3f6b7003079c3ca58de7c09c39a5ae1283468843c7a45b16cfddf221702d104e24da3b492f9a7df1df2dcdb4ed196f10229f3af8d4c06dab1d8b53af08c997f45f5e493eab66e15f30adf0c01588ea057b111156700b78650a0ed5c44be21f519f695cde884ee5e9ba64bbcb7e2fa62f8717232bea632c11d83ec2ad360bce3bab7fd99dc42648d9288c2fc266bf054bf97aeef2a13a23463bc80541e09cf8683ae65ae0e50acaf29fce74919f48b510cb6ee92f1610bb207634c999f8474b54db0cc23d4d7888d3316848e321efcf70bc65864cb708d83f3c427c416030b3931ede3491ab303cb7598489533d08ae6400be335d6686c33c47aa7468a024eb3db5b86c5147dfcbd2c8785bf09f833166566cb70c8348f0368b576618599f764d47b43b87cc9004f35f0a42fab825286ba3f677e5274260c954a27c6c6fec3bae36f4ceeb96cb1884f55ebb4cb2dcbe0afdd8c47ae4fc88ddb86268402f8a9c686c78fb0f864124787330a8ee222a0dab4a91d349ac08ec3b8a76e7d3ae679c0a61e89179dfabc456e094f0e440ea1dff2a87136aec87f61daf9131aed5140fce3f63f541bb3a5eed83634b640679788171d86fa8dbcbb9a0473af1e8b2503e77f6e144d0f8a3dcd160f020f65fe9f47e9f1fbce60fc874aa8831acb7ee503d17b0f9b63c20cab80ee4fb925f311208f5cb94bc064aebe00c8bab7dcce877e206a7ca6c17b043b6a95f95639de18848e181fe4262c778d0901aae9f92a0bf4cfe408b8192ff2e0dbd1a196757167ba40a6706517156385ccb9d438c89d3d9f6efea1cbddb26fc193f49857b074c09dc3b17fe3fe751f5ad8a4f21c7c99066ab707b17596fbb45866a4880ad3b4dd7ede3f50479bab5cb683ad563b429b34cfd0837661894c3f7fe11bdc609f9bfa92a80123f4a6392d98c082c627fe321cc0996eaec2ec5baaef51f06e45888d6fb065ed6c5a7c9f013edc585719baece8fba0af14434f05a53e7620c8efccf7762814ec18c8d1351bf58f500371ad3b5d9e0acda1fb57f29395782aedde87c776e2494943bc0aa58170546250898826bf1d299ce4c00ad8aba93b30ac6fe4734397c60b48781b04fd061ca1cfb9e8af346d44281f93a08a9c7002d8962bdfd0eec5e026818f098aa1b3338cf5c8024d557f8b91326f499037c3e683dc4b6ff276a2c4346087fdad3ed426c6db9d7be383b2954f9532a478f6ab3d5e39112adc9d3290d17aaecba68512139adf185d6de693ef45000634ce871caee4bc2d5ff7d696e900335abbf0b936a7e38d38208be85db2cf204b5721bbb28ea9047706dae1fedb9e0667b86f578c307c78e0649853bddb3ee7a0ff486b1cd46d4de395b002ae341714d6d69782f6e8fe657d77e8f4d8bff6d0b9e0686354b065eea6b93ccb9f7581540e46a590fc4321b44578c6be012514fea85e956c7a21fbb42cdeb639672539375a234819689095fc7de3f1c1463fe5adfc8e6aa67aec35d22eab6ded9eba4bd6c472d700781e425ce672da80fe23006c6d31c4b496f27b28ff5fb659214f0b17a38889df30df04fba2b44dec2bdbf89b80cc9b6b1bb622a7c5711b952c357c569649374051f47bebbc469ff184c3fb18cf1c89352dbe40e7037bfb8ed87176eb38bd82e0e815375ae2c233ab71e34600ac7dab7b937df5717cc1feb504db16f6d53302e717e6b5bd9834b94c11950966046624172d6d17ffcaa981e87a7450eb7043c5ab8be3d8fe5eba495bc3fc72f3bc6c07b419be68049cc3de2631311c600fcbf15ab7f2c9a1d3b5a55311fb37641487e10b517bcce5f48a52204cf9ca2c5cf1a58a95b048b4847517a5b097cce85b6c02d2604c2cdcc6b18d225e82053ca4c0b0f7622bd1759d02ed38a38a03b63913f234ee8efc9590a32e4f2914b3f7c1b1805b457e169e1e7d709eae79135f4cf251851efa07178d55b3c176093868a650bf8b350fba4421872abcb0fb3bb63a24df2270cfbf6a397105aba290dc988e916135fcd685e7cafaadae511f80c4875f2e24b3577f52bd508d147d7fd2bf3ea4e100f41d4994be0e3f9f367f55aa52c411e3ca393acb1d35f349d62a15af10c138a8c74be0a4d98b84a6092214b1c24b274e73496fc15bf8db2539b78ee4d9b3c1564331793c2279932115ce12811358e6e0abda14f549a1fcba7ad39783db24cbfbd727fcef2fad54bb726b7fa2a0359429d27654efadb426144baac004950d10a440b61406a6de554041eff6303e3ba75ac048fee0dcd081a365c8f0bdc098505b1a42852b9b34aff8bfd9592dda59b8fdac1711996b3bfc125d4f1626f8a26136f55b3b4ed40449a8c3bcee24826f0b5c136dda4c732f413de55c76980c7ccf52e75b83c4e8f4fda96f061de605f04e58ce02024ae27906f0f2e03567bbce0322b489394f80479dea6775059a3d7bb62688d46b8c63eedfcb3620cecc9a64621585193f7b5b4ef6cf547f5bed162b06ca13169a89fb2c8015e7165b4288fd30e564cbd5c0d9c13cfb37ce4b256d9d3fa9f297b62f43901860caaa337508014891d45cff191939dcc616f21"))
        # Signing test from test group 7, test id 91 (deterministic, mu)
        sign_test_mu('mldsa44', unhex("3edb47ddbb39117a4e5cbbe3d24306fc65933c3f50af588d0bea8f73161f4e213b3733a74280a7ba1402e9b1bb4ec65fe9e70478f0769a799e950e070b364e4b8f1d6ac279b50fdd0da3d62c23bb4429dca1ba32f029b2adb8339d52b18e3dbf23c59fc0efeac52e8f505d7261188608a9f8f0359066bbac4418dd376cc99ed19b188e140381112030dc44220a40508016059338401a264000284c4c248080b830c02809d8304064a86d48222ce0c8315b8470e34011c484711326251929910a24701cb38544142210a16d21c25001a51194448d14961009c4905c408422853059360c0b2922cc1009080568d9148c0390056290240a9945a1082e59306c20006e24408a13109112123141b41021374e58288e9208525a04840a270c4b446d9c0225d19280d4048d24415222420090128a42288a8b203014948c50b669dc980120150c4b286a031770019125d33222d4044264428c51289148004e5412621948301a434909156e12c064204205cc94241b251288261101b26d18978000c7859c16085b346d91a8301ca371a42625d99024211002da3409031771e0c40c02b36813b00023422ad3363158820d1a280401160004a62919c0640b096521446e21a8809c0826a11086db2291d2b85164169014854c8b34644b408ce3282ada206203829089284d1a490ac2946d14c6418004301a388099b201012206c8324aa1344e088864c43681d8060d5bc865d0286e14b9050a230ed3043159128e12b27011257203b120e42010402845db982923346c0015694b00460c3641e2b851211080842070db102d09b868004682d13268148661820649c2928d8c9071d4b281443852cc440a881631d3122ada02811829459a0248234028d2a80c092142838661e386691142111cb704c416420c3192c0a40493882c23c97091023143b82154a82489842dd194081a150622824014c28151c4319a3809cc36868b3201932848533480e2120cd80825d8324659c200419648e0a62109a471898049d94620934201c8044121832824a3841aa24c1c0471daa845a144819a148ccbb220a2b64d4980482014319bb2255a2012db386a2248640ca309c0b04998164123170c10a8608bb64009206a1b1531089064d4a8210a09649c162a9336696414420b8048c014245c9804c9220a80a26589264291b00c5416409c380e48246613c5704c04240a24621b94501041259298714c444463123148c04190228ca4a60d411842c3a470011909bba86c4a837eb68c5b0ffbda68ce3511ee090cb3ca31f4e88ca8fd583347ad9e7cc32255fe6a97e7a8aa09ff0865028eaf70e43ef861e42c9749c45e19f8dc8441bebcc80d7f6440a1f0c299d63a5686aff5d40bef573935a07844d45bc5f954d68a20b7ee632ff878938249d329799a7b55cdc64163587df078a87be8af7234a9d6f1694a7c7269e7f11f23b74de1a9d2871f60604c0ccab2e31c62d4cd253b2525ca43e1f66c5e8d9ccc64cf4a31c51a75b10b99f7f04a144008fb83543a5fcccadf4b4fe3aac5e569e0c6e4e6c12cffce9ca8d407ae7569f9ce84f03b401084e8250a470b97223b1fa9baf00339599ad848b6d44630d8b331bc12a0737577daf9bae75a2d0bd88547b74314c0a6ec5e857c1bbd82f58197a9d5279b3a737961cd5cc8940a75874f6beb405ea87287dd35ef8589e36733abfe2e66fd447d286a1407f056d183556a589e8f30d19033f409d12dae7fbcc4c487f9be17fb146cb897604a7882b1e070354212321dc9574cc64b2775a5a6ace0198356196c122bfcd0e1f11a1118658164f05a39d23b4d5c02b0ff65b21a922c63a0e933d3bb717fac5e29dcb9a6ebbe3593db60894eeee81122b891b53e28b2d1fd7d3e44822926b856196dafe294fdb0b63598dc20a4ff174681c6a508061bcb57e05c4bdf504a862127873b4f3f1c7d0dcaad970d97ac14d97e6cb2e5e3f8ea4f6dc2fb20e46467f36ae90922e6ded70303101d6ac95bc0c59897dc79b4efb612c0917dbdc7918abf0cd8c136db35ed860e79f0981b197b3bdc2561ad22d6e7dc0a10057512b449f96857e2a9b4a0df1f8e74000c662c8b7150c32c4a14a8bcf92345522b0c67c98263b83c6bec3f4655512ac91c18ef455b1fa751fb049b6e19158542f531c2cf1498e42e88dc1b03511ad58b42b2f6e9e74895c4ea7d10ceadc7ca82f8bcba0567edc6d42112ecfa0009d7211cae621303f8a3f45d84818b73b465990f51de23970a40bfca68cb0ef005fb34afbaddb2bd966d252116ea6d41bb6209e01cade079513afee66868a889bd7559916230ef6421416770f98816f862e7c05ddae07ced8f39b54fc225f1337cad1f31d04913ac154e01e1ffda72a1cabdd31b12483a225b06d138d2c24d51fef59cd4cf17f8cb67fcce5642eace09320d3d297a82c5bc9b9d273c51302eb551d7a7f2fe06e71a5bdbf7476fb1f91c8f19f4bcc89d2fbd5964bb89ae8501c23803e64f4a298d60fdeb5f083b59b93e5bfe3fa8e0bbb63792524c55fc11b4a953fe873999828c808069c9219deef8d392db9930dd874798bd43255bc9cafcebeef7b0774e9932d7996dd107c93e01199716a671e140c1732ee924441faf26d69958cd8cbec515310f3cecf8fe1b3797002eb9cebba125ee24c9f90d549bc069c9720147e65b7e6050549e6cc9696f782d721b6a99691383537fdd1d72389bf261a34da4953455d1beacef924682abda140d140752e540eff302914721c88bfede7a40ff29938710d10f8bfcbd63372d8eb12b2e42bb698341bd80908064d7c57e5c2dfce96300a57f4399b31f7ba458ec24f67450e90b760b22dd6f464edf2b849eec0d185ea38668e978848965851331b4f712c4692b754469d7bf352ae6cec3f0bc237fbc05746d7b480117da632096f22d8a520f6797fccbf0fe531acc15d831e6eb5cd9dc2d1803777f96fdf29c32d100e79ef6fa8de2d40fe7e1d6bc39b7bd8de04a5984ab29991f6229a70ebedd7c45d0c79ed94e770bb91298d8292e0e5c8c581d1ec13f4abc69dce9e8ed77662dd78c97dce1047d12e4a99d09ef2dc69c4422a0cca604343889ef3282b135bf93baf4a5b6a1dbd872acea8651e7d222f8663dba8301098134fa066ee0339148f02edf9cba2e06a3a577c0fb5c4f9bad0d29cd4e0cc1f56cd5fb70cebff44ea58cf6ea2c76283c87655e34530fa0682d0e38a9eceb99e810bd6b0407731bafcdf934d9364183e9a0fee9cfac8032b08e455165806e7b359a0b75572d731de1be826fa3cb4255a52352fce9f515b15dc439a1a0611bfecd8c7bde8bd3f46904406ae1a3b30f93430a1f867260279b3a76aef1bf76a2d2cdd1f4c242bd41e5abce07394c60d51bcda89747b37d5f348f651a6f14c4c4dec85ee2fe051714d8ede92c9c7da40dc186e0b769994b85c7b65bb02cf815c7d069562623b1b2453f90778e80ec06aa7ea86ac17d551c269e714e941323dbcfa7927570af759b08ff2fcfd0b32de8910b038421988f4f82034824e8fdc695d2d641e89a691a66fe7498e33faea113057e841c0b1ed896e43cf3d696e8faab56ace0a0ce61fcf5ab647286324b1871"), unhex("8e887988b17442551d5e54ffc2a528e582866e76696e6e3dab627c890ef2eb63c80d6f76dcd4616db94c8ceec3bcc7518ddbd40278d8cdfefe555c12e2fba1a9"), None, unhex("03e02552b169d16999fc95f9093f24e7af665769bfaf5ff30da932964a8ba1f1aca0754f3edde753eeab465ed5af8c5f59856cda6106421ad78a13f0362e18a9571cfda3b41ad945e6671784dedefa82a38c7e221f6c4a71a1f8c68314cf72669c9d3b21169d066e26d882e15eb91db6597085a9ebeb5c5b85e7288d0115c5fe9fd5adf77a83fd9ef298b596ead1e847f65e2987800f9514a6431272b2e54233fff137c87d26a9f4851191ea4bb3d5d81a4acdd229f82657520af4158827520cdd60bb9eae71fe2eb4cf8bf9638146d51a44294e9b8304fa2ee2aafa3887e359c469b5c51852f3273ace1994371086f0e8412dcc3fb213554ebebdfdea665406e85760a526a8ca3815ee63b429fae381d3694f9406cf43b9b67da5ac4f20804e9afb1da4b01ec8990e0d0ff92819bfdf24e7d2e37957444e25e7e30f8898b7be109c3b56c9901e8131810774b386ea6286aae588b3f2d7630eaf9edef2348950c0829f6996c719b23b8f8a7e0cc3cc6ae173f841e3de16cd14c780ceb5453be9df895e5042b1f49bd87ca40dfde42b0c36a9f13224f140ec68b265e6496ca2ccd54291883afbc4ef5ee4c797c2ca7657f02655a955857685620347655e08cbf817fac207a91f3f3045f8431ee2880b8fd458dec2e3832515708e16ac83a956814653121be83f305c06ef3dbef603e158a3770fdafcc9466b995a5623a0266a7322a2608a1645335144a298eced001f1a428605b3fd5d0034dff725c481fb5c7d06884ce2f1ae7160ce76b40545a0323e35acb773b89548a13d2a32a4ca717cee1239aa6dc1ea56d23afdd452ef687f9c3103595463abaf16ca4eb19f26ff075eab088c4953f750d2e41d0660559a7e264543540c303ba3684ef5f6fc2e6e8d48863f51fcdcbbc6adc5015d40e6328e41c634a9780682af7e0458cdb4c309d8df60f681815ebbdfe020c768721fe3eeb1b27d09cf381947e821b9e3c74f260460c40ae23af4cf2494210cc96b75f7c60d19342aab62233e92d3ff72d1c7613fe6599057352752c673e0cc9638a2a3963c8fe745c6ff4945793cbb47ab972656cd1160f1af1617819dd04679a20180395e849c9b39bc2e42ade5b2a3b577132c8aff6d701a1fdaf5cb394ab6abe2d92aa307e614e659dc96df76910b9463f3b02775ef864bb5ac96c223fbce969e44601ade54e6d1bb0a3f5e2ee380e57a4037f77e20ba724aafcb1ece64c1f8bab05054734f6ba1142ad378fc1a6facf16c696413f71645ee6a4ca06e2cff8241f67d0252ccc6016f3cbba811c6929be1a044d34b3a8d91350b388f12df4526450147598206e682bb695fbc8103d50a93ccd8b1ded15f68a7512f5eee8f0427f14ca224a91d7ffbcbf8469ad17f2b4cfbdbf41351406a693f9f8c6d184fb8134a8089d6b2593c43170fb9e4d163f9c0cba8e570f287be70ac57efc0c5aab08acd033d4db51b68d01c602c4480cb04697dd7b9de688e0c1a615c9b49ded3b841b4f41e2c55828681685391643cb516fdc534ebbf92a860daef51ecfe47ef548cf5ac2f5acdefbed35c2620c41d582407b3e5b367936bfc3f23c7a236ad6960ae6d69821c12fa301f6ab28f6e227d9b40f7ddc3c11dd3ce88ed45d1229fd2c2166129fb3ebc83ed781786223b917365a17f82eea912e852cdcd1164da6a5892ccff20535fccd8046583c1d243ad3a1809d01cef8f6e7b49cf87ff45d6cb2ef2809ee6ee7a77caac7bdfe03c5e1ee912db8db3a27c6d00edbc3b1d31d02ad7b480ed1dd05cd39454c33c5d5d88e4e306111d8824466c8d61afcf93c3f8ff7e1f772b97fe0b0ad3cce390d005a8f827b849bcbc0c71c2ef0df588b475d6d7da2614d57df06e7d4cead16d4cbcdaa5263881fe5d3d3fb91183113dc3cc9fa769137e3ec37ea52c4320b76a319f767ab481dcdf096b0f959df0442039ebf4883cfbeee8fb4e9a6d68bd0f91e9e0615534386fa5cea838be4f5a698a55dd700fc3447068d99a9750bd1b41c8708041ea2ef5292a95d955270c9fbd3729dad29d315985d53837431b2ad720cdb6f61c12b83b1ed55f6bff97d73318e910959c0215658da3141fce63978888a922736d44a7e87129d07e443b0c59365723f7a6d2aa33b1b8221c4b45e982c46b953f80cbcc4afdd1745d72803c253dac1003efba5b8b33b49b204ffafe2973b56734f9706448c57883016f59ace127099da65b0a8b8b98c39fb4b3fad5ef2923458e55b35b4e397c3f37694f569f3996a428eb9308559f90073b8984cd5dde0230274d65be51b50514d149a771376295bcc3f4713ee4dd8aca6f6a7f3dd88233dbc6172115af26c354ac3012c7abcaa58edb8be2bf20d1b2b8220001938a3cd7959223488b7960e9fc2807c96d9daa6b82f40dec6eecfcb2c362854a1f8185f24fa22bf757ef615fb5d225bf29fadba08c2c82f4866a5b82d6f36d8aebe8a3309d6be60d886875c47385bc87e50bc08430ff906be1a3f7ccfa078fdc758b8acc33603e2a6100181d0174543d82942e7239d88ec316f9018eff95254bb617988a7bca3e809732d537e94957885b22ba3a7e230cc4cf8acfa2e7fdcac810d4ad9ba54793fb1ba8ce05be19aa44e824b9cb8da3ac1469f1191b06f99cb45b081cb369a1cdfda53a8a6f055ca6c8a0250e926dba7d330002b6304f16bdfa3f33596e55c96afe32a694ffb2f1e8a6864c54a56d9d840812a6f029ff997907a04781cd6419e05975c67f0cbed430df7a63a8076d84a068dacd6bbae807a954be25d7f22a47945ec7bad621e54736f03b9272ab5f1a8483f00e0ead6702c22f32c25165d9163073c59706f8c6c091b7056c1b1205f8284bf2334ceb90023b443bbb6918d1ad26e3334e4871b673e9835d5c09c806653e45bfcfd39920767672089d9451f6d9d4e18888ddfe21c19f1023dccbe945322defe66e77fbd8fccfe9e708d299a7efa0ddb8345bb0225076dc8b6119ef4859e1213a97985028c03c6edbe00cc3027aa683e5013b95fd177090606d93b7838c1468c5c467d5d9bdea1f7da20e489017bc374a97a5e2f04216d148f980ca1ba0c4da6f8b1d122fd72a0695ea0659416abee2ca7c6209b0c2ff022ef53decc1d2c104943557898fbfbede0a299b012d0b06aa4f559fcecea5d0231a6ac24c4fc3f7c493e5e2b524858f54ced43773bde9aa6061dff8345052bee5ccce4d22b021f0183395727135a2740447a282b9aba2430134b513e735cd04a436e36d7cc889df8606c67bfaed029a26eb561da74df320584dbe3c7c1f51e002071c2539626d7bbfc0e8f5f8115c646877a4c9d2dce92d393a3c5d7c7fafbec1e9eefcfdfeff1b23474a56575b677a7d828389b2bccdf3fc00000000000000000000000000000000000000000000000d172739"))
        # Signing test from test group 9, test id 121 (deterministic, mu)
        sign_test_mu('mldsa65', unhex("0e4d70de0fc1878c55d5835beb5d9db3ca3f487c96804badd2745545a7f15ead26d7b717d798e12dbc32b51ff1701b24115e059984fb176c7effa3b0a2046f7027f4ec49aaadd313417efe5a6cad7415f8ee80e50b3d0c5d645db45734dd412f830f83288c05a276f793d0f1c5df9f921b901ace0af153e79d748b8d8b05ed4f307806153425672723468573866452163300166645470135405777548410528614276812140023485314217346128158548223358463030246857608422016104261238654086777068057421306171742288650045248666854527318572084452764834673831002336886220067615774057156864264756018646870102562612408847745315706061520615744887081166822102220251017345830703461136811002557838556670781127706116362848125170335162448808626753656031724357053054402865140623734553863606337800405540005027582436703066048846585347710007568377886604161710302857007037147535628034278658532725773468748787062022881436605827486431413325633546762630476071505502714088645420285045278828420688552507364515533732632122464408754036565303588014262684612373318451557303016562562218444138474305482618115540107223873672408812080031225741504868836548620636516654142150762114845771850685423602342576460423826632822446701731713166117253623375683336458572271867508438610565504380872644625142553764464014533626176155735010802007367274773587288315172475150445022771077637362566307473247755358773140554687221265610554430312732850745370285285147181525628367384731715481863322083200033311735048743762551620360544214065703084748610658254484072871463625741508512742201635208311724412646055020748578831042601588630466784628433185023774164263224226547341380144405405558822618381866340456744632180552614646113523166302246578877457210422048375668216150871078545528762271884541104508323808642602473580117547540764108867611475770306760186134333475077320313260238575002121302302475080554765327313086304740011837151663008124736206375200441566305068252888577315404564133073165281721854546516502510834288724722746503007738237123183532204850216180330828254254255814612177206803576656288864464630322561201856146421522787170463446085306374456755100434163517162466237571652048080762244618343256665504064168003761188163215223183220242565703833874516461343544870606660710023770347675853167665813257223855668663212164246377343351186678328253017553130657805816786010825324181233206826447882630618270627821573202803865366353477875750732586810048414248215861262770372636384347536523276238180061560717362407640138120153303548142326854551103767722731348852304047455202804043800553158863726061821704013488608183800213322105071101148186181060445515721622408170331520281542345162334755428122286144786205252825200664862202612878700068006243235368562422685107442250087401607463848856066381003026372332048517612101820667503336188728626475627271404511184083503237843362140353443462062032358647180462050144215701152585048238688536737206436386533546623686218715883847288628360522483085664218586644456638222532174888305856532370835880221755780745834036633402677724467216624187251567315826200824800501806622108316347455341571024674463000714350536566364567043873672602006485558158675801817028708810173007024215222046810275442611241145619ff872979ce97558732faf7064ce97a66182e1007aa44902f40c2b894494fddfc9a8c7d2612b8ec2a69014304673986405fd66c95b0a0f7e86f98ca468cf180bebf8938cfd81fcaa0ee5742d7f78596591aefafb7e6e875f4ef0a2cee5217c9ee615b3a3e0d33aaf1bd88a4af6f5bcf71bfb0cc990b18f9c86d175c8af80440acbbaa015345933bd9419662593d772806b52a6b2b9c7eb69f87037d195dfce80e398f2c5d6479af064355eea01c22764237028fd643227ad793063cf0dbc075605d983358e5794cea3a210794248459922ea4b6c4c10b4e3f6310a73f1ffaf9a6b40fd26a45b20748a28a4c37e4e830f2593309e2ee6271954f9ecba020364ba5f937f8f585e5e2ce11b2e38d57951b5a52ffdfb54ec844468d5762b6bcb6fb9cf8f57895654f269a4d2740d5846c40cd362188b960c2b597daf284c791637443547e3ebc40840ebc398dfdbcc9f3d77b46486afdc3b570b6eb0b62376cad37a267ab155fe737369a7c5cb625705bbe237f841d0250c712303baf833ba806f1d38c1daf6eb81b0ceb391dc2f082768cbf77a7258e268f29f6af3d96149f0960ef25db06b975e9ca7b9725a8dbee26d36f3f5d5be59283b94838218b3f707bba8664828433e73ac9ae78e0d8cc70c1832d43140a9fca8149e0e1d7f093627f68d187c3989882cbf6738cabb0d527243fd72b7d9e8b2cfff245be7ed89afef2d81c0337bc5c356699bc35c0c91aaeec4130f48f62fb6d1ea73ce20b104870b632f6915674a0efb3b953429e80c5072523738edf8346165c5f8f5f82867a31abf7433a7b6fa9719fa093a623a77a0abf9f154b45cc2ff81e799bb31343548a8ee320db00826acf71e3ec9a3b0b3dd07fbf597bb599104d0c0f8568169838cdc6a22e6a076a3cfc801a10a79bd011b9d05aed55666fbe91e35a3d63fad55c710f50bbb368bd43a18bbc4bfc410400dece6a65a15f140528e8e1fd9a4add69a1d5340e1a7ec7b1b8a1a1438a7068e28b5ed77a9ee62b3a8b967909e49dacf3503b7206d9043e38a6e8e9aef21ebccbb595e3b47994f2a1ce9b19c2c8ce6efdd40ee1eeec6f6ee077b44a016458e26b77e47f26de2081eb9300594c4fa0bff32c3daf4322c66bc899897df8bc06b673ca6ea3b294b3d4fe5e6d5061efc3f772b2313c4cb00e59cd3ad95d0cc2dab868e1817994faebe25c7c79c1e0d32c99ca9835e65e9230690339c7d8afb6f4d31acc64654a7792077252c99c4f16db52f5e9a7ae4448ecf8bb63ec4ad5ed5ff55de82dc89915210460975edf1e1d6111f0c905e3ec1c34d1ab31c392baf19f126c32c14574e5eaf870faed177a7d3133fe7625b142b975d9a88b87445413ef251ae16426e45482068f3ea89345cb91189dc5d2964a175e9bb9814463e2a6b930d283b6a00380bcb57bee37a8f3f124f20f44ee6cd4c14bd8c5f8d65f60920710ced2cd631503dd296f03090333ca746e37e496708820a21fe282701be91b5237a8e24ce85a8d2fc2baf2996ffe70c7080428545e66f896bcc8a37b7ac8a67769872ff7d9d76c1dbef38c189f56337840f6b1ede03e7386f00416273c0965b3315c6f29277bc18874ab9057b31ba70199b3e3577a73a6888f44d48892707ab637d75bc3312c93649bc68ffda4e6694297c7ace0804dac201c574a35357ab9aa04a7b5d0dd09ba171e0ca428e771baef6582b5af14acf3e11d13cfcc7c05de8bfce4001365e41ab3267547e529dc48b56ad469c6c8d069f369bd9fc4e7bab3cd7dd47829a2cd4ce5fc1afd6c1f9b2104c4b933001a4dbb2f43bc85de62d4c93a931d50fc43d2350aadcbae0a7067c8d76373aa8684c09fe0c850b75577c54c95b176e7a3759b1b1622c2870fb17e508c5c7c5233757c71ec426d60c368a4b518fbe7e89b869cafff1cade1e502093e5c315cd9481a48dc71864c71f28ec3a0058ec7ae474864b84c7ca12c5f6df240e053c2493f7a4ea14e9c9053b29100c83daf68fa04cbd38aabfde587ef10fa235f1eda468c402e7ba3765ff44ae490c4bf547701f370859546a907d0e025a957e80e677817d6fcb0f7d93d668b29e523e6d01a7c304e038d6454ec1009ccdf9e11ce852a3b4f908eee5894f606ed91fe46f0183642d6a6dd7ae01ea6948b5f6c82ca547c35dd492f92ecc5700215004af0922e1a41a0c162a61c4ab50f5b4ee084bca211dbdce23a0cc56f38a43f9679f415bddea497f5ae6cd0991d77e206b0211aa945e311b6755e6f446f052074b93d136b44b925fa09e94785b7edce626fb64c46b16c30605574ae1c450fd6a87babcf9e99ed7b4e0794c7077dabb6a45ee3263d3213f82c1e89656cd9a376968f524eb656c2562f78c9748be913e36869ba9b0b5e22d05c4eec5bb1c32953950820239a4d9d3c6d206afdcadf7a53c0322826c58ab116e179e2306e0075e31e2a1622845e35e0f1b1319b469061b50f71d07fb698c9732c9bd67314e2ba634fb3a6abf4ea2a121aa57ca8442c06e9aea3976ab53c8fbeca365b2703008783a1124870626c7be3b2f6340f7fc764688107e5a6dd2be275587521b3cec9670dbc807f19bdf8454e70fe2cb3f81dcf2a53c68715dca99c8b847e252d2664b32fb6e059b16096ddac47d48e7091579d5c56afeb7865869e932bb5a49f54cca47f52076d550351cc332c049046590c1610b581e19f0db5c45ed4f336912924be9458098d651e386a75baf38b0962ea06f488a2bf88c9e8511552f8ae90711be373c790bd1ff3350375bdf0c220e0ba0ec4a9531358474e39040360fa9ab6eeef603fbf29fb46f4791d12c514cee74b46797adfb8855cf17614831054c2ed5b99b70d501eff87a7780ff64abc5e72ce55ee6978f1aa1e177cda59efe15284bb7d63c424086e17aa3e954863a27681373c87a104b4f8580d67dd7dafe971050b78b0cad71cbc72ac3b40aa1a9b32f28868a5faa96579baeee58a545753a60fdee04a145ab96cf9a10d8f10f4bc244ccaf40dc38e2a32d5bb1d57f94e054582aa16d35c3666cdb59a7870acbdf2c0ce89102343e5f3cbcfd6f841960a753f553183313f62c25b24779877eda772350af7945924dd14860826f636d448be50133bf18d18be1a64b0c2d9fb18c0af9f873d7566946fc5624d9c749bba71154df4580a615e0a577a05b36591e1b45abe4b8e1de5ff9fac444aae277e47c18b3761b4b922dde41901a10a346aed0859e50d53ba842543b347c8ed627ac31dbdab71f24e2eaed00c61ee5642e1118e870008a91daed84dc8c81eadaeb5bf35d2a77bb1f5e1e142bd28889b2b3e9d5302fda9983aa6475efa801e98d79f1a3ecbf98d3a1b1570215fbcc72b725097f6543ada0c41c4e764d28271bdcf57d9dfea15489ca2544514ba2e86d709da4ff76aeaabc0ec4e75a70c286ceff3c36c436ce699d5aebe80ee41f723b94f3b322758339220a7f9aa1cb6bde143e6508e114535f4681a4d79712aa9ffe252484af4cc04ca525a1dc292cf383a7ea1"), unhex("c2f6a4470eaefe2b1045b1e77223745fc951f2ec66ae04dcaee2e01b5b62d6dff58564d14b2456f88bca791d6b03e4ba914297482f4db026c7f06b65a689f68a"), None, unhex("23fac7314f194f60c0c60f6f9f46899606882fa122375a5d81f260d65232f40778f01e2895811f7acf232b5eee9d431c03f3586ab35358ee1d61a990f17355281011d24e149b0407603517b8aa5878230ece81722e64e4dbb2d50e387f19eb4e532f823b76f44638b2904673bcd2b9fae826747cbb4a30b1d0a4d69d66756386cfacd3ebf264f8905942e31e52b4e174b229ee93597ebf5958ad4f0a4e78b738b8170fd490e58652fe190524e6ad0eba3370a4b0e13af4573ae1346a3bc821bbbe333628e90a24e26bd41132285fe5caeff25db991eab2123887af97d1b46c8627dff25dc80fcbafb03f31328af1ca904dd7712a9625111de5cf35414a580921e7ed17754544be1f9430967680d1e29676dd1158a170ec95fec1029df491efd77fe316106864799d3a2dc108c24ddc09df280d2952760c6c88a5ba5ba530ddf92d1d81dc05592eb5e5a6c8023b07dc3152713e4a7e8be41eda01994908c7065a55ef9f5d12eb8277ba086b554dd2ececaa9d4358e7f0d1bc7b130150e6902be20d264fc2e5bf4fd8b6b41a0bcaef2809832d200d427ba9e14ec64d514105877d4284a6c71137baf7ca0a17f05133dc774834da7274a4d1dbc7fde857e55fa52d004abb151624943d314b129b08c3cde6e8141000e55e8655a79837a2cba2210c8be10c1481675c294ceba380c5b58bfe2aa8128761bcf8ed7e5751f18c68ccaf85479c34e877a9030f528bf50828bd0061b50a84388f4b0d8843f25214fd8cb008028c18625e17d60e5bce058b2441fdff1d52a0e82b1536d9eb68e68f0f0e4eac64aafa34f4dd3cc8590722922052c201d306c3b2b4e4c823c5d62540ee0b9e4cba0b7385183c3cc92a72df68ade48e1756e36028e87bd2b44d2845f11c47909e0a9638c87c51606d4a28429e096c2f1225056c27518e52b8b9e84205d0836e183846732a41faff49c1d26a0eb31926c38ebc6183aa8e99b6a145b8e9e100b1c799034b331890c9434768afd2b3075c2a174b1f4b07f7a76e7489b1941d4816d5b1ab52eef5a7dda688383382e09783cd724910ab91519cac339b9c3d08d5b26df3f7670f48860d1b35eadc4716be572971ad1278e27dc002105a42592aac7daaf35614af9b79d9ed81eb939458fd87655d4bb32a34c6ac84706b3d487ba8a44a6c0a62706e09f0f9c93be01362f10e682a924b5499532622bc7b9206eed5fdf49889ab4c88f9be9ff384f7321d6a8737736476be4dc6120ad2b19341293085096397636f85240eac825e23e4bc88327a862c54085cec75942403c6257a939a78ede7dedf3f67bb5c4a2f3e518cbab007bdfd11bc31090b032b922ac75a7162d9f30a6b31077549caf1d57078d76d23a7b1a4a46f080f7496190c040ff985379c93ad0ba994a75b108d58cc243119ecbb9c5da15800a51fe94df27f2040381b5fa3132c44f4a4bc400faa77bcd99e91d48a8405af56d7fdee66fb5896e47950914daf9943567d4b9948a4b3f14741727678b7870c024533757e1331a7800f288f9c2d2ea393ca55fd4bba1ee25f6670c45bb3d409a4bf92c2b84c921b6b06209d93b1f4f3382ab14ea38ca32c47c0681f2e6e4c5c118066aa4e1bcc1f1ea0d0f9b06fb1ef4ddfab8ca2423c49f4c2d7419aadbb2fac8cc8860b1030641a9be19352f0e7430d3408b79bd2c76971a8db4a0a2ced395201ddb18e6aa3952f04e6bdc01e2ef29099e9a79bfa72ab22b7ee6281a72be24b3ce248700e57792ceb25ccc75b901aa3b517146bccc8b943bdba53d0fc50e4d5427c994473ba500dccbff27c8e5919f962f14f3b7a39508212be8d369c62ab218fcd608a7b9ece90def59464aa3091ecf7239b359ac57fd65f6cc9806ce5f646876e0cf30fcac834a00c991325ab56a68597c64d8117f0f98b97f27b6c8bce5f42caede2caf766004ae8066bc409b9f5d2a846c285a7b71c0e788848bd77173c3d2228bc22cc3ea86c605718df48cc1041b464e543f2819d4d35ab7d6e3bdb3b79b56917053ed91fc9b0bb546f97681756779a1b465ded730b22bd3bdc8436065489d961a37d25a4b797595faca3de084707660cce4f2268c7953faa3f0154beea953f95b7f3cda74ce7c994cb2987b1a8037143f17daa047baab11f1dccf7f5638516b0ec496674083bc05e0f9781909064b0b2ed02f6e01e4ac5851623b97eae3c73d948572f27f2b50d26194a4160176a05d044353220f190ee58e7572fe6fd0134a415f237eb6912a21c2f361ef5bd7c51a3f3302c0553d91c150555fbb527bc64d0875bfd8251a10bf4ad8c85d1db96a0128d9d345496d15c4261f6583183e4edbe2fc4ad3440843a407034189fd27c9019b81536aae71e28820f61a809dd884e4caf15bac93043d7c2c903ca1ff39cf1d8e90fe32024a0494f777261c0b52abaaae40a67f79bbee70e849863815bec31b93408f35e994b9c2f977d4bc682e8e0b99f0bd6a51eec09c25aa4df4fbb128096a19b03860d0c8ccf6c313eeec09b9006d3b7a59752a3fcdab280032284d1a5f5011e5129bf05b2c046f7795be29c7ad9b1593f2e4930a842a77e5fb6e5d60c9739964e4558fff965218dd869860f0f0122a30006b9ecbe10bb8f83738cb0449ce86f49e4e0653ba5b870e4f19d10fad7c2d42634f7efc5a07b50ec8c95bfccfe9d80405f17dc21dc8963f623a27394da405984a015997e03392ad7b13fe8c972399afb6c053854f76a0f227b692201a18df9ffe3c4c080b525448cf061dbce9f9cc31d16549e70c6bb44b82e02668dc34e7442b0c01b48edc8b79b908573857b5d58f7f912d9f3c54bd841a6831b25a8a0d646ac630270deb47a222c79ad5dd03dae9051b4bb8b48664701e452f0a82496c5e9b2d4a04daaa32608964db399bd1227ada1ac7762d3763cfb40a98ff18fd60b751aa9459294055213b91edfededbdd80d746041ccade3cd1e417f46bd3c031042cdbf685faadcd03310c47178526edf49ad3d0262feb59043f090c7903b8e25443431bae553d3086f5e5da516d813148a10caf2b52ca90ad86bc9046eab0e816ed6caaacc7056cf26ab029f0aac1487e63fe0cd6a40c759577cdd0ea866d43475d4599c77bbe9981efcdc8ee22be8bf937fae728e94e6df98115e35f789916d46e1580d66278a58cb1ec21bc1c1c125b6d301858ee7ce38562cbab6b5cfd521c0ca32eafbcee96b1ddee3da9afbe2c7c991a5233213250cb2a4562945a10c52c8da5e67b4a5b921f8474b1b3cdb38222a5134c0b8a2b052492e1de2358062c5a23adb203d9a9533a65d3e185a1538bee076cbfa7c2772f7b52b0b7cf690453b268be553b52293d3e24304ddf31cb01cd3bb86bc644f4684adcf08da4219e34129a35c5015305937b024195f7e9eb74f14241491b97e2b4bcc017c77c426388145c543ca369bc49fe2ea364615e72d18ac8eebdc9da53d2b9519380728f32d09515a14cb858cc8d42bd75b35a0926d3032d02393d81f63f735a612c1a91645cf96336386de5213b064d5a1255db4032a48029cdefcf5f139e02dac090151a67dcac3d58a8249483f09d3b817963191a5a2f447074ad228f366b6f95b53cae88db3f1978dba7c1de406dc763e5d1fa11b956e2cae269e70104ce028450bedd29b7ca72158f783f1068e45953f440445db1b1c93a7a216e783b8c65389f66eee0a5a819f1082564f9c9eaff87f4f4045f81061f6fd1dd05e6032a692f5f8e3df6e8be2d3da117187906e2a3195f233bd40313a09e7e4af22bebaa19dfa0cef8f00ff6ae2781a9904a6785b738a6ded1a0fd60e52a9db0d8544848ea8060dbcedc22159240b83e2e24ef7c26aea7356a26e6e5ca3b76be53362b176df366fbbef866f72b1c0c418c584790cf43aaa09b87b28233535c693c19d6eb2070698b270326e19f87a9466fe1a78c30d20ed5878bca5a06ea7b629df15c2b17f1d9ebf0317ec1cd9919ff97254c84f0a96cf8b05c181a9efaca933ce55de98ecaad84658bc6586db7076ce4555d2d55699b40902c28d82211f6749140f4cf097ead74a535c1fdac27764e33e05598528cbb8cf00aced9508fe7fa484d3d156603b5feed3c179bd32af0960c93228bf0cfee3805973aee82bf497761bb59e2be708f7ef06a18b354b81c28ff8f90299907e7e591cc84fcdf3160e7fd2d54e8a65e8824525a24d8acc0e954171f90dbca4a150a68b46a45e87caeddbdd640e60c6b2b997fad976c0f6caf6f9db4a1e224dace1bd712da27d01f6151d3af263d828ec94aee6ca4e39a7179c443c3edc21570f896a6ae194821fce11f0700031796c98b87e76e65bc76165f95136170928d6c1b045dcbaa22234e04f5617389b9565e7cbb5e4ab92b8d26ea36304edf4cacbc9d37fd2e0d5cd994d5935443be301b064e9cfa799c0d96d0e3b4147bb34b645cb5109fff1281183f30c922d89555259944cdbd2ef4b78ede5582d0a634d28d6039bf7ecb357ad451d95c5653f77bc540d6578cc13d106c237d0b48d975b1d2dbb2bb54f0ca1e94f69c68473bcc1ecfb5c09f5fa0e4dac46f32ca690e56eb70c1ab2593f80a4ff847b183f476a92abbdcb154c669fbde3328da0d9ee3a4a64677b96ff154c5cbfce03161cb8e700000000000000000000000000000000000000080e131a1f24"))
        # Signing test from test group 11, test id 151 (deterministic, mu)
        sign_test_mu('mldsa87', unhex("16803650b21490cfa705d16d954207a47d4bd4fb22697a702a27c82a91c29ee63998d3c7c735d743fc6a9fecd9d6b5978996f70d6705b2628bf87bbfc11fe452cdaa633556037fd4b01acae73e57d45c8e58d2bdd3390bdfcb96d37cb8c9b437eee7c04cc1c02175a281466ab45fb9b428e72284a722a7f04dd426ca9cab998bcca4888c383221402e03355003c2889916411ba96494b0290a22511bb08951884c223990200825cc20226106109846424b182963220913957163164153b040224041d814911b008a0ba50c0b0561c1c051434051a4083260a484e100700c26464cc64401b86d242362c4c0080cb9481a49414a1484008021e218612241629c2869e0404820454a1c47229822608c4211a4a46c64428cd8842102176cdbb87048366089b805083310240530031386032308dc866450362dd4322141428111184d22172518498a8aa80903396959346904c66d22056003820dd09889443024c94025229121d9a28da3424e9b368a580469c042921a360e20b52012a790521071a01225d310220ca71002940091224502b92c1ac1000193711441652098211c370c12178409492818190198a088e4346a99c8048b88450c2884d0c270201069200291e080654b9231e0406c22b98c50324a5aa24da1a2880c350e50940c49080c0ab204c0b68800940dc2261008110d5a320a923206982892d0184d19310d5c988d08288c24b57099200451460549424400c32cc116425b4861d4c66c00278911264689206510942823209112212218341254444900b90c6032650b004d44c805a0c07098382944464803c14813120c19c208c416461a440d19a451489024e4284a983472d0342d4c10210b8780493481c3984dd0c8689c2212dab44184360923228c4242108aa4911882101a02281b4322a294204a8690a0806d83c47190243198a84918018840060d04c820814244144192c3a070a24690411820400482182944e3386512024ec4b271914431244880c8b040993605e31250208904011669db342a20300a59209059420c13465204934c43402a912222a1a62c0bc5889b3269e1329020c95020896d614490dcc24d1913610b4009a2324a13039089b00d80060452080419930d03c829200030093066d92824e2c42d132888a32265c34692241580e330646304915a2626c11861e120416320054a2801618871dab60d51c408c1c04c934884d2c44991487050848c243645899891229701d2c61150802009061123962854b450a418818244459b904da2a4501bc98cc3281000a54904462c194285244911a24889143568512800c3882500376141305214a421a33491a1842898b4305ab48c90c21199c46c53c2808c388214a37020184509034c81168ad8a6610bc08de3861111b689c3a271c4a04820b57118974c1a874c08494c1a46200a388a04356c5ca68124367088222c1c03012106651a83305b9604220681199884093071409088c19860a1b2712221661aa50d542670d09029521088934205e3404c80262154c82c98120e89486e844689a0004953482d08a00952188800c70122a288d996608b22125a486a51a211d8063014222403088442a8855c029090044aa2423108c221c3484549b84911b3851a308c4a128a4482646390840c31709bb60c1ca021a28869e0a4411c15200c228de2262ee0862d5a1466881852202312033912da88291cc58d0c9341592689e0a62890823051463202478d910428423481c930410409899c8221d2c40103066c62c2086288315b30694b38110a074c9324205b80708a129163362911152c0b392c52142482c06983945110c00902354881844063127154328510276102986822c7291c418c11236a0b34458118664b084a1286689810604122889b1212c4368d52328c10466e40282260944c44a028093905080209e1208488040288a09111c411089630044682a2260901a9214482614ab070cab20114c92591026501470401a3315b844403490811c98c58443242a2904c2026d1226c10b60114496a4bb03148140653b44c81a8902029269aa66902442de2226623b42d1422810c3611a1a2510021001bb1612230505a028dd92681c2362a61464963306c43220c23b5094880414aa86c12c6900102111b28682401258b4426c43625c0a40cc342898030925b460e6408891cc3241b270180c628d330491b4cc91657ef0c0546b30abf727b5a840d251f40d66c1480bf8d4cf3a7504a7f982d51d0b43a190dd1de20f377aee85d99961351e42cb4e879457b162181429d897da7032853ac68d51bab18df828b65f1ede3f0c76214e6491ba182b73ebb98177beb9f72ef2e95ce6d88819bb8a56da721965f02982d51f1d3d8e49523d18ac5d0fda94c90f2a2f7cf1b76fc60bcbcbff1c67aa746e02fe1dffe2ea1647befe118e94e9cb9cb6b97152872d06293a63cc83d3e2c780c4e515328393c3026718f153a82c4e854cbcb26c5c7e1e112560fd60ff744a8f09dde123c0a369716d4c8ebc3f83122a950aa80c232a37e1ad765439578a5335904623a5b6d6f9cc9ded1ac19bb1101a44b9373b0a2ef250311711f05349e6113c8c432b77349c6468675e8064ce012f496e9861c9249b17e2511daab43351b5798aca17b38e202ec0919300acbd7d199ffe3c83c1fc4cf95692ea054a50bbfdac1a1c1ffb222432d1c866426921a3ff95f124454c4af8af0a70d9d24272fa9e42c5089a2222c79e005d045940c726c039b26bac35b4d7861d01595ccdb0ca15e758cfc8aca9049825cff391945d547d6b9b7409b0b2d1fbd3c306459ed3471b5a06d0c67635ff573f186d7d1ea8cf6cca9f677eca34c5345b77357f4fcfb4f8e93f223266b760974670eabfe62c015c8b6bc2e2458fbd3b1ba64dfc21b235b53af4e42e7a3c8c9438903a7ebce15d9d8685bc90f612e328fbdb275ae675df952b986149a9b7f993f32f6a2a2c449e87b038d5f44f9e340beffab6628f85983366869fb76fbace3814feea84e115906e60d1b762f11ef6f5c1f89c86370fa508c322b7ddf18fd773ca2a8b0cd010126761e507da25ad7f6cb6cf4981e7f7614235eeb6790b2376fe3a8d0eccc7f93f047aa2f81b4cc5074f44e9e2207165038ed226bc0511ecca163a873ee972de8f87cc36221369235b43aa31c7dcf3935fa646a56c31c733872e0c83dc56048f6ed3cdb3257b4fc711bac7a8dd03a380cc8efe3f71d042eb24a72694b86031cec6aef05d8ce953833672c83d004e6d8cbef0fb1dff61de7fbf156df59bbeeb085f0457be8e2e8dd065909b68df42c3b27ab7532012c4725e100d6f2bccc247f2fa26006de2824276784d2ef0bf611235dae10e7545728956c77961bd0dd2de3773713f25bec370e2526279debfb80d7edfec4f85d8b8ce2b02c764749d964dc0c4976e9c20c3d04f344a2fb49ff205ce190188e0c1f1b65059f24b6dbc54ef050aa1a6399b3e000412e3122c6d3d4d263428ce0591e58290f8ba4e5354b697b4db7cf7decfec2ad4a083e003c8439eda52b83908ffe9b1136f03ba59713b6320bf9342319a192bab6cbe0123bbee680df1fa7852cbc6f3c9b398af80b28c0ac7993df896493e3bd5bd372e29af59ca97601457c946383033f6e039c81dafcc78707c44d6ee6c957680c512dd625ac0702ad8d835ba7682de29bdc5d66911d6cea6840adab5b24e1c9e7f2c246a5c7562129df3451276d6cfaf5457f9be93e20033e4182ea1e4a15b09bef705182a0e2b4feb6dd8b5e88c421a23216a812b89cc76c5c61c1d3dd8958a7ffe2b6bdc1bede5eddf1967b24207c76d78de6744908cccbd0dff3d24b25f182bdccbcd118f18559ee9ea83db5d84353ae111660540ff6cf723020d8cd23905de871d8d18f3e5a33656ad4ffaa4596c83713f9ea355fcae8f86d484cd5c9fbd90d6d840bcffd9c0c2e70ca35ea6363a6fb99804120368e067e2ab472551d96a3c34d54542bf92298133293599d20ed4ac81f84ca67a29e49d162d18820105bb018a41b2b6a6346ee5d933d1c3e2115c3265192146c87f0fe1bd0b9fccb07ffc262139570d28f6520effc5ca1bf64930648d63e0934a974847842850db7c80b226fe7b467a68068435c2eec48377f07a1ae211a45ed899ee42fc752f3b0851ef59c3d3ce67303efca3173af1626d35676f3c587ffa4e33b490010c34f1b24c558c7985d34a5fce7d4c0199c6e1e242bfbeb5ffd1f0f678f2384f0d6b34521d2dadebab04b2a9b4d468bdc39c68da60e45a0d9369b4e64b5a4cfe8f09dce953b76bcc495e26b18aabe73983e9cb230ec619af66f3088a0151458e21f230815309a5e809adeed4c6fd8297b608bafc2f26cdfde2cf8d9ba7176f689b435f5ac9da75be4499633bda6affa7d8ac2e9685b956919d5cd5f5b550ecee99cb88e019cc5c6306201e315af0d6c15b676add8740436c0a2f41f59c506ad129f569411c50c1caa6a0e8e57aac63f6527bbef5a10aaa38136a5d5953f6c99828748a0ca27cf0dd09aa5f35637f0a4f7b1aa1a547a919583b573aff2b890ccaf097218514224e1bcc2fd91081e7c03bf9081b279945017c119b409ab84bed053208b15c415fb1d2e210dc564eb059499235b619459a12746c81f50b2ebed979a7451cda07c736acff0f868a01e5088790bec855a5d1ed4e6bfb9bc625d6c9da85ad0268ddc692f1076909fc75ca2fbdd389078e4390c9b740827d0d7a1110b9fd6585a2548baa3aee9effb58fee83e60b9b25cb2025e13272b1cfb24f4a71fa46c0868e2657c14a5d7532ecdbb64896fcca07c0c24bcdc54fbfdd36ebacc293692bcefd50181cee424e7946373db9b105493d0e4b7465915333bae28c3911bd273fc92d53494439e84cd70b0360f8bc263634c8576eb96a8eccec044a76a904bb06431d3b73aa6e6f3dcfbf270ce78995c4622e12d07a341b690fbfd572b5fa758026d38a9b4ef19e0a37c4aeec52a49156ff79230ae6eeba056335f3b426f6896953ae0ca15a900b5c4625d697ec388815c96d1b61780307f127ea07767a90182481b9646010ce7e1490c1de5b523487098259ef460923ca435193be735b523291811be31d6a2afc94a3aae29aabd254d0afdf9de604c3efd64c1dde37618e73d52a32274214d55e016fbee7a83775ca13f194527d6119fe284f59a86bcaf1228a57d7dfe0290453aae89453f35d4974bf6d5fa1b5459be8dcfd4b642bce9822fa8b1243a1c1885947d957b4d3e4c79050819db933a93fc8c07b1d365a1a97fc48ac0e47a1bd34fd23a842b028a42d681b56b7e693c79dce297350c9a8af9dc3cdbca3a48cfe94a286a376f37d84daa166ce254fc4c5b96dc79a5f0de4f2292d37de9c48dbf16b4486bff78a45494686e180b442fbb5185160ac8adf4d67f33514de7e7423e5c6f95088f1ee98ca304c310c8679ba095abc44295eae6b0a615bf91477b697d0493f6cbabd1dede5706a21945391ee59475f2ae288ff8e87c7eb9a46142d227e60b52d0e23b5ad1a139919dbcee579f361a062174e3d31e91fffc6e3480dcae7b0b1c94a793cda587d9d59a430f7a6435271c9e0f8ac91fa9ee631fbd498c1b8bbd55e4efd10c1b792e432ad18b02af03aa5de0a367a95ce25e0b6f6fc9e750afd29c8f040ae3cff82ec7a462157e18f0b400cfe59216661c2cdb8195e94431d379fa9202f1535a6d606375862f003d5d2814c799577dc5c5216ffa6859bf803a37bdf2dcda68cc73f3143acd4c1020a61fd3f2d23da6c978cbde7c9c5114ae5364ee1f55d7fb335fb2b63b713217af3a82724a2b762be31ace51be753f8172b03a017d14f82aa04930bb31252ecbb1b8c6a322b5b4bf66a4049a896eb6a71d392284f8d0da09724000f0643483c5cc9359c3ce139615efc1641b7b1c8dfefacbbecdedb7f27989f4355948283c3760f737dbd9b7c233293898d47413dc51a90ed1bfaf916c117926a314849cad65491c8219b79ffb4957e43d01eb26d9d4dfb3a643ea8a81c9387b3d3d5cb920cc99cac16c69593456b889d5d5566b21273f9032f36638ab43c26f8e0f19eb5e15de75859a2b138ac9e4152666a4cc9d1c3ab0638a4f921968a34a27aae1b9caa6fb362b7f78975b3489681dbd0f2fef140a31fad600f765e1d5c8a1640ea59f667fba37a7caac5d6fbb3f009eb7530a01555cc6bdc1ca6e25e30d98bda45392aad7d657b69d90077c19d0fdc09119195d404f68827e53c25a680cab2c5cee4a954f6fbba4d1e8eed463db24ad79288f6fec71892313e4a44a0cf7c576ebbfb6ee247e9e382d36f8544755afa8a79c469fd22a999f8bf6fa46832307caad64e89935f12d49dd9abe73c24ef7339e63443b4b5c2f799c5f1f2d3a4211d5b32fc571a6a457325fb950d1a5e8b52c6fc78641e866fb7f0c5dd43d888d6be8fc52565536961ec245f88dfb0b327bc0c1939c52781eb0be41a617741a89ee52e4b373a62a24bfc67a4672cee61c40926a75da14ee93d25edab15d25d601dffefb798ae9c33620a87645652283b07e6d300c466c766fbf349d5ab96391c0386f7cfd48ca08df13ea329aac6cd56cfcc6bc86281aa91ce81c0a8ec7cfd2195d8b57dce46bb8cc1fc46727cf2a77034e0e19c16ecf75d432a29c7078c19821ecb0ac4e0c301d021686ae0d20484ee88da77dddcafdee95256212088caa9c3d871da2f2d9018a8509d8be43a039fb6f9d495926a89cd4575db84f55d76198592d0a4a505d4481a28c2201fae150edc4a79406484fb5631787464134d57667fc4ba68c1ef0b5406d8de9dd612a7da1c028713fccb3e02db096bb5cf03ad096538c1dc551bc8f28eaea7f917ae97c4437b967503ebd897e9ee127c129ed85c1cd4a72eafc46e4fc8750"), unhex("4304500dd3c4a8faeeca6646ff6ff9e5fd1792277b77fa261b4d2c42a8791c7aa5b589e128ebdcc754bb4db9fcf8965b4a2a794c040a34cde578f8af8cfdb63c"), None, unhex("f6fad30e00c77b43df77beddefbe4af1ef0322851eb3e07a4449e0172ade7b51319ddb856dffc09182bc950eb71ad043b8d9525f68bc3ead1405b6eca6ab6ccdd7d5a8f723f436e17cc7e9b80a4e6699d4dfabb89cd0af9d1d58b7f7083bb484921fb06888a1d73685f2db2f0e053e2ae2c564dcc341dbf09f4296f3b2548833d9bad8e71bf83f244384ede8864a7ac9347185993dcc4082fb2c2f5ebd8325ada48def2e6befe0c5115984181ea974733070393190f68cc1b79f6355e0cc6d3f0f1906efbf6694f2fca518610333dc61ad22b8bffff3d0c25e5c0f2d654fd07f08c15e075b33fa6b2eb4459b21cb3e2c0e24b21ef45b4efd552716eb2c7e854a6adb61bf65eade0809b6526f159ca47e38b35f9898f6436b336086e545e05e1b46b9bbf0651ca2344569e85cbccb4faaed9ab2d232d11d130a5e70508c44355d494b9f3e23a48488e1aca9bddcde13c02d8fe656777c762bc323c8db840e4e0e81ec2edcedad281c060d3c0e654e3b2870311a540b1574ef243ed0495f82217d7cc5d0950cb491727088284ec13f0ebeb278845b82a6fab33cf8753038a72ce9baae44e34b0891d2122740d7ac90b628f85e4435654c3002d92277f623c215cd450effef98db595a994579e45f4175634adf8ed3f7ef447910ec55ccaef88fefc27412b085f23e78ba958a3f742e7e294cfcef12a7088f97fd617f7166194d58dcf8dcea5eeca57dac1a33b0ae15b96d9e958a87f6603140b6f1d291a239d7f9b46940c5357a3ba03ad5e8610109b41aa355207d48f4b67e2daf4ae66753c442171f9c8d674639bbae0ab3132d6ff2f98f5d2fcde87bf4cfe1142a44eb3d74083f229bf033605029f8535e45c227134ed13260f1f8a4063021bace74f583f7983bc2a4ea76d098e2d8e9fdf02d701ddc4f2567adbb71182def3c663d1241ed93ced8205fe2f2338205856f3a38780c7c03cb296f48a21c53063b56665ab6f2caa834c09b5cbe9b3cc32e45cfb54cc250813572bf83b04e6350ef8adbb762959054f4622ced7bcad420d707b5a0494f926881c49a27fe8b1122e0640205b7b1b1c55bead39882bb195d8950b3640b23695d89ed5f1df1f1491afe85a33ee54f6dc6879b3b69e68c0f4f6489492434c02c29501ff13d0bb5aa194986a1668cad67ef8767489295bb84d6dc7297dcdf7d18b72a757dae2e7bdaaa9c1297d99a55288de4197dcfa891bc39adfc7f1d2aab984fd6cc9f8e7baf831619d1846bc38554cc13f07c4cb898970498c1fe12540f434f1cbe1f718fdcc3d3d75f9848a3a1b8ddc8bf894b7de032957ce70e48d7ef548993f5bdbf4104155fc2289b1aa61da35c4acc2f6992e4e87d9117f8dbb52e558b4faeec22dfa9653a1f618d24971b650088f6f199069f7126dc4c12ff181c45ce37e39198a0d8ef5b49f6769e7ca639e0ea5110e7d3694a862107b429efdd6200730c724c504112b4cfc036dad5fb98514a5986c61c1d66d7e15200c9ad422723787ee862b26e8e711f521d765b0d57e0636eb030c7adcb18b0bb1e74fb0f6426d1a61b5d06426352b88a5f9448ccfe6976e2554c705c2ce6ff6f51e93a3d0f980de8c5ced78c18c17db38e12017cdf3e56f066b22bf3838cf04d242eb2b49753a8a5bd06f9ad049ab91ec9dfc1be20174438cf5ed609c06f1c40611e5b709a55ea96c0a39bf31cbff10828e555991553e421c80ee6051809a001e164ec96713c786c08e4c812ac9c4dbc7a1332009a4087650b9c5eee6ae07b7a0848495cc6641183133eb2c86d8e145b73124ce26126b8fafe002a3c0c53ba82bdd7692b300bae56852b35f41f9176368e0fdef2ba0e41219f6b8eae91ac755987c7eea8b35e74908e0e072a24eb684e10e942baf3de5c29433d0d0bd0362e02fe622b3d40fa910ffc0b5e6e1859d85eae1adf829214dc0004ce7a7af5bcf9b316238003db6aec311dee21619f98ccecfd31f21bbf8026a17aac83a8f89c73a66ecc7cea301f923a33a2c60ac6f50b17cf0ef310ef151e318bcec6e84c24e6eef1ff5c5cfa471fb52db90b5f6307c4a2843caa87db4eec253a6d604617ae0a0a3bd6fbb01a0e2cb41692f3e76e10b829d4be9c57167f1aa1de46a64f27cbbab574c8e92403cc5a31419d3f24efac3015a0dac3511d1697eb37bfa73cacf9c43c2d5f38a55af599c2af2c83e14be3a3195ec0ee8f109d7c8caaab5decffdd45dbebf5a821409c094a0b72c52b3ceabf5ee4ccd3147e102493df2849d7a2232b42d95c6751bdeec64e94f711cd097078a73242b683839a0ad444c3c69bda97af23e345688db66d3ee5b821c7a7ce03149f74adf2417327d0581ea5e4ad2532ed5afa72e53971e25440d84015e45b270c55f9eedca2f28c32fed4bd6bb8e32f60ddb3002407b47cc829cdbec77a4337317189bd48602747dc3b4d1f8c776ce4cee8f31d2d7881a0a8ac04223a58ad7b2b4773d69d2a5ecb5dfa8e37d73a16518ad9676534e6c2688a93c3243a6ccea23c847e58992cdd9c3c75654977e4188b6d1bb94067f98c0e49e47703f7ca47adb97cb2a459c51fcb9cf895395f585e525161e39c5182a137ded1bec6a011573a1cbff3c133a4292704906c318f2e30fda6d55ab11a9421e91c8315af728080e40a456efb24eb17921de87ce2053e6f3b07674beb2d21e466a90ca5aea90db3472a2147715c55071ac95f9ff72ac54caf6c1cc3ecc9868528b667d4721a9f85fe1d83136a5c62ea23a9b2596fbdbdb46d7cfb9967376b3559776d2ffe473c573d583d276b9b4fd11912e99a1fdd1fa06f8daca979c4a593a7d80401f20b1d9163f09d2b8d402dbc0bc56e5b464428b8e04bc798ece7e90bac81551b1c6943fbad401bb0a769d320c4d1aa62a695722c746b52b7c21d4d37168ad6b393165b0415a5574f766b71397e91a775ac5a833b58279323938ee2101b91437eb619f1b64a8c9195ac607a24fc125d5fd1bab666b49f63ba7037a163dd1575955444827b5f54621c6eb5ed22a96451ea8ab632c26a8c7136a0a9b57e11dea0087a2a7c0b811d37d1d023c6b474e011f5a010f8b832d013e654980f51d94b44a727a0f4c630c5bed1181aaf5a4db4b6b7bf4fe15b4e46f2b4a62066230366badf82893fb635b76ea5697bc9663b7f94527e07b73560342cfd519411f73a38c3c83eff7adf6f1232038bd782b5038b704eee93210ddf0f2fb62112997c1580d26c84a8a0d4001a30d89b9cc8a19343de81c1f4d929304f0df2e58f41cd7294255fe6a5b2cce9ea9d802c3d5be1554aabdc894b89041f88d3904d45c4dfe5396650aead27baa9144f075086529bc12a2fa210f0a7c8836b3d3e6f07f095cb0c9b64ab773ca5d28ebf2e55be33816770b7d23c8ef277449c30169fe21cb92419f36c2c55f096f164db36eed5625f6874031f0cbf5c3b74453ef83421705ac2280723a889725b24be26ee921bb3e8055d626bd485bb9ec9305a39bb6b345feecc667abaffa3e62ab46e30e0ea968a9a72015001bbb3bb01544e55fca49f35a9de624c91f85888a1e09c1ac8fa067885ffb781c8b5fa2ef2c6f15658c26210cd5438e8727e1c01fa14db75a05a5672a6efcf467767c38fe0f3c60db87a243f643c6df5df4d12b1302f995f884ce60156a7ad6f5dcc9da52325db3acb76ae9e139331dbab7f697663294e6521a0789d26c8088bfbda0f7a5ee6a91cb96c59ddab0bd83f214fe57688be1c33e1fdc5e1b4111efc7adde44dcd9379b6bd53fa87b4452aafed0f2fa18e9fa74ae873530d04aad5f23f474835e6c6484a133bf5738a21485c85ce8bd9204c49b15e00e5bb1e5fb1899f8f2d6565c0a57b1bd657082033629ec98720f6a7119e06276b0efe68ee470089c0530efcb41ce0e8e9e797cc696571b5ab096318c9914f3c68e9a38df04c8004acfe391f9847134c41ff8601b69449ea89ae882ad280259897fe517787e0964918dc9b22c5fa8a04cbd1fe789dca882900a4d73fbf0eb180888ea3708ea4f394a1a56eea2afd274af126fdfc71607e5102dc40ea8cf93ebc67aa9399dcf60f36006f3eb871f4669986c4e86f1e6b31ee174a66798d80b943c4b80d831e802fda7db808eac8f399569c995d1e21282177a533b13a9fcb048bb92e1225f388bc73e6eef59b94d2d1575e152f92fca841837d536e22afc8796b37bef90880b2388b787b058db8c333b674ed6e43035190c7fd8fe9959d9ebcfcee010485dc0a4ca99baa77c2f60f9d6524820481712b065e069cf59c690f67dd6127e0a7d2fb47a39427e5f331f8ef5f11824fe4814feb4e10f108db3e9e6dad26bc065658d2c325683232c9cf5c3c462cc77fc1407a81d67aeb055c1da5799f5a9ae48edd0a9431120d46a213c42c976b302d4b4d4fed6265ba9ea037b72cb87cd47081ef6a13a6c72d01e68043fb8d70e72d704f0ace1ec1d2652e82f48d0e755a5ab31c0b50a2a2808b99f6d7c2ee07a37ca4c69fcc0c7305f085a497a8a93568e3c282beb7c2a4efc7337e82f26b4dcac4317938a5f284806aa57080184cdb8cbbe010efa4b5515fafd7f1273818c1023fa2417da5ae10b5e3d3e089f6913f301cd996a99ca2a01ea1c9644cd606b69ee3055cfe66118e317be306541d7bda6f570d93c9554df7f0921434f3d25826858e5394aa2b022a0ca5e88f3b3efa9cc87fd9b3d4672bc3f4d6ee634430dea423084ba4b343d939774dabecf1d2391f8ead8edd4cc12639078ba4454a3c510a67616bb0ddaf2e4d280520e54e20573500620e859a3f6c87037328bc9cc2f5b39a4645f7d79ba32366564c295bb62a13a9315c7d24754f09ed58bb8f7418157a8521bcc9856ba44489b453495b182b3fe270d161cc0a4d6958b3deacc96e0cd2d6206e48dca7bf97b3d50410e4afeba8a0d96e73076746af7ae7da050a94ab161ee68e4991c8639abe6177fe7cfed324d9e994db32ad77c553a8730c846f368190faeee401bd56c1557fb671acebd97fdcbfb3fdd6c1189032add99d22ad706a4532f94e3f9333f99872d381365c1b07c7205a0a18e8c050c80360bcb11fb5ba3600b4e9547779c3c93e1046a7a1d5fb7e2caffc993e08d7f2b33c0628bee3ce2b707a10486225deed53977f6b23750014c456acddb5acc6a2c3735b62b8a883b0df6afa68892d1e36283372a17cb279e800fb609f4034b212cd8d5a6b4888a3329d1eb5b0756daf898b8a7626a3a0f42a51095af787f3f56fa765f69743f4f3bec2981a8a5972cf162f10dadfb65767436d9791745fd20b4bee453e1aed0d079d5f2c5cd78c95d7a361597d2433b2548f004e0322e69700606afe3abad043d87bc4cd9211b6482606c5e327b8f9283fa8c437896d7ceae02bb6505c34581154c0094ed8160266a7c6045ba407efc5b0908bbebd3236c4ab180d011e8d1bcfa4d0e6ee8c4f34f3f50e6c4b6f23d746438f67eab8394f2bf49826ee2fe0f04b15dc0abb961d9b47164be93907ff3cb9ea0153c81804ab65cdb8dfcf8d0beca3b2bcc736c63c057ce1b501a33e6428a0b84723d643c7b3f22fc5521518ebfbb2a5bee420c3b549940eac29310bbb7384202a09bf3c42d727a2c4bde764e7292514886b354a830b34b12d8b6e871773548a49951f751383fbd14780ac9420f71cddcd68583d9f889a9dd1a9e318fceaa072611637bfbca5ff033b72a8f30d8417b0a5f2c6a40f7d420f07a2a3a1c431a967ee2f43e7767d2df60d2306311609addcfb89b45e267c5c24e0fb95cabe358b6608c433e03daf952682f002374384b9452aec060b6b81e51661f2005768d788c326ae818a34b3179aad7891734eb0e31ca1c5560fc125b5710bb462292941c1e497c8a969724000b56fa0aeb97b3e5eb43b4f4172226533893eb9c9dd7e1ec36116dc565d94b08dcebcfe435351a7361c4d96f40f1572a8d920db05882aa50a59f64dbe0766a0521087704e89a56b5915be4df75c2be99ebfd4c53af55d8647c34ea87ab7189d49f7269a4fefa1d344dbaff7a45bc52ab0176feb10a2f94f4f758ad679db9a0a907bc716a75cff7bcb5486ff98dd34c2901a76cecacc1c4d95ccf4baec191795f3d50d352e3c7c9bf993b99e74a459a204130ab66517bcdd238716d7d0c7a26db75376cd4569403f10a4827cf248d2d55a61b0ad50f67eff844f336cf92668bd7f550845e6e47ee5277ce254d5ee755e54f505bf8bedcf919e82a5ccf512bc8c04caa197926453722f55de063ff68eeaab36b9dede83db6f5b4fb658289d0173f3cc142213aa26f0924633cd4f32ffedcbf7f0821329c98e4ed18334e5b0dafaec430f8639d7ac3de7cbfc09b1d4f147e4b0883b3f4c1beb8206f72545c7e37d1ac08c2ef53787d00a835f5486ce241b27d298748756bd500ff510b91b20265095ee0326464b4e6d8f98b0b5c75761649295a1d4e5f40e263c4c9c1f445c7ca7bfd40c2f5bb3e90130393a658ab4c137556c759babb6d9fa00000000000000000000000000000006111a1f262b333c"))
        # Signing test from test group 19, test id 271 (nondeterministic, mu)
        sign_test_mu('mldsa44', unhex("8ef2c9c0a8fd7f280dad29a4ec1534b7b5c9aaa8fe4033c394d6008be3223c6db8d0e9c6f28befa70b27bb5ff5855906ce2fbff0924431de25ad4b41ad2286b2c992fd41807de7e82a15b57cc2662b19394f977ed1c4b294d698fb725177654885cc5cc8b257249db959fc87c95b6954f569d1346777492bc0c24f51926b4ed70111811944022480619438402427281c195021192d2240001c3988d1106843b4444014284c127161b231dc402c01008902328a51c82d4c240a42388d8b182a02c00c9146641c3824ca988d03c091c44031542011943248d4a42851142280c220a0140c14074993828191124991083103454914899103255109090d93c228082124a1168c14026c4216419cc0099444028142315120895cc44d0c008813300943982de0328114304e20316e1bb41083064924476e0b808cd040020448415a486ccbb46919420dd2c04d0111864c186499a4895986641c18652012664c9261cb886081441111260d12b95049a468498825c0a45164b02c13480610888c00422209066e82066819908c644002a1288114116102b36d5c06885c98201b276599006100302d5c9860d9020090486a49b28519b12081842909204114c271d3045020c405dcb8611b148280c88c40b46dccc27052388c4b386ed18260dca2801bb3280c406ec08828d1184698a66122888cd9a27192360aa2348282324c59b68541c824d8a400544601948440a0261010812d122568221369213401d0929022993149164918068d41c04548064ce048616304061cc530149530e1a865d1140014206619304e02a205088504c4b009144892028900082760e2442a211188a2389021178149320241c680120588d8a044d0240454b608d8460eda2860e0268e21364809a211a3280122804194008e0bc36d0985014c480ed9847194466d52364d443260e4026221a82d09c84d113310d31852523290a22084e0284a99242ae2b64d5b1251e014511b229064069103830823254620b92460484a41066903b16918484d14b56804c570d2401280220654182c1a939184b891019971d42205e1182510b88163827103354e52444018c66918906c1048061215814a10648936209c94259b1686a290491915621108001037925a4406020762980644a304500cb125034865c8026ed8a22d81a47148b68018178e22304d14a221080522d41204cab071843471092671d8b264cbb4481a2172cb204561228d5c028109822410c93102390812c3686e1b8c3f766b5eadaf4e41e773f77393e6f0c258ff27f24f5cba6b7d4bb65bc091f500e8068b283908810b4f1570c63981d0567ffe4449ae53da94dc1ab4dec811e449906774982894fa43b6322817c6c01f36751bebc3fdf4dc76dccea1a618bf17471e1d687e79edf428caf252f8cadcf4f0deeefaeba0108e3b2667a8eee31a5c72a905b42ae1c8ae55b5535f7f63f18ce1620c54c46328087d68d1b68bfda07dd916fd764ddf344f27867a6ad4fc758d3e46f6fc8892e6eb3368db16be087dc9e0e697ffdc2452fb2641072a76943720b089a589d48b9126fd6a3122aa43710acbfcafa989fbf41944c3b3190e92239c518d607c566508d4d9330d8ee996c65e25b184abd3cf92c2a9628ef0e9968eab315dcdf9c0a49c43e8dc172ed98797917b664805e9ccc1b85f4a0e347c2df4ea9d1caf9b03510ebaf3dc835b204b5193255b513bb39553d042a30c7eab6872029dbf3b90d5ac7b96d1e814c2e3496cc55bd45ec7bcc80edfa8c17eebb6b6018c709a5b2042918cbfc005dc0b63521863bd42fb0627f5203dbfeb7a1ea9b0ca9c60144a2c75f8eb6a941b1c583fd7eb1c0468cd1366cf96ac1b042daabe8eb37eb6648d2c123750b5ca6342c44b46eca8983babb7263c1504482d344620cb141fcbf10ee519ec97aebe9e14ad74ad07a1be5345248b004a73da4eb584fe31a970b8f3af6432cb63ed2c4e3537fe695ff47af60d9b368e8da65a04ca436dc96b5e3001a12189cfa39134e21c1e06a393f1e26b1751fed205d6a661ee06693751d8051402b3b4d394bd21a7d7edd4be20351c3d6116e48a692fe2668680f422dbc67d2798495cc6a74edb081d5f08ede122fca5c566e0fb5efb7c60265f91c51f68019cdf98364921fbe2c06e8a7a4780b200ed6bceaf1bd27dcf614c2809d3094d2433f15e5542c4233624527d84f96290f1b17cc471fb777c99ebf0fa2e817891e09db8865d5462300896cfde84afc1cd231af61bd830fc263db27a26e5b549709f96301681205637a22f8a551fb70ca530acf2b7da4a463afcbbe14db7216b0de9df650e89e5c2a10a5fdb2833967d924daa8296ef1ab369c24d7ba5f18379d54074af7a1b914f1bcfc0889ded989532acc8cd651fe09390b3b9f3729d31e5cc19ba43f8d543ed1264ff9640e27623a76c17d99f25cbba2b82720e4a9464618be3455f8d99134127accb43d08a69851ed3b8425ca5260c8ddd4873be05e80968ad9fd7033ffa85ce437d9af54c82be4564ddc5188499abc6814a8274e1c3e176cc0211480f1ab07c1903c6a9258c84ca9450f72c56c5eb67a7629633549b45ce8f545382539f629fa683c7606e8c977aa1289f319e93db8e9c7a69bdb1c6c7adf24ee2ae80624c66986252ff04898430049f6481a301d37ebdbe413d07a239473654c948ad462863c56e94acfee8554137aa741663a3d9924688296fba7ac781df503c171b10e4364380af5ff0d7a87ed348424ae457ec6bca60601333da53d7431fa2bf2949f0a84f0d139baaaa0ab5a46e115ba580f0a766a62619af9f816cdc56910ca89d29d1e892b3191b007fab5869ca48ef1e702ed146067046c7d12bd46e4368b1f95b2117fc5cc5de6c1b027b5d87e09a65adc2dd05fbfffbdac236b5f329ad16c2e326bb430ca85f917a8f764c9cae00ca97f92a438107eaf0f8df0826f5d91a6b627a2103435ba9f9ce470ed1f57a2fdabb31b400a164e31e4263e516810f744bee8bbda7df1040c6d0acfcaf66c2889466e519d7ba820b11d7239414b4b5246e4fc429452d463c0dd732b74abbf8c1e7f318c7ccd6ecfd7ef6a41e3de4a58fd861c10560cc74b4f2a2e5aad79dc81c91705b33f0658629d1e76c05e6c6646b7a10a792a4d9ae6f0c543e31c13de24160508faefb1415c8cd6a3eefed059777f10c5b5433773ccf992ab94618ce719a21b604d00c6ae890e45d018d24ce60c0c3335ade3da8f05a98bafec89d0ad89b379a12cd7890f9662eff959a7ac158c13c27d6eb7d699e8b84a97ee927d3823992b80a9dadf309c5ad8ebd3f72d202887be7d464e59722f35806a913ee1f97df9f9e95b1e8e2fa44cdd72bac0b58f28572e35fea2d93cbf34472514a29f203bc9c3b385f1550965c11f72d02636fcd9273f49c479be3b6098aa0edc2ef2e5cb4537418d94af9a84e9dbf7d0402a17860de3f8b88ad91b3a0d94ac0f58bb53920669a4537853b167f9eb6d3a6a1cb9340a473676cc5479025037bfb8bc9fa1ea2c6b793c764f9c4315c3700177a82078533b80831b9dc2b5d3cfe120099bc5f9972424a32407cf7e3c5bc6355c22339b953bceb092d148806ef"), unhex("3c37c5396c2704945ae6d5c2094c575f40c290582d2f912bf62ea275d58b99782351236ce78c66fd24aec21e5b3d60ee7d63b7d36c7b1b60a3adc5d32528431c"), unhex("66bcc17a714131b2a26048d714884ba36dcb81928d2f46324c088d2b3af358ca"), unhex("62a8f3e0d2d3a8202753ad3ef149d1e4d919cb841b76aefd71f7eb960305c10f6e499c29e8b333da334f5c9e79f6cb521381353ff738e9ffa22d034b7b4044b2f521a76ae21cbaad01ea0ec8dd69aaa1f59cdab597f8d58dd7c669ebaf1dee0fbb43b3798f85b95582c8a221748fee10a310accbe60565fac4d45604085ac670bfd4aa0343ab624f5a1621a47ba580040a194503e0c34be9a061df529f86b61ceed089ab77137924e1a3f8097898a2eca435a62ed1c9cd8ce0b9a2a45a6ea03056cb55a983bc5156a50815b8bd56baff5d00b9a7df8912b5127d43600725c3a6aec4c9b9d7f39fc85beef55c788a9cbee7cefa6508ab343e523df9db98ac670a8e7c2690c9e9a268d33e6405aca776ef0735d311cb2378290c64c382c9e3deed36f20c0ffe9fd90bd2ed2e0bc081d749b8fd69c94993ea6410582d2067dcfa9cb5bfa30626659163cc31892ab2f05ef0f5033b2c0e2a57e9c167ab9a0d1f98e9ef91cb86cb6d0bf7bf1bf21bab31636cf730be2d361d38e704b75cbf5318787ad53975326d49f0613b79667df17535d67400d0a7774afbea680840803e494ee7aa785c30c75438f333981d18074bb96436aa029684059bd7a3337656809e4e75754d206d1f511d3281cccb2ca2006be55e0aa676cb6691440ef426cbe4b37c8a760c9e49959733b7294bb95eb0ffe9f4716f97a7dfd54a093dfa1b3a0385a5ea43169756db755347a617e234df4fd87ce4088d3ff88db6ae421d42c23d7de6b77e5091e9b219a90026139ae9731d575c75ac27bcdb958837149786e21b4833653f203bf32494992add604f7f9d7ca2cf0866e3c5e8ea51f7801fe0f65fec924f57870af18673ff5eaeaebc77c091b2345b4bcdc1d3bc9067481662853271ee3e32d24bf25acdba5cd4b2886b75e44a27f395cd8ce75c850f70d4802e6f85d5ef176cc79cd6ed8c551ee3da8e205e4bdb72054d3a6fc1a95d343cc3aec23216c88e68fff49df86f3f300d7592c785797e045d91b3765fa44450cee5aca1312f9206737be73652f41658d05f571cc50c4a760116e97b17f6ecbad2e80306eab826e51eadecbbcdba999943bd56d259e3de98ff000de757f33e1a77e9cf31f4afb8fd7a08f19721e6e7f77fd5f46ec4b51a0a0c26efcf80d21d72ea3bf9a0d2af48e2a88cafd0181aa3561b0b273460e36eafc6b5cd719f790c7fea9e4456d42f7a97e219ff74e59c60edf68f454a59f68605bb05725ed95a26ac77f7ed6ae7c18f1ee2468b38f658491e33b3a30ad65228275917a01937617a371688755ef8af58367b06f39d3cb01cd7e0c811f92c6e8fe25076c6fac9878013f156d508314fb992d012232916e2e1cd5dfd3919ffa31671ae4c1cde1fb7f8574bc5e0a4438fb812d1179402cfd6277cc0f28a290abc9a4d6ae77cc0664841effa556d79290acf310fc865cac2d093fa89e81216a5adc7383451f0df36b5a876da4279772199be0637d3f24606f6ff33a36dca124e3b17be31cd24985da74df122b6abd55c65aad1b7a62d9dd6090d544c8ab4512a7677eb485d2a0dd7f1310a73eb17231011e0d6e0957a23ab587062a7663de0bccbf196f64f2c6872339b2b1ef8417c9535f28a00b6d755f5626b9070252925355dc14c23fba84455a226fe24a9bc171ab72138e9bb67d3927c7ee967cc5acf1a16c9e661b94b7df8a766cb43130853c9d55d89255c07544cc00097c176d3a07f2b12ecea4d32deb117df08508e1b97d2e89d890ea7c19f27c21df82dcd2191781843f5016433b4fb6f4ec00c707d808d5578066774bc5263bdf0a7d2098edc40e929924f38613eee2ff1eab27c3def1b86b50591b20ddf20d4ff5d81f80d32142737c4386622ef9175f98bca1b4a77c99c6701e6cbce21b1e820998bf944f09834201e557c7ed03bdc4f752c5403a2b0818cb89927d1ce92efcec52ded65d8d8a93bec019f6d4e4dc17cb54e969f37724debd07298b1da8bb0f7d7d7ad0567d22200d3b3897c77e92a7e3cda5f97e7bc8817e2ce0933184d9240ba621461a4fff5c3b41a5ec0539a8c8c560f76ff63d7e6412c8b70cecfb9a939fd4f7de0e848eefb342f5bfeaec0de6871ffe56e2efe32d6b4d8094ccf5a6e8ffd9edace6f5869ef3efa5e89a0d77b76131d9985110c3896ebd0436eb1a16c1a856ce2149ecc5c145d5735249977b8a0f62e48a7ce0cb58893d11c15da0ed37e4e19794d70439a6098d7dce046a293ae7b6cbed45b85deca237a6ab25f8e1ee44a6aab49d4e36649d31d4e3dec2bbd803bfc4279cbf3504710a21b1bc510be29134edb37eeac260cc46257d8e9bf9cbf58506f886899a18d25c90a740a2f5ef7c373d101abbbc47c9324bb342de38287e5984e061f00c6d09ca980f70fd05004cfea06786af4cd8ca8c15ebe8a409438d317f0cbf26fd8a60c31773380ee3ea9bdb24fd8e555cac016663f09247f2a650a3a76dba5dc6f88fb30f230701ca9acf0e758e1fd0790eef65b1e52adcf660f0e5b2408c3d1b8788832ab1f2ff29fabb1213c61c00a1bc1d050e8213b58c4e1a569e0dab2315b442b39f2d3bb592056b5ad09acbf3f2276e51bb5c5150afb75e7ebf82524ff70bfeeba243fd95c8c13a5aa99b0c0333b166cbdb894fbcbd5b1691bfca300315b6a676e4bd289b9167aa9739d9005de2d6cb4358d26c7dbefaf253649c4917ede4f1ca47fcdfb27e624caa3767e656d48fd71201862caba65806af20ba5cd805e451f2d4a286dfac84f6aed138f58b235f8c53a7c184b201e720f562de3afa6d1534f23b06664aa04b2fffe0b8bed808af17f27cebe23f2223108f70b11f39b26611a2fc076d6151aceab6d8fd49fb29741692372e2fc043610700e9d055a1e82c55e68e9f1e62645c68a204b70b6d6e074e2abfec65579f6d0920fcd8480e7f76d52de9c3e956814f4aa69605799cc31559456f93d4a4b3cb462e47f8eea6dac96d500388f0e1d6bcb5274d94eab775c3c1e7d94a52acdb2c7ac1353bbc227b20ac8f44ef017b7801d1d7e3588f732e9c1e28e00e635b9552630798490149aa25f5bc21935f0793556506014a729891f357f5fa27591673c245283586142b23ea4fe79f07c07e5c4b16e574ac3cd658b66b3defd3c334b6c9bd5ad81028dc5d30d89351e1cddc248df31ab3acd38d74bda79b9ea586a253e5b1580bb9d028883e4522caee1eff80eac017f58cfe16024c21bfeb244b364ec1361442bc9faf1c9950c340d09b5a8bd3d6a5353df83c84c2239271e03e3b57afa02b354c42b6b797f22242f344276919fc6c804090d192d4a4c626a7384cccff2fc0610191a1e4b526987a1a2aaacb1d5e1eafd080d1f20212d4b55686da0a8b4c3c4d20000000000000000000000000000000000000000000a192b3b"))
        # Signing test from test group 21, test id 301 (nondeterministic, mu)
        sign_test_mu('mldsa65', unhex("d6ad7d791a3769eae981c462df44711b4691233010f3e98671e1d07e1f2bfa429ee5db93381c4fcd748f2459cf5fd5cdf2384e24046493223b9e4844a1d54a479d446df6c8bd905f83fe6c2dc733a4749eb4fda9814e2e3a37a9201bd22fd87341b3c6f17be6082aa730a782a2bba73dd0d47825b79deab642e218963feea2e2011750422366666727734411833872352374703873808326455030126728182426318076358640042882424620534531508603622172631336405023414474010683573828182541847170535721356087873065023183684686878836875118588345465381773488661060583664053116071382148523710515032285351354183230188744403103336272151155044713802004443352432605331271305053722452504663782861430352003234751520431747881673274765278347058220574781738432533276648623312106125503787014211811384743016854312282410556530074878876203045740876562762875741142058560317643583838224607588761400267756851873878672571113774575660283701258157811234661525168778668174112010714142766126550555184310056812022200463552614527736428738228152036370500004574111828676787876333266863348315308124282617513877658388414757472434604335044776160634116364861400625267035087726275776580450756046737253777663707674677766106213225475614068373226451765035278354367754381220866233027167421863628816851450771152056561033378041238074557336672625618841532754234715133240184370461803832205332268305362084074585800863425682183460832266653847284337845384082586554746627562668514623607548158313820135478615476525564365268543553176207684820204782000805428116775376855833488150161278711671166376057838802588117868664540126867354455143251875351110863208413808640287367075154838753208533087625048734380272678038657725388622617833606543183115222668152726100487054220818250801821230310815533674203386544817632440833602377645421574316432580165003146350676233817520676887684026252131363660061487763018838671337738687516358163135446828002534034660005266762711870802761288857118215061784478632804567474256371684264660132841121585484273656765661667838721851746032783366818675081058617864381822211260304074207438010800311728756586277487371718341746331011483206353047516514652052301408241677343556270064514161141846135063636755364411255832667875236738284473680437317038076520405148426550425274563536286172740700142468241004324875683306066130480684056057027034204101338537388640838308825404526014804814618881050731637133846544180627373321300617652520633405006880425352456030567020815745037552561674745325501332381027873028642526068670651650372000308425325083514687042622206047586826210368373134563882332383727800414733741877777420244571776474717560762148513136815328858071756357834618555445715248257411508587321413618140777357833761344346656371667383824145455674522873872760848635667278764615610220688151277081337714241686462313100428360345684515756321821285402521645157177487486206034312762038004786117027622413882711535702066818586347540423732462453666761644547656215284064520334623304552056403472475654681454278440753254887777753034702245760622166505501426870671342434011263881316841735680010420805750511846884626816530543026750877853066215387074465702047313047244322784386822346210011286571181785023078215504722881680a0e6f46fff0b54d7a812fc6abd2cfb9b8d00f4eae3bfe2a3a45e5618fc6372cba0918dbb1904bf48049710584e5156fe0946c6da8833f6627db38cfb9d53721034a83f880286925aaa0c3d597d6eb50075a6908fddb51f1444d5f0b03402ca8e79022b6d94e2696b994ba08b85bdda5d766b7ac09d737a5e0224d2d92f22c72021a6da2deaefe5fe8a5b75550906700e662edd482ba9b4fc0aff786745cffea3dec8701dc6ae66a3d573b4d8c8fcb2abd4b2682d6eb4c588c08c18b9fc6caf116694c383d28732dd470d5ad627cb5d892e79240b51f6ef17d360afe651e54271aabe2132ed3057ea76e70df7e578d77cfc07adae8866fec1152f729656b6d59924b92e80ac1ed59d6f77c449e1303358d9022505cd09da41835b6a181fedc817a57588af35ce2e0f7fad4603f208c951005b6f2a4bba2903cde494aea53df31daeb9e7e636c86fc31609e3ef18b1059ecc7b7cc8f5e4304ecb5d492fa5c1038dd609adfe32c2b802f6caa5186429e26fdd9a16f96ad4d504e93fca909f27ca55c911672970f51a24c39469e95526c137cbba75d3fbbbc64002489fc27be135b6de9b97ad7231ca8845df5d9d1b1b57b59321324fb8c470f6ae82963c741c619fd5f6178e779499aabc5aa0238995ab99b7561ead8819bcc778952b7e93a4d3d5a1c6db8b0075385e8c47c7d6d1a546a527892c444edf207b70e88c98d81c584240d04f3947d17930138117a2dee8699bfe7d24a722976cbc2d955f6fd5a622d55d8947bde37335f4828e835df1d71194c1be7e3e65adbc813c3e11a71581960dd1c39f364590fef1dbbd397c5cec5ae473b1577beeae3cfd8c61888b9eab07f56854585086bb3bf4fda5a97c8113788d1a70745ff1aebc2d5d1004ad95d5c49f4f80f61f3e0d8fd5fe680c2b33971c59eae6900084deec11f7464b34723a3f720b2f198af3e948de08d1f0489b7f59e8299e97921830c1a43d9c6ca67cb776a152a95ccb8c4b49730b79306757ccd846f76d98e73dfb31f7fea286cf1f08bdb36aec715ffe6c6171fabdad90d3aaa2e3ae672263d8a334154f54554495d1c168c623c151fae47c1a3061aab903c4286676c062e957215ac0b427a693248f9d07f59bdaecaf7958ff93af5fd232ed034130b04640db567caf200c4abdf37d164a6aafec08a13d9bee04bdd6f01d2ebc8fb880da61d1a23333ae5bc9a701541dea26e3471946501d6f6f515be47c678cceabad2c2d514f775fbeba245bdcd97563286c1ecff6a555445d2c26435b89f3bc0feacb30ed25b472ad1b65c5a8f3aaae00ae56648f5324476115c07cb72736ba8403e0b96e4a79eee86e88cae3f24ca52782d1940c908fd502786f0016e59d6cb5a1b1416947bb625d3e33a8de624b2de60712fa0f6709ee90e91fbeb3a5226805f0ac284519fd3ca744e57003c81b12aacd420fa15c94a3a4cbeafd8f09f1073e48b0aadd5790f8aef879134cf852c7a94811d13ed745a872074cc931177bbb10281b7caccbc70e9f9e84781622dd004299b0b9a82ef5855a205468542c7708f57ab57ecc2d277c783c3cbcec1ba894aaa4d880060dfa1a0a211af284da4413ccc5142593c7b0e16611679e3ffa237414e3107a58010b4f84b11630a55e92697d66d31bc9a3730a29eac01c439eca8fabefcce586350c688ff016d93b5ebc35d377dbb1a2ca595fca4eb3fa1aead5e7575a8bb69fe4b520063e99c1e049495f03382fc83405a3ff5510b0adc9f19d1a6affdb558cb6fc0159915f300f0aa296030514cabff2b5874f7e1b33034167072c9d24a438f5068802db014e35cd03e6c14b5d8a7c0cb18cc2b6129e2b2c27e7607491d066537aab74666f8dcd2af9911ec7efe655881c9b0bed32c98910b5cdab3b7cfab55fa1fb64faf0d4a0493eaa42889ce8a9a253f7318608f26de036a7ed7d0b832cf3dbabcc69534d6218531abcc9ea7dbd65c5b56d81d30349376020bd477689e87405febbaab60461c095f6dc28c5653be64f7db5b70c80ea3388d732c7b165c31cedcbf87dc27cec5454e6cac04839cda94c924a89de52502af20aaf47122607e6d47f484801efd7a3054daea0c758b778c746d05733d69b045fac052620059dc8d8239467227b31cf5886bf564c9a0fe0e4251ea9e0656bd489b5fe9695133b62b5be2711f28dca6024bbdd4b93490f8d0a300ecc8a8f1a6bc86976368b4e3517a99c5f3fba4624d6cfcf65a03fa7d33e7bb526924ff48ccf28063e4e5bd1079a908d8e1d509bade40a19c8160f264051c1415699711b7054a44f1ce3b0ab2e6bcbe30768e21e4b0cb1d62f469782e983c3c9d5fd16183fe37b6e81bcc3f63bc4638b951f7b0ef5eb165f90e66482a8293006318282b238e88cc8ba55b8effe8ffaa0e7ffb46daf05f5ca9c427bf2c3c5691c2edde0ede0ab34c8ced3cbd0ab32fb9885e59a6fe961004d3495591acc23be12da6192946a19d6b22d5397a60d9243ca27e07503678c97fd9cdd6862c4aa52e44c7939502ce8cc9c577780190650f3c3726fb51dd97b504d941af4b4e6c7dc22bb7e107e2ab1c31786a7c13568f46bb64d93d0bb825babefd11445b65d9a239f695c68d4333f57506d5c8ef11683fb171541395e4bc804b5aea89545887c11f497cf2d21cbb371953f72d71845f1bd9d56771c0ad131ea1a8400c9c355e423a52ec05e6a3bf10770c5f178e7ba370dd1dafc2ca20e48c386bc8e742ca142ed865932d3ba4c008a4ad059aa61b5a6f1bea6bf3ea674b733c0500eaee1f4fec76b89bb918fdd9d73051ae31a77277e21350b9a13b782915de51ba2d6f9f0287e058dd904d87bc329edc16389cae1dd8acb0975693d09afcc23f22f3969a67a44f2df19442b75228b93e472505795e9cdc5c3e1f66c8ad3cea5458117a4bc2e5760940439454edd4b2f92c184c8228121fd8a743b588d8c4014214e1a96d12f3e6f22401da3346fdaa94cbfcddcf6eaa22d460b2a51233ff2dd62e8b49f92d98252f977824bd81a869c67b0a31ddf6543d0a97b383b488688ff79448dc54c57b6ec26e1a59313b57d6ba44f504b4c333df3f085a9e09673ef86e8b59ab2decda639a2e64fbf28c444e1e8e2004165147381a407459a76cb72400ac75e2ed0296a8313cf3c36b7a7a2da1f4b1e5bb7326b108fb8beb107310d2f7ffeed4a57915c0274b7b54a7a2b61b8b7f21e38307f3c4fa87c5199dda84ac0ce0e2317d06e7f2ad0604a66678fce3e23444d56d543b1c4509d020431567ea1a685efcf71f260a3649f424b816cee101939c819234245938894ba789f7a2229c47590860bfe872abca78a541305cd1a770a5f407831d9cfeeed0e4f69668275af907ee5ec6c15fcd3fa4661ee61a934f18c897e7c993a6118d9d7ad0c4c3656f6e3bbd344822bd951d8deaecf23cedaf72013496b57f972ab6f718c3e05d00e38dc4524897295ae959f787e14ea46b7dc2b8d671510ee63c506bae9fb25c6218c861850291c64d2ca405ffeb935254"), unhex("caa7af89aa3b6a44d427ce884e1a80b54b2ad83141c54e1d4e28da9847bd6718212050c6e11a30237f9938e4a2887a5b4b0dc6c08586971b6d90a4da5ee9de0d"), unhex("6ec47e9f2d02e93f4999d236452cce054b4d587395843a5280b3c608586d6476"), unhex("4f6caaab4691c4561b90dd7c9de553af2bcf0d1fb1f8736279eb7b9f1d1cd63311e886bf2b9a6a785e8ddf0f80625c706976806aa79adc7d46a87377304171996448be1df10542470a1579145527f0f01e42a3b2bc447de401c7ba1ea6d03d6a6f69d2259446e0de4eed6e9bf4d6a438db10a87f8bb90e2484e52da65838b2d5a246e8af5eb517c80f2b8d83c252284b7d2472db77695134fd98a9ce7a4a4b51970e2316f2c07d7c89020fa33b945ab924c39ec4c2016ce8f718beff15ecddc5cde1b901d26507c1d4ffaf6c05eea4f0afecfdbc8afa9efd1ba17f1b75a061bfbf1452c02bc9111839373d56afdb70e35da82c3c249b2a383d5949cf9ccddcbd06fa20406bcb358ed5668b9cd420c098a02680b992aeb13b9f98ac18d1de540a5290b92b55c178e1649936170b0607dd19f5b0d1526166bbd9e1722a8d777e364c25e6ed391f2ba82194a524b33a399e205fe7c1203beb9ce1bc6228c4f5595f552b731495f50a0fbbe724e7c529cc2aae1fb3b9ce13d441571bc3c8a4315f7ea16f8f7f4bdabb4af9e1304100bb928d0e863ad768ac2fdab39f4414e8b303fb7525d8b33e249ac3ebeb1fde28f3f9af02a427f78f3c40911574d40fd36019f606e2b25bf6d08b23e6867984232a95203127a3bc610802e03aef031818ca17effa5ef38cbc21b6250eb36a29e765d622aa9690f39f6ae76a12b07d40ebf45db4a6693de02accffbf5a3cef3536844cf79c2bbe66c2eabfc6f7e95724942c100d96fd7097f1dfc2f0dc0b3ebb9da096f3866f2842056b537a23cbdd6395f8d758a9e3b448bfe5ed11f24caed20c11208192ecca50c9e228ed4c88d5421699e86a61a4572e7e4c8d8183f39c5c9c598dae1c661d60dd89c85ba70bfbec14ea0245dbe762abb5a89677f8670cb75cc725c8384afb882dbf888743b9f1aa13fb060198a20521ed49c0c71a53ad30fb27c593cbdea286b5ead5107b84a2337ec84bf5fd557c125d8155181eb92ca498eee756d8035c529e222274a5dfbbfe6835c8b31a39ee7528cdc3dab0cfe46b3f034fa1036af7906ff35aad4f8847dc980b0cec39da7d7dada62e651fd46bf31267c06746b1c5ad8da01832bfa6f4dbc00c4e0167fffe4c3a663b739aff710f619bb18c6b789e7711ca97692d26c40744aa5e5c027a104228ff379a228aeec1e5733f37c7fc733c020192ec8e1ec0d3977e7695f104f647002f45d47f1df6ccb98e809b159b0246dd83ba6a7f5d8fdfd7e4797836bc537ece4e7dfa467c633a10ab5a995951b359734da1bced6287e624fb733f117725fbca85c629d8392518acacbb50e059c0e075eb949f942973ae33d061fdfdd7bccb61481b88bb538966e3b262646ea508e404b72fa82367edd6e44cc2697c417d2686c749ad7848c5ce08a0e91ed1f6c9a7493726427c2f249abd71d16afb9044a0de9a41f9d994036e4b2195b73679be6a88e22c49d09300638f75fc5cd202848878fc84e2b0b729d52efc201e5d9839b1a8bf66cc5e3304d50946c6b09a15f94d5bdf72252af2f6d465ac2c2a39dcb118fcdcdb9cd38fa3f3132e78c87e13051c600a0e28b9881516b3119380aa6ef8e4f7e6cfc867db33caa24f19d26cbaff6049decea5b55852c848dd41e01149f2938f3ef62604e79409ffb923f7219f6c5305afed3d42941d64506cb4457412d55a3ab86e1903f5a45c0cdadbf6d56687b47ca74613c0482456e61c14436cc92dde143cec4fa143410bed20f9626d3f86e8bd5499f533afaec618e42629f9dacf9d6df5cdf838fa79f58208d361d2b7ad1bde361d462bd80294d89a7822c390eba733b7cd0c8a5a84e2ae148c289a8f578802444c1c1cce54e51e949367edfe917bd0060380eddf77a38d0e8d49adffb11b7c5518294993958e8ea61029ec95e9936960fa636d2cc3a9218dd7a2d470d167a5c8b0a7310039ffb88ca7a782d142d272fda218390bc49e6bac7242d1431c1335775c6f082bebf90d5880211ae28068b8807234e074659e0fe4694585dea224fdbe6e8f9412ead40923decc19d83e483b8ad4d53a4737a090445bd93e8b96fa7750a029a49a2966b85611050f884d39fc80f278091b5e24cbb44bfd6603929394c854c0f714a9b5f092c705e18fdbbd55a6eb9d62f87b20ad40d5c6dfaa094f54267b7538154fd2fe3eb093f60376de643a6847e2af02d4a49a5ddfd921add4cf45b05dc5778f5aa2bd60952ad81a59bfc8fe21174f655002c0eb7b46c8b629e9cfba14ad9edad281d3f26c2bd6e25b310e490790b8430912983fe4b05f3939e259b6567638aa28d7c7906717afc04753ea4d77c95543d5ebed7d6e4f343ef4c1d9beeea70ce86b3bfa40c6363945afbcaee7a791d251f14bb2617b9b8fa8b32a68b3a2d14be68395ff4713c7a896c174cea7b931792ab75c2cd36bd1a71dfaf6493adb5e4ea0dde90f9465fb5c82d8634b55c18ac1e16ad1ee233b74ff2dea8a134a5ea285b5cf6d1aa641390a5a76ea7b36b713947b93512a04e5fb2d54bc07d909ac71c5f357734aaf6516dc4cf0ba5ccf11b2fba751e1cbe5e3f1dda96b18e3b98588b7b76c3aca592c8ba0b24bca05ac5c2895509a049a115ad4ad6dbbff20329e5a42fe75020af97370517cecfa4557839f20ba00286d4bf336a4285e5db25a32323c0c5f0c326e5222480983d62e6a75071b97cd26081dea273fc861fc44cc30a6e31c853a615d915c99fe37d44ccac3b33738c18a80ad657239c7ec20bfab65b47303a90c68f7e769d91e8260b97221b629f16f07791c73fc8debb7eac4a4f20ca9f4bc6584c67deac440ae96936ebdcc5623a37d625e5f6edf913904d4ec2db36f6397d2b2395d31c907d7cf654ac4493fc17565c78daacff9d9dd7576014016aed453bc456d408176d1e58461e8a3a9d1ae2ab7cfe4d53aebb0f9e70c589bddc559b29c13a19631c6ee34084987101383147fb92c2426c90e1b338f44a9c041f20b12f22e638101cc6ecda824c255b965d9d2a7eb1dd9bc52e3ed90b83c3e65ccbcd3d3f1f306893446fc8bb3e89896cc7dae813272efed5ad764bd1e30e4aa0d8d3a5c3e2f14a986727ea64c1470e2f4565c3e788cef7ead15044144cd9a1456a2f4c509ad50925b0445b9f9f951d321d4cde7b564fb16f82f1d279aeec4fc934a6df97515f46fcef174c2a4c65a5295cac6631165ebcea055b32a6735c624175a197b2432b82ec232887c644db420445380c12a27606f95ce9ec0f9972e1a593a964e3946185282e5aff2db00b3b7dca437932dec5d9316cae4c35d87071c130bc789433d527b603e1a77d2de46d5c3285a9e8ef5fcb0f1ba7977a60300aacaac1da26aa5e4b6a7b2dfd04e7dd377aa15bb2cb8c0b79c2646d4c6a876ab16ea99cc399ac65eb577fe4924db33bf2922a34a8eaee36200af5c87ff1953acf7e544a1b49a9bf5e4d422b3c3ae222e5f64d505c77cc6b134df40f22764c3a58b945d7f302d6ea7602cd4c7c7bc8afe3f4de61e4e94d4722f070a986609cfe8bf745632e5dec00543016f64a56d05f36d415cb75b0f55d6fdd9a7950b49e75f67b3c59a20d60303c8c215622788b24873714d7b4098204eb9453096c2d583d6a94ffaaac311fc45f182722773c34f20d52a7200b50f82c4d054ad42d560ad2568c876aa6152cdaed8b1152cf475df6cc6a4552a20877e4161305f726bde243ca1aae495877c0bf3af93f4d360f39837373363567f3a013658629f544c165206dd07519fb6bbbddc042b0e3013656bc8844480cffc20aff634cf181204966ce39fb815704b4f505cef1df71694e3f4177d94c968be9fba0de1328d5a4aa436103ce44c848683714a62d3fe88ffccce70808b97d526e1c178a0d063e6f6d65e4849ac87f6b1c2d0db4e82c64cc0aa809e15c7d5b5c4c00e5cb94d2357eaa630b26a91025b493a9185a224ec29d36aad2f1e961047bd3c3c89dbbc5447186e59b76c2a2e82d773a31d6c18d0ad98bac87c90b156805937463bcc9d0110357781f89d97e294e1140a351c12a590cfb6429481999d76d416020923334cac90673341a5799301bd3764ded38cf659cd7c3bee1a7d32eab6b23a62d43da64afe007c04b9c4b1fbb7e6a1f8fa903575fc334583c9531c5370c7f623433fb9d6445db885dfc8136e9351a76d5491bc98192429684d14a09ac7b660a733adc8be1e8889b65b9536e6c75edcddc1a562e4c0a5fd78160e3600aafc04d3fc4ea6448911f2d6ac1abc844daffb53a3a923eecde1e41754dce0bdae913f6f88c5d391a418b77081d500521bada585f8fedb97f4727362ec9753204ce2e07b8e34ed1cdb725c28acf9fd4fadfe805bc93e66b09a391b69448f4058019f6ad265b762f437ef0954d0527559b0797f6fda9daf1f1ce65ab4dcfa3eca52f2af629fd1fc08527aa0187ad5322f7ee7f3e2c824c065aad64f751757fa7e7b41d37bc72488ac8ed16c0367be1e87656ae10ab3cc056a9cf1b00cdfa049efbd3720474eaecbcdb474dbe1f80fbec507b133019f8238f09eb78224b71148ee30e3022e32c5e3c626446e7a69993717d524cd0d00323e83a4aaccf918314a7b95abccd0d4e71b293e5da7a9e2f7101d7e8ea4a9ff2b6290b2f100254a99b2cdcfd4fc000000000000000008121a21262f"))
        # Signing test from test group 23, test id 331 (nondeterministic, mu)
        sign_test_mu('mldsa87', unhex("c056cc9d19d0adb6c122666e5ab8af7cfc3927cd05dfa08aab41b81396cfc21e4144adfd816dad58048914900669c65325ab7d232aa94e81038f24b9fc8c5ca987b8c821b67a985152d37f404c273d36b91086a21e74741396acec866bc7865c999e9bb222c8dd9b48bf4a123a29ed0efd6477ff7d7734a9e2b928795c75384751120e84246d019400a23466200481d84200849625a2200d11069162308823c82d10c300119940a338681b816c22086a98845121366803172ea1104d1ca568d300921a3906c1b828a200850383101a4611d3349090c89009218e203105983082538249138251e0844da13665a11866d49088623269042852020525c4b64c0c028c903231c3b401a0a449890800d842518216069b983121b948142081dc94018b14029cb865c93445623260cb800059c4259cc61110102158286490064198426810012203342dc2100e5a869151806092086ed3408c03072d63c640a4022658444912a7418a2210a1180ed1b06091020e1c41245ba86014104248c625c8100a933428a224064c424a99860148422181302601c90c98124861c82908160608120cd1840184380698424e02191198142a0131510c8228110526a1380949182a53242050b8051b32211417814c186d4440705a400091c44c13b960481429e0384aa0b82d21492acb1001dc044d20c491421605d3140e23c9014802422148001212656222110a258980826d13340a5a201112a5251343819b082488a8608922624c2206e438300c204558022162825010b33154944cdac224cc18908b064cca282d88266da400924202602149119a304e142040c112881c414294c26009b929e0846809b048d2442821974d23185208819060b6294a3249012704441868d0184e1811660c872d5132219990101910681c984048284dc9c808429808d4964159320a9326705182298ba22de4b60c8b383148866d5b186221c3215b28801c9724a228648c2805c8b80988422d93922c62968193444d1c03921406104cb80c82c4852009912236620b3245484468d3386ac0162a1a30200b016822116841040c58a08d14296e0938449984248336299b202a24080e4a2060204328e2b690c222445a164243164c9010884b06001a03610a0864e3b06461b48dca122150a08449b2650ba50103b94c8818841a276413014401a42c09a1408b3644a222124b120189400a21460209475248141291302a811051530269c9a865e18450a4300e034022009089e3226cd1283258c6719c0801200811e0426ae0146a19c1690b100d2148868b00858b3229d0c06859340298a425180812583864e106412129460904261b496e20990d8a422142067010447153126cd19830602864a2b06021b48c191092824064cb184c18b8601b18628218649340401c826d08238e93984d54124d0485695c32804b1640a4146d103649489265c4c081db268e0082458c0602cc46469cc2605a260ed12445cb360a19a80853b88d0186815b223091928c12050091a67022a18188b42888360550b24d6498685cb64d02850498900d53a84103002880247218816183b26844c04024824c53142a88388440026040b82922043219128414950d0046720949211a3291092311899051c0b6611b182553b28dc0b06d13c291d9b049613028019021a19081142464c23069c4a411240366db04091a15700bc1881c30420b35681b806409284a50101091146accc08812314de4806401c864d1268dc2a4649b18802492808ba20c990446c12022e486455ca88900a62c9346705c1690411450d9b69198c24119c64d1b296ad9a62822016e1a1272c894912121820840929c20711c14915c4490c2048c21c9280b212e94b071cb24885c886d929869d0a80494388124010e14a11020012543a8502315301a05000bb72009a4009830600c3961d22060980051429690d3308401000841b2801005509382204cb48c04160c09994161c82121806549c651e2409251442510c7211a455220b289e1987111230c24296483180e11164112b4255bc4449b92812102428b1644890461c9442d40924983869112472664380c09a430d0028e4c0665dc188a5b884513074a228445448081103652db12821cc28d98160600454a622092d8202542380e0c242e5bc46452a85103a88814346292b209d98620a0864103002211c11054b211c1b64dc804b03e795dc0b34466c173be77b72d9a687c765441a1fe5ca75389d687e53690586fd3f858a45a08d86c2767bd36549e60310b691b696444ef6fd7b815d85699f6b7aec4fa03ca4615d49e631d05d7e498e8e3f5ff14cb9e9a5039de6753410a4b3e9190b772a25e88aa679a7cade862fe3d66ca413f3b1e27bdef39276fd6ac92d5c7f9dad65b15e81765fe5606d54fc46d82de1905452be61f0161c62f2ee6d9d41a9693d37038b5005b04c1c8b4cfbb0a27d9f1838163eebe8af5c6fe0c6d733ea006502b1764b7bfb93d02719d1f005e8cc0e80582558d912fa1705d6c7da68b96b58ae4d1d4e49dabccb5c0f19120bcce62876c1142ac4ac077d1a3d44a8bece13d4a29a803044fbb143ceefd55d4329682499e1ea373d0dc9b2b7ef74af98930abe63c7f7209e55e44bcf02e5c4bd4deb18d45d2229e517230d651c6139ad0a2bcd9ca77ea6a76db70b0ffe8518a1cd358815971409232bf7527c4f8972ab891094c1a41c2226fb1bd001cdfd622a54e990f5d3697663b76f9dc804ccb6df0874c8dff3c04ce6cc927589a22c4e4bc841c110d818a24bbec2c740ad16b89f999685e7981031390c6562b0733a9d7000928bb229e8720a60ddeb45b27a2418775e2edeee7ee78e9573578a485f960d8ae05cf9ebf1c9e5fef58f21d78468e626b348280300396fd962b5a1858f1568ab615d202b507592e5e54016a2870529aa6ff86d81e14b34484c355e46b475a3b76d5e9a25b0d1a3d363145b5144a9b2f76bb04a9b0a46ea9e6176e73db6dd50e1560c50defa0c5f187c692a14a36aea6a9ffaf471d61b9193e06f38c001b69c177f1011f6f9aa005b47f9516256d389f9c2eb1a9f2b332831011ac946799c01b5450055ad6f5d775081d112ffd225c7f446d96e909b64f63b193e64d9f322164e3da536688825e0566ebf61647755821766a6def8eccaffa3774c0ef31cd0fcf116343d5a53d6820af125187c20e39f8d5a602caef60eee68167e5fd095d4438a1671390835e16431a019f85feae5922097e430c6d6d01222d838f0a265f10ce1e94e8ff3e59a3327e0f022f01b6f1f0ff10299eed0576940c809f43ee4b8f45e08e77697e8d5fab596b97586e458821b65c3bb4d92452710b0440998ab3c6aa31117af6aa1215fe204a0963e89a94ff4246b404a5cda8eb22f22c398816f78033ec2bcd86fb188e0fe251008f3b64e0f87198263eec412eaef502dd934ac342fd461bfaf169b6ca331af897c99d356d8cb0552ad701f75e929f56e5e3713a8806ade35da0b25d4c83812beb475f58a6de7c0f81897ded2b7cf5146de5890eeb7842c3008e91825583a2b526b87880592d7f40bb562495acb5086605e190034925a342831ea36c3cf2d98d241c3f30cf8339941964b28c25ab9d8a7793aa16af33a948839bdf4704c08d1894cfe9718319e1751318096b78d744b6557ac9d75005ff6c90d8d4fe14529657ae810e26005581cdfff41ef94a09f5621282d322d7e556fabc915d7dcb3158ec3dd9fb44b5ec67959036532d62516309fae116fa11743155209e88eec1f0ea408d90365a54a108029975acb3581ffaed3b896da3b9558a2b63c6cc043777710c38205dd8de54307a9b2ec6eb6188ed46696f7386507a1d5ab5920e766cf7290b8ff75414b69c19875247d20dd59152fad7ac939e6b55b23007da63974676af6e94ebef7b7bb773c8f59c58cd2c6438d25022d6a5aa8f0b1ffbeba5add3c7da489076e981b6e93f0d17af00403d2897b9c447fc5ffb98468f701bfad7fbdf61ec0c7ff5c0c463de85f9915c3a58ca89931d2b33a9d62cc7dbea2bc2ad68abe0154e75bb8981e85f6c998122aae37e3be46f9fa7b90167e86abfd6f13fe982f189ead5c6bbe7759c3fdd124d55eb258d8b702f693734af6314941d04c1a74d70f41097095e59cdede04fb835b90443ed298f4a647f97ae703344cdb0a26d7fff4729d4c4b155bde08dd31ef45ec9a49cb35ed9693be76f2c048e16095a77698560c77147ce2a363a9ae9e991fa18ee6bf123c1ff37323347b2f54554b7d8035e3e7da49f5b5217c633ee84a324f510265d6d4b3cc78780ad95ffb0950004cfbf192849c7f995a3eda178b65f1055e5c4d5d8a4d12d89aa1447b6795a6643980727eda022e595f2cd1d0eefe79f26ae9cc23e2807a3b25a3983018267f83a9b8422d65a13a470f4571dbe6b3a834412712a2b19d138a946c3e0d67e2c4d385e82df9f3ade8b476a14096727aebbac0db4ba5aca0f124da91a7db17f34945e8a2718d0c497703c54701dbda7d3a89b631ca3d32fc3d4fcbb05c5181b4b5930679791f35a41145b4210a25149d6b163ef807fb8fb4e3925299d23974357f6deaadc79931e8463ef750a38ca8856588a666098e27550985bd685f67efef8e53c0e9990bcfced7d7771c448941543405f080f5dc78b75aeac4eda538bb5e5dccd7c0eb34733eeef9e53b0dd23afe26d3e63cf75636c9316693e2452345cccc0d2e7c2b95731b7db353ae46cef374d875bab3ced2cc84462ca241c959cfcd6532b7fd24b5f31aea780012fa21ea3f59c7c541942f8e2828dae2b5b5cc5c8704f2ceb4deac4dab7c392cc318a8a64dfca7c37bf72455838db52f552f3f7842ea5d276061f59c247a430c9c8268d96b7a97cb9722ad23ac97fadf10665728441bf3202dcfa454ba129cb913a9826c0e3836b0cf89892cba2e5ce8f37cf081995b7b8d5dea5c16d8235058f16921f514c3e1f6855ce11a07da7cdf44e8f4717f396801bdaa267fa60d48006deef64ad1b8e6de5cd8a1669428e05da53fab44b2a726bd8cec52f333b2ecaf606f8f25b0f5025bab749ca84aa68d7a0adc7d9de38828e982a7f0a3684ca716875de5d38a3e710cc0423f1cebe0bf09637ed3e8833461a5100481968e75246dac63e4ac6f0e5dc953287f6e2f6a3ae9e535a83a0318356931d54f5c9387175d12ef2590844f60a3f37b61d128d041da4aa9f8cbc3244c603655662771c4a78a7c7b62e3dabc0de93340d3f24f09ccd5d106b94870345983c43b15a68a3ae4e903376c2585389b8c7c99b47d6646e25d5255c06f4a0f35f05567c79bff5f26246f38fbdd51437ed137f121e729e87b5106fc25fbec6d239c4199d3113cae866b37de6d0ff38909cdf71649c1340410fec22a9ecc58e06437fc8cdf528fa4aefe498601abe7b355245d6f3631524a7772ae8c2be3f0e13b021359d2f407fe97c628efa12ecf91a14b8eda69c136a7bb220510775b42513bb8c2a744c3924e0cdbc255a671986aafd4d3ee9b18e6a5287b202a20cadae26f3905d3fe1344fd5c8fb9604432ec6bf4149742d3daebfb5b9b62b843aa4f943d747dbcec5de193f84b6770a5a19b01874ceac1b6ebaa725ffd457b2682b7f958ffe397c9c8661e08d4f6fe32d791ee2365f083c8e117407e74668b1c5a2cd23f2fa34dbc51e48b831c652ad9ea8d0534cbd4348d9027b93bdfe7c146423815de6aad05421e07d9918a55424461204f1eaa5f46aba1311f11e40670a4ed6a55a29c24040b3bf4962af7ecc584d16ed672a793d812a26b3d2e42dc57caaad3eae4c9e88c6bcb65bd6483e546451b198da8b972dc3f7b7c95aa1245f52159f06ef628a8e508f70ead0ee66c29099ee1a311db8c68439cb87410bf898e877a9657f04c868e4a03cebf918d66ec222f418ab3740cc5a6e7cd906e354ba68fe919e21b8b36b1e7fb39755ae212261deec65bdd46fef861041b921066fe4189688914fef107687cf87b9153955edf983c31162e12c32327b04406d94bcadb463a8bf50846812f49cd38606d820cebd4b6f4c1b2aa7ad93d228032cd8b686e211359ec2a2f309e2a090416d2cd27776d7d61f3ec933b7dbaaef9f09779f3b4492a997d5c2e3de0346b5c342be0943d0e6a330e589b9c084058a5999020d8b054d3053b9981aaabb07f77669e9a54786d268215ffcddda9e82f621a42444d43adb04d1e5ac3b6ae1d1263d59c933ccb7fd8fbbb336da6eebd8c24cb6378c384698d6ad7d08d52b3e7618323742f6ec8092292eeeb7d9460ad3450a6cfb11010d71c1850886ea62d088d1dc8778c54b14aa7084acdc8628b07c35b9a42352a89996b4e8d5d30646f5c68fc8b65cc6e757060afc3f16ab1be33017742b7059cfc6b754741ebf88a35152942e97d4ebe8b252c36023990b2e423eaeb11286b0a347d12ad29ff89e8f3a7c26ecfb8a264689edcc9bf0dd0d9c90bd1d295dc2fa803024930277b309bc9d0bf574659dc764e422aa9441da180005efae6f6302b1981179a7674caf058f6032132fbbcd0baf16fed64e4e9d573b7eb8905e19c96e77f9c40c6b718b151a9c738dd853491e24180d1dfe776dca73df7d87581e089d7448c4aca3a66e0bb9e9f60f847e329738a9a26b021d9880868cb75eaa26d9b27482b867e7ca1ef17995246aa215b90e1ec2259a8f1db00237cc3b12218125d5296d66d82e62eac900f3764d8988a716562bce758e9ce6bb4382c859516d4e1a242bb5540be05d27384a5697add77d63c15d496d6a5ebe4f4de7438e4518f5473cb23210ad71f13ac6ef56ca9b76e62a17902cb1d0b4b4eb3d6d26a2b5c862bb249c6fb810432f8d6421c71fca0f72ef35e72357a6fb14ff8580e8dc040c716c3e1456f570ff2d0a6ba86c77"), unhex("3ccae94c317159853deaa9a02282805f7773ebc2264311443a93879939e0ce052572332c8290797ade55a3341dd9d1817818eb412be8476ff66bdcabec38dbe0"), unhex("5aee61153fb3a2e35b844fb1ab2218068f1c2f5f22d99e3dfadede0b7226c2d4"), unhex("cf326525d7ee45d3cecbbe2c99494c05dbf455eb821bfdeb765e9e6222ea2cde4553bd2acbad0cd6170430d1ee2b8aecad8c00df91b958930a9ca4983e20721c433ae1bf05c9a9ec71bf5d9bdd7cd39b64df8c2ce8427c3038ac4be38893a860fe3e94a8f7af1dab3e5116e2251b6ad6fc3a0b5415a2220d6efa298e812a76285c414352585a03a893c82534fa3af6b1b8ae5b6d67f570d39d7015a67e5e57309f4b226ced8c483d58a0329b95cf0db891a107d51073460020faabc32c745733fe538dbce93d8cd08bc339d8122d240caeb45e0ab74b7d8d402f8527500be4ae729b459ba9d2f2757cca1b23c275e916eab8f166a5743cfa44d15e7a99437e227c6658b2b03443a65f21e4027b0285de7272298895c376af52e3cbad55b2809ec94579331fe338357005e68fb96de6a4bdec7bfc571f50587a278d1ad457f7461c1c5d0864b0fb4d6705494aef4ec082d8afcb1eb56f0588b098845e0cb72e7ae98693376867af13acdcc7c3fdd156b1444c5aa99a793ad279d6bea1796ccc43c84cec4f7ea2ef710cd09dc3b9489f24c2e763c56c8e4388f79499f67514283ba6f66406354a4cb413d21276f9aa2b61ba586cc4477029e27791051cba69410ccb80e43d4512ed2fa35a7c0d4a5b0570c585e61fd9afa4c14e2f3785237cec608fef4ecf35c1d5f4d0e9f966608a1179c9041c542de431b7040c2ae39bcffa8a7e7496b54144afb442193f30b68e9acc8b0155b75593f7805c7a1b31cdb8ffbabe38c0494b1f42e8ca0b4c48f4c7156580a624585e699bee9e673bbc9a80250209203044d5a1be489a69da697b29423555972ec4d4c853ac95526ea7c498941ec959d1fe1690e59405519253c9ad80c6e242bdd395acec5b59f512cb4f604e27ebd1ea552dbc8156705ca260b88c659d1421c7a9e510691e906263230d3ca393d6c7dbbc235e711c89c0054ad6ceb83bf101daa1f5626382357dee24de00c076237badd684d6e2418ab6bbc926b81ebde5d659d323cc6b9eae28d53a7dd9e5d9b729edd2cc12865686ba67c549ded8f34912eff6138807801b6e75954230f607143ad18a99e260518b152d0a975432bf2a5afaa239505d2eb425aeedec34ee2f3099021540dafdc0ce00286b49debd81b98126a4818038075876995de057ba3775dd8d16e27d8802a5221237cb6059802472552bf16292ed667560c9b0eede22b742c0158af86546396fb14f910191d234c63cd3ab94ebd302176eae34337ae8ea9c616f1fe00cba75b1592bacacf3df5de00939c1eb8f02bc552c6989c266024cb382c17cc3e34c5d6a4adc106c04c62028f62a6ed3736363aa98b3369e18bf869dfb3f205272116ba3e8a053e2ef5fb44823a517a0136a85a6564777260d0deb2b595c9b801e79806719ad06d755a93dbf4c1dc4ffbc9ab56e59f18e50b4674ddd2429eadcf5ae305d7432db38f78616f21d42d222b8a9da54c2cdaa9a38219bbe72de538bd10967f2350d819a6341680d0bd60a1d82c16bf21e6ec170d44aa1d28cadfbcfe622c52d9c802657d792797c83667eb593c167df358f84376a63d79520b77128c5aeede96fd350bc3376b67529b40dc234393d62e7c7fbedc5611ed20812f9a147044ee0a50d452ecd77514ef0fc569ad425996b84b75edd78b7e808df8f24df3599310a52fd9554446948a15b2b8ad4706263c47f82adefee7e52e8515cf127163f1b7b04772fd4c6018f5998d65988aa6f47dde46aaac724b25f8991f4c7fe0328598e5cded7f26596a03f47e0cc7d16b84f6de0503616cfa0dfb024ab0b1f6b2fd568e2093a43b2f343b5544f6467076e1c077cd315a6192dc07d4fe5fc27c48bdb61d5933060fe5ffc012c290ba38fbafe7f13c01a8352d37bb4c1f86237fed24e2b6b7608627d0e7120c1365dc61ca8d0d840f1bfba8f6ce841d607e14e1f3e79ec979ce83fa73c4d6a230ee04750c4a5843abce09882a0a3c26a4cd7604cc58c9343ec2ecf393bc2b13f562bb815ed32122b290f4e02670ca553686780d13c6b2c8a6e7b64ae19ccce729de42c163d66654472e9d3133fdec6ec830212950b9862f91371ecafc4ac28022dba55ccfcf2c9b0dc3f12ab89e7a18fc449c01a323954c92b0c67e299ca3efcf16baad69198b8ce51736b86f16c1496cdb2f0c7255e2cf9d4561b9a8412382386e794e83aa9ced6bf9918405bcd5fa81c79bf6462ab2c049b26844cb8dd7d51af18a6ae35ba3ece37b81344686380e7618c45fbe6f863d6f0aa79a091ee57f1f65b283be59bae773e8276fbab7f8bacddc3d130e2ece3498de9cd3d0e7ba46c024bb770ac429597c5dd478f3b43b4d5e4cb094d2d92c2ae84591004604d52728b0380e42eaf03c27f70156d4fc24c9f7d4a893e6404cffaa8ed345297ca96cffbedd9d1a4abb9d64e398ddb726d483d0a9fc8efd67e43b349912803cb26e4be577f9265be8939aa4a15491a279573e1d5887db643cb7c1df194787405e3cbaebb470faad52a1f4d25b021fadfb63dd038a5a697a3fdd35e44c9a2a3b19e51c2b330de1a5f191656e6bcc07f9bcc3e9592155acf7c599956ae011028b2fd3b12eec27c3d07a5d3bc305a1e3988fd419bdb2823919ba6e595804bfd03ed9c3a364f5f4574c031fd7559f0931a28b8dc378feb2a5b231ef1bd1807622ac66e2bb60252fcd77b51843896928939b3b310a69a2cd9c35f8f771a64741ec344933c12c18c0e70198fc1d6ee62e8f8081bbb31988ef6141904e9316a5c5b502927acb07f5e7b90735403e4daf9317f96c028cb0bc31987e5bad29126246f770c2dd17b7fd5b0fb9495c301d7003a6c8f71a839d0dac662d2b33131f0ff1c00bc7c3569bbc6d0b8e3a10d2a520cad7923b159ebc3025c2e052c6943d2d5e86289837fd56f7c2cb98d2e2cfd4e6100885579e539fedcb26fc03f15a11c8f0c1aa56073967d797325412b1e5d44dc4beaef349ea783bae6d30ab4047f6ee5295c1c848ff5f23494e84cd77691a6dbc42bef5c607ea5d0124659e416269b1ef3276ddccda2b18f27cc13e4395b6d916defd9f0c118bf3005a640e37b3317adac28533e5219f65a1813a47ad16fb5f671c7e4a8e93920dd213431f822142e7c8da1a140502ada787247753b900264b23ff13ffe1dbc73bc5db1d7d2354d7e6f1759bd26357a551df402244babe2d0b2d79a0d81e3937470c359d5648ee051f7d14540a95f0ef8a5f3fecb43a0b5e062c0329fe701c67eba204e1b49fa434fc31141a3b2b4ae70b5d53afbcfb53a7dfc26d43f33b769fb23c3eba260241a4a5983edd0b03e6cf73815839e94ac8fbad42e690cd0ddd2c25adeec41fe4a64500fac5c7bfc500e68c8e916bd29546e9156bef945b27c053bb38307e4d6efd12e8b6d73dbd291938e7f390ac822b4d23ae07ca4ef549c73261304186bb76074e97f31f7f96be53a2df34610bbadefdc64a1bd439f6cfee93f7a483b3bd71773dff3ec3de5eee0fdc17aa7a79f503373af453c4d6a928984d842685fdd946d3558b8c62125468fca8d7179086b2545ed83bc14ce5bfe94e516dd208d62055b1b0c89677e428af9cfdd270a3164e870ca7a542939f74a01080ecedca38f1fdad0289a74ab927c8939093cf2f89f71b869c39c465f343ff5e2c758b9070afebb8f68ddc52249f72afbe59aedb697336daf67475cfc1dff03e4ecce8fe4c7ead62baa815af6199c9fd967dbbfdf1b4193f1af34b9e08e7498b2b091ebb0f18d7f1db1e35903cf1c03c575139b88955ade634c86b990fbb626a9004c6d7f0e88876183276095a3063a3738b67592b5e135d5c29285b7e410613fb26e1fe3709dc8205e1dd593d66f7e1447c2760684501622a11fe52b490e77105e11d5cd5d4adcdb1e274541ecb367ac760e5a4e2f88b9b0ba91b1b3ca4ea7d9fc056c002d9c62d9695a201f88bf2934ef6d955f79b241d39e88d562d66c4f45ed6cee57e4d6671c6096f60e96e3d0c8c9bf5bf8f25066a714af8499b8fd6d1f2a29ff24c1460e1d44ad166b8e9d56b7bf6b712420b2605e2f45800b38475ed782a6ce793dda596e623f2c9fae49dc40b990363098487f41dbb11815501a61daa4319ce1f44e3537387f076aa19f8d9aaf5f0eca564202d3cf05c399b4b78ddcd1adf2d7344b7b732434246ac2d90501d4132eb2d6bec72a5d3d71216d2e06277e0fd3259848cf22af82497814ab276ddfbe40880fb22e741b5a981427b4aad2362968f63e0ffe4f6007a9891d2aa4727715108f36b5b56aab43bc62365d038b6e8839804796066191813a9da6518a6180c4369db2290cf71d1356f50b3483f995f369c06d74e8e37a2df95e39d9bed46ae1fd0bacd4f8d1832824a409e9857e0b2186919a5bb9c9375ab7fcf92bc2cb96ad6c67719e0a04cc71d76d37e84fa06b88828dd6fc1570c3b850928312225ead8396cb09642875c29419098d29446bb78490ff88eec65d822760689f91b236995352922d776f0fc82944ffe99a5f172a09f2190c5cdacde8bf8ef23d744510086feb215826df91e4ed236c28bd7e5c915903c2257f040050f7b71daaf915ad31cb085d898da6faeebaa7423655eea24b0fd11bf742f50f9e17337d209430b600316c4b19e309a6c9ebc2b9771a04f6abac613ff9f4ad961a92cd1b1d349ec2ddac011e79243aa067ce9d7d4cab1799b627a47c2e3a43e9c7bc49f78c08ce0bd573fcbe7ffde40133c1612c2efea8c6ca34697f71318f4ea3148440b5c24b9bb67a84ad04b73d74a6706729e6231ffcf3f377802bd9a4d649f9cfb3f1c692c7cf455422b48d29be39e18b9121c77e7d57a401858eae26efd3362055350d6bd27363bac8128aa473b33f55f39f395b9a463ae1f6c129763f207318c048b69a1d2114fbe660453c72722871ae0e11a2a59f89be4f170dd2601f793f28bdbbc709641d2adacf40d7ea366ced6e6661891c36e7d00259182044698e0b970b39c80d027c4ac092f79401cb2d771210e25b8670eddd77bf9f3be3de7030ba5d81a0cf7a0153ae61d83c0889eb5782d5f1efcb37d5336d360c3cd649956646bac1786dad06b6a154b0153f7a26ff5a77fdc245f4c40392bd1a7112c964bd50f9b4d186fd37bb232a961eb59caf6628ba1698b35f7067383357159420daabe1b9cb52d1a27aeb3006e7854b3dabd670b1fc1b033cb5390261c34a68d72054b4b2c65dd4e483161484554f4f11be24ffbc375bbf4c6a23635b7dec66c5fa825e38d1febae7b052f453317b5f7943ef750b6f3e5287ea6767acbb19eca4ca786c3274197654ff866ca1374e9a473dd0be52b4d0e29bf6f6f9e7cd9796f4df412772083bad123ebfd1b94e8dc95ef53bcf8e27d4f61c5a3c6b1ea90f01ea397fe4d0977ae3fcc5b3dda68c89c67e6851c8da9c20ec1f570de78176c749baeca96f1b8f3367a91a2d079915723cba90086186adc84061ee82dff96206455bcdf85750f92b57567dbfe8b6395b982ce060358f00c06acd047083b9269bab027558e56c8d84fb112543eaab4acdfcab04a5f9dff95f3d0e608f1c08c864128a70d9d7f51c47fdc3fdc8e6442cf873be2ca780229519b0adab00ad2453ed8bb7bf4a3b6b0b452eda4380352b1282b074e50dba0559389059922a193427d09764b411fbe640c40dd924b0f735120f4e0f436aedb1d7f87140dae03a3bea911a3163bb3ead2a240996e26beec70a3cdd657e9bbf86123dfe4a8903b9f92c493047206b6f50a2a67de60452936705e1d4e0bcb1f3e25ae51b3b1668264d5030e80725e4f4150601614f60c7aa8109c85a0671f85e4726c527018703142e850a1f95802ccad8b7ec6c2841be939b192972f2cfb59abd34d8c4cf3052da8299338a7cdb0e252451ac3253db7ded62e07de9fb8154c715d592a0fdfc138ac930f5148f345da0dba3c5f64788a8a2f16fd1c7751d1df4bd15ecc4e339d66b3c19c93424fc36b38a878f1f078469ce162a641159b1aedb3d26a11ff98dd25c33486bbf3f557aa6a0ae339f045776dc028a3e62c82ac1c6ddd4899b11e88e3f3e8fa19a466e817a44fffc153a22b29757873703689a3aca15b98e6de55b5f7d5586e780cb143e64a1d84660be579d8249b1167bba674f52d99ee7a85b8f1664fc8a86a66b2cb530206a8579d5f397818dfd713cf100ce3b8aa6d41336f2fb9b05ae96962e3e2f7255da957e1f36bb4b65b1cb3f5f2c73c61f9daa36ebcb8e007959e14a413304284aca5d384ef7073f562b516aec2281a44f78b4bf67012be3b1b3ae6bf5b80ed24fa2818c9dd08636abc2b39a521f48fba442814a247f5d7e6016d289ddaf58562035f057c97840e532136487ac98ac51c633862cd3dc82b64081e2f6325380cb0678c0c29c1227ce27c59c722d7a9f0edf0411369acef7102b47688189a4c2dee33356577083b1d6d8ff4c667f8b8d91bac806123b49535984afb4bbd5f4f50a16258b9cbdcee7eb35446b99babce9ef2b323c4e5b6c76a7adb70000061019212e373f49"))
        # Verification test from test group 7 test id 94 (mu, successful)
        verify_test_mu('mldsa44', unhex('4d792a1d9105d9af19d83d2f4e5b67c68e245d1a81289b9212b3a3b63cd8d7c9be3b2731243ac447657ebb41b8f3ddc79889b8b03dc7d3e6b53df4203ed6ea031fbe187078dff7baa14a3ea4d82e5252f5b5dd13707b2bc3aea4da62c7b1d551cbc6e22645c37497b24ae559260317e4b181e24361e2a2d3cfa3d5892d6be46e01a8491ca048d26ae5e3a02e36c90bd01afa7a6721778539d9e0185d310a8c03b57c45d6f3b4cdd05791640f1debcfdf34feafdafa53b24a8a2b894cdb72575e8dccb3a48f196fa3f64a1d033e65f20e113100282bc7e224b688317a6cd26fbc3b3c9a6a6bd6bdd2c4d132ec82c606e058e4fb8f5c26b39ef7324e2ef71904c13d3442332d3f826bda0a8a47a3b9c272381d90a6350222b701395b0d02f486d00a42cff7cd765888f3fc9598646908e1f3f4b5be0da0f2442c729b1b1871e5ccd5e4a09e70f389f094449815407e7d388f805d9ec8af3a62762993d01c6ab312259816c50b9cb8cf4d0ebe3f13d59094dbfb6f28f3c0ca8991519ceb9a54f2182cfc41c1bed05a22b9a7a5f96d5f2f3edf716c6f975f2e4afb68d1356b600546a4a06314b7e73a1652354be1c88a468ab36dc271485414951d76dd24299703de226f965677d0ed32101e4e1d758c291e37fbfcb21fa2064bb48291bcf0a2d0230d5800ead2bc1281b70003e06bc23d7ed36c67176be1cb05294e204622e20ff6efa77845bc890859079618c2ababc54a6bca4f5f14e3430b97360f562bce8cfe75f75fdff116051e431531d478f6320dda1e89338504b384dab53b1b86fbdf12c7676ee78a5d5e8148c1de80072580449e856d75b910bf032ef99b7517328d4183cc4ea793c4a7c6501cacb93e86825191f7b1fbfe5717e1a828de6af3468053a0d0f84c8820cda5158b6bb57622b9fddd0f7c6470113695b760078dae4542deb9ea43f3c6d93c7645c8b32e5e11cc9c946ef0b7ff63fcc194a8ded64f768c7d9842ce6e275d87e5c35d4df23abbd8a76e5f54c0364fb809cea0d87aaba7a89fc67fec32277c676f1aae2d02700adc238a69c1a965babb7a9470b1a2a8e9f33a91ab7f63fa7311805b347478a24f85e2ddd239590a0e1fedb3843be49cb1ca4c88ad400ef3f30f1fb3f7e29f65006d68769fff71227334705c07b5e70d72c1a643675a09c949f5ed59f6baefae1c8b2911f7767eb4d462d6905f6c68b79fb0956ca20fad851eb7ea80f75a1b02b28023a36ba8497eed941ee6d8832db05b7718849a8857d2576d147afa88c3557dfaea118d4ff9af7257859f78d5168e10ada772bab108734e526a773f367f5a1a74d6337a21d353ebb3d700601d8288527baa27627b9e4c9f522a0a9acc0b8f9654fdc09d7732a627cd62a428d03c0a7e0cd54eda6fa3eaec09745a703b634f47998297e1f95915214b640aca99c2384bc985ba84e8dfdf81f05514ce40b15038f126da459b4f5110f1bd871f280cd6b8e4bd7821da8d44a430677771c7196d6f20dff61c5d0b9b6b866af86f44cbf34e043d84c5ff7d8808545bebc820a596adb5856d040482e68e4cb8806b65a2265b4112fc58f3b94daa6122c59daa723573ffc5e8b7c7009e7394564d86c9899625d76139836da335ce0036bed8d2d96aa59ecf328d6b3aed7272e36d7b79117662de43dda2e5b80b6da20fd2053733ae365d4019676f077fd86e5965a0bd62d8054a18b438ca067cf87c3695719314dc0f6fab0212d321ab26ec58fd05de41492ec6920a0bc563b11ee908e6fb3b7c3da3c899cd2aee71d6f4e76644b1a9d882c237de17d32867f09ce983aceea56d5feb64434a5d1cf0febd090e04e3c6e88793ea96'), unhex('be68e1e0948bc8a58ae8c556db4c4d3a141dde7da7a5c6c1a8eb33b50a459862d56a54c68b5d9c91abaf90f480e3aa8b029584962913f7132e6d3d311c74541a'), unhex('14630461e8bbff2ffc5ed8c9ac21387e1785ddc43ccbea3a309b510d3286af62ab30dcc1d3c30f49bc5f0be3aaf56d25835300668b4000506c57d11aaf3ca6fc7ae5df2f8e0224dcfd498d3f92d3bb877126319e85d8be6c4bce57e1c14245b3bd78d613e260be1456a222f5a9c592583d739527489d60dbf687c93be2acae6a97db22a01a14fe5d193f9df655b7a53e301d7aa546be34610fd7d49b861b54ee0863ab68aca5f6d9161e291154591994550cc1425be093758cb7da506d55a2237515323f721f55513edcbfff73026618b0bf29831d69aa5659a2190044702287a2b36944f6b7ae290c6b7efe40115e8f2ed3e62a411fb83e01a04f409bf969701a2cdcf67526e2d241c6b0a19135a3189983e37e9ffc0ccef67e5d177a01c13f1c69946b019c4928c0c6272025248d0323ea1a5614e8b6499f426f636e39d7d5b0ff346d2256d764c6debebb7da10f8c800092ee3238b911da6567a2a0e1b4e5de43222996ba5e92ca1c71cecac5b3676691562d1d8d12247bd5cb10b3c5b62bf08eee118752f19d696a31452a2a473941ffb7e912002e79ad316540df4d31f32d410475c6e5b6c01885b9390ebfca8dda9a0e49624f09805763000a020a92b9fde44f9e5c63f96971e08660f6ed2538fb1f32ea550d0222eba76e88060e84f0487046d16fead3e08f8e2e763524a8624ebc32cf7218daa4b06f7ff94691c56e02a351207aa084153536dab5be28c63be2e47933f5087f378d33c68b592dfbfcf6b891e89989bed5b0dd449169fd4babca269693c0ca7d4c599230204ba2e73d8e000f71bd2ea0a6574cedcd56bf91f4423407a01b57b312eb2840c3f99826bf93ec4d803de6877f53881d705f0d0d941e62ad50730f13acd14f97bfa1d98a230a5c160b247d96e12dd7f67ff1b0db0fe50a20b20408ce7f98dcd8894ae9982f4fc94dec9ed247ce2da6053fc235a2912d39e3c307b53d01ef29f0694f724efacfa2285c5681feb3dfd06d13fcc7a764338f5328466652f320cccdb8de068227ddb67a50bb2296dc3be28b0ea9aefddda98916173137f6f5d49ff8103056ef0294297c42545876e539108a26e90a495665e2686bb1a4312ce4dbde91ce5ae68f7cdf089bd333a6b426cd671d1e6c1c4f2bf28b745eed906642daae3134d9d6ac30c3b40d52173d16c0b8e877170e84396affa0bf7d43ccb10564ced4e838924a041e4a84289bce1d98ef591eabf2387986df57b465d37af64f9756da1edfcd10087d637b2bec70319cc08df064c925c1323c9177c02ed77797a174ac09ed0d6842ef4566f4677508897cc4655b056846d7d14fd3a84f23cf6b595c228cf8b8e57a57c981df4b3145f87c909e2aae897a36b63a2045bb21929b8566f02123aaa75a1740618e35cbbe80b7b6adc3969c2acda14169c15484a51e2640ee43e93c28487b092bca666de58dbd4c008d7e03d01bebb0969f84b2088e49d3fefc3de7be126c878d11da4dfdfd2c6e87b8fcf294330f1b4de504c80d5e87fabec21f50a0b0a62953c67537efb121cbc109f3bfb5cf32b9a9e025b9286dd734c3ebf8d84d4bdad55a2ae28db02d5348a816867e6bc5a1f975ae067085bb2954aee643f38f873ef08a1e1245d624f25e117aa6c145115f9240e2afbca25cefff2bb8ef398a308534c6f031ab1f8f3ec7e4d476929f0f7edb35e390d0578ce7d46d1bde8e4fd74170a8f118a6cfcdf3c0fc345a5ce61cdd4b904bc7770bf79eb6b40589a2079d566cd65ea92a60e53bd59e86a805009fbc4217ee0e29214fc8fb94539e344429aaffdb610c2b4797e1a05c3f572d816036970c3299b8859fa78709523e53ca00384b09738e276309f43ac2d87b92d810cefc066ec4005bafa64d47571c5eae23c33f47e760b837c99a7b725a28d4ac3e434884959a8a10898ac7952da34937a76b70e47905c66b1045557119db9dfd183422fd56135f075f3298cb02e0b4c86cbfa187ca95475b30ed861a97ea3d3ffd9902ba681f6a5f11b3b6768c8026296763e607c53f40b91749443a08f8acfddc4d4f232a4ce0d3bfd41467d80b7441ebe84b2066e4a81dc3200dd0b83ad1999ac9f9214997a0364a59792dff9eeb28bd7b9baea651e99d888d72f2d09e1529b341430d89d6303ce9779e806f15316dfb070635d8873b24b8d0631c168d8e9f35e74254e0273506225f2084181c63f79b452fb4c0a03778bba42cea5a6e3d9a91929848023f5055ec03d63ef986a411dc2e71f7ff8d1b8e9910de5c631eff922c90c1408ea47306985869e206a7077cd3a048a165a5204e991a2e001e7920d5d0cd1c02caa7d827d4b67b8d8381c6e4065307d209d4c504a0293762bc2156bf42cc18363bc7a93a4843ef827f3fe4f99fedb11c02b3e810e79ea3d4e8ef9f9b73d4faf21f93e6c1cc02808180bae009a01846c62fd718c5238815931a0d88bb092cf748e72772d82544292854a402f8bf970b5662a510dc568d7fc470d5d2294eedd412d5a21d634aa9c0f403a903ac479e9cc98d6d20bbac721fa4688048988c974039ff35b417b9bcd3863686cf0fb63a164df9d6fdaa21327f658b20a946983ebaaa8e0615ac65b29d0aadec81049b4a31a55911bab14e0bff5ce645023810894e3fa9f097a5997c94ef92542d355fee3cb38c2c9f5d42b363673609d40bcb7037f7417dba50755682f6c1498ab7cf2f3cf99769c743d5dcd4e02315bf13a62ee0a389d9fc30d99483eace51848dda638ebefd628d7ff96e3b804fdae82e2b5bfd351ae7de41e4d2c862a8715bffca00bf13282774a6b403180a72cc2db5380726cd3e2b34ca175d2aec075f3b835b364fcc2f940a15492e6334c3789626163d0577db554343471ad2a23571e2a34486d02549ca9a7266d87764563458e10fcdfefb1e4cb52c977de9506d0c482bf9ec271b68c5885e91b60e79a312fd7300971b6ddc254eae11bf8f44aff7c3b7dad835b33983fa7b5e5550e3c906a5fa84a04a0dfd10f3763e6ea7e1731b158b0c21179444bf77265dd7efd4424df55c15ea6e6f19d68641e84a8412c0f3a21fca815f438b6bc92b79d958557eaa01f7c8cb2e7ebc94d0c86cdd684685aa463d7986547098ac2090ab9c11a4df05fbb7098ce47a4adb505fccf04d6c79fd55e61fb89434c804fb1612253be7e606cfed43307bd561633dd2005fb8efb18235802c0a38c73c75e86aafb3522b74aeb72e41394a8638680a1b0bf4d1020d9c79316babfe3ac7a50b67b610ee72a33d6feafcb79371a9c1a755956a4166048ad64b030a153a456069727b8bb2f0f4010c1a273f6b6f7a8cb8dbf2021f22446088929fa7abb8c0eeeff3f901030a3d424f5d83a5c8e2eaecf6f8f900000000000000000000000000000000000000000000000d192939'), True)
        # Verification test from test group 9 test id 122 (mu, successful)
        verify_test_mu('mldsa65', unhex('a05ccd5e6cf24f943637c78c45fffcc69d567945a15b0b383565f4a2ea746989d93c0b14cc8bb6632699f3c7d679295d23982fe21dba41556bbe58921f8f5b2b056cafc4145ce98939a08b40b7f78bf59c151cfead169f534af97a27acebd101593eeda6a19de480f566ee911c01d935496014832d4b89bfaf1395f052e4f92cf0bb648c2dd70dbeb88c0099f5335dd84c7b17681290fc5d9127366122ef5581377fe499976cffdf70c2bb7356cddc412507376e1479be466197bdd9f60159e28bc02fd07a7271a49c1a0e096108f57edf091ba070ef319bd1f9ea2c18bf76e360f6cd9ab7bea19c2ff72f913cc953c4df9ab0fa8e59124e8c830f9ea4ae5e8d17537011623d2e222c5748ead24d7186fa9e6ddd07d64ae2bad7b083e59b3061b0bde16d5a471e797eb7afae911dae7d619bd42f6e513882ff7c322fa1c71715ff5119f7f5f5c641bda020e3f071f38192b4c8b0d89e32f2d622f60618728a4ee92da4a7a31f4bd6962a02deba1707e91d8af8aeecb3cf87ad224d390456f5cf910b758b551fb8d234e72d5f0e4e17b73e4184cf762b61c5db85ecfa001e9b66e557827578039426ee5699606052772683e940de32a658d1042877b80f391611c779a3507f1aa9c5ddb3a7c75a851964502b10fe425e2a271944173477a6ceedbe451806142098c7215659f01c07c1c791d82f437682af1886213e716bd9869f289fe74200192e5e6e4b6fab65946ab550eaf90f1467e996868725cae3d8ad4dd224b8f475271b951e8dd609dac0d3f7d80077a9f893a530e7f61b081266b1eeb378eccff98d844680cdfd2fb41ffc52630399cbb642d983472f4de9b0cbe95864dd3dd5f6a507ad50a942fbb5aca2ad5377ca4ea2b5d7eaf08c65834b46bc1ad4a5ddf03614c83fc18183a8b381b43784b3bbc3875a102873d7e293f30bb424d64270bca62af8d0549422cc6f24773ca441843194ba6d6d1705afe0e9b3be565784228bd338f03f7005bd3e91a70c5f15a2d7fdf73c2fceb2195680553d06a59d8192d98854e28f9112d4c36cdea14d9df616ad87af15f232e6b65f9f6ecdbbecdc858dbfa729bb1777d23cbdbbf846df3bb1f3ac57e47bd0957c21431be04c51ccf96286e9b5d09f6e3d7b924f01c96534ccfab46f7789ef8e2cabb2581d239554addac0c02151a407b4688e879439122ead733fd345e9d0eb5996a6adb8064852daaa82e9ae84cddb595d0a61f54ed013bd34c71bf433387b0a6e74bd4295414597cdbb042f4a15fbbdbee9a5a8bca2a61bd4d9c57536dac68ca0136be2bda92935b979b87f47d5cd638157a3ed88805949bfd0386a6eae11415613fa61a500d76a2ade4d3192aa1469694b557ca39c5ce65f66ca33e08046c858991b32609c9e103cbf5c275d95514fd377fa9d6f527670abec9e149cf1bd2ed2a8979f471d8ac9dde39ef493f9554e3f2586bae5667400b2a1dc9c79eda829ef447008b077e6985128e2e9dcfd893d12171b7ef98dc39df80605be85315155a226c9f185b42eb12ee0e919dd53670adf874ab1736550ff08da609d847474cd297e79dd8c4a7c3ad43d1a6325097ffd41b691c992230f13015dca52acb072f9b3bcfb95d1ef48b0b8550f5a7a642e0382ad7b2514c4d35aed59747f10f62ee8723e381c8924f81fadb7131780a04fd3242211b7ff283e68efa101e2ff0099eb078db69df19931545becf26bad78225a62aab11c70d2b2f16250351e026b91da299f3e70bcc0807e1c770d2aff342a6b91e2af1d91acd799ff457593a75ee8fcfdc888494275a393bc1ac15ab4e71921f89bdea4417064227a9903ed5295350aac2e538c0ed951c60c855996cbfb5dfcc705dd09b02d512eca24c5383ff61be6240b1018d6fc9b5e6e85e4cb96c44fb235e9dfe2478dd6c1edb90cbda190bd57ee583a57b444581bb24ffcb94eb5017857461841bc3c191418fc8f1b7e0d5b907c6e462e218468840d4fe908ad5cdd48d810056043bde4e1ba9fe77580f91d2795b17c70e04db23364688876d2d4ce542d5c9f4a8e0d348d15dc61624748d65de6a2f27d4cf324a152a5f75a7eedec610c1b0bcce0a93f4d1704eb2b28b5448b3599d04a37eb09864ed1a17e29dc5f0f0dd1d2566bd438751432c0d15ab40ce3640f5f4314bb3b0d34f964821fe3c37c5aa453424c4c15e53d2ecada063247507453688e5acfece70b16576d2b3cb97cff6bfee3ce8c87aca54001a3923596318ce7222c2a9e8e312292052400b9f66639d8516357abe6b4ff1fe6f43a416366bf95e676ef922802cec6a0337d63e11bd1629501962979fa432657de601985f0b1e1b32fd7d462afc09cb8cb9307cfa50a8ee7959221aba5e189d2d35564a86830ac97bc73e18b980fdcc742824745cf9b728a34aa0934be90958e0be2e1836745d9d13caf92afb2f2c8025cccb5eb77022abfb1a8c9340391d8c534b31af6dfbe773ed0efc64376792182af3d59ee67306e5ae18cdd4030e7ae0f10606238a2c79a2591562eb1ce533f613ce7af5d0cac9413d64f70f973a0abef30cc3213d7ebaa38aec21949bd4fe5c555034c881268e089e6b3ff05af2d7209b09ac348be422fcf702e725f21bcb75b96d63338d3ad5b69b042bd294f456066eb9cf01eb0c6c8dadf352808e15fe97c7a973f7ae7823045c571fc0be7a0865ffcc92d1ac26bf46ecba934a57e72918415b83ebe9d9a5bd58bbd3d45797bb4d806110dbfce05ad8eaade'), unhex('da6563254a3c763bcbee50fbbd7a1f9b8cf54d858363428ae83bc9c4b67a544cf1183ceac740168c533af66a820ae3bf7839d03427b22f16502b6660c9c975c2'), unhex('75bc13aeb0e34f8ffae0ebc98854b94845f1349642620c716e5e971f1dcdc4e63d4ef07b1d116b1c434a32448fc215bcbe5d4913a4aa29fc9fd288dd68f1411dfb2b2b2e40f2e45d72a463155e7cd839f820002309522aef7c99c9255dbbf84ffdb73c1eb5c03acd3368c914d3c6f8d0f035a73bb00deb1bc12996d354f870b3a0185510a0e9d453bb118f55b8dc5adfab2106dec6503a4f393d231773665cb2f122f39f4678b84d4f3741752ed0023433b9f6158af8db536c3ff10cc25f588b5ca3e55bdb815ec9079ef55a1018a0c0d66ff46c836230064dc5e130bbec2cc4d928961334e2b4baa25446661dc023c296bd893622822cc3a3c164e245ad76ca6e4b14fef42354f88fe73ddc0811462dc5bb5f0bf39c54da7259ca4ee96123f6b5a76fbb7824264b9aefb8d80370c6db105620298e2172877db9d5b0c2f3849e34598e22ee57265db0e862b22cb19c2db16a7a3415aa870c7fb913c04bb329f39d380d1932ca4707aee2f5f15973ea139d8400baac1e6fe85582f89c5eb820297f6af9a26582e43677533d30af4306c6dfd65241bd3cc976ba0e22b9fbb1b83c5eb7adba719798ec51aafb12a0418d63c286d4d5a776fece3b293db9792457d46072efc0f108dd365dcaf339be5bd7fd095ae3de13d7eb92fdce6397625215c48a0b8a1f1e4fe8c8aaf46056efcf323e944a9cf2abfc8155852a41f38d8580f3ef59f80cd2746591cb862fa48b34a10cfee6a5f09f9724f8b05672e3e7b386d8c43215ef043640b8584881f36fbfc69db2dd79b4a7b5f1efdfa5d30dee3685223330c06c9b1edffbdc1b63d4eac9db1b863bf1dd1a6afc7336223b1d18fd4e5a20b8449505ac0bc8262b8c62938f9b0587e24fdf77df2c6e97fb8f91ea11abcf1d63f49c9e4fde559442b8137f3e4e6c9a369fb625d952bc5d4add864d22717d5debbcc199d64ab085bc8e88ba1151965d73355cefe38a69e325ba607a32f5f421b2d60948dc56e8232f65b72328ed4b36b658ca338cf3a558400715f9b1868ced553b0553d2232a4b4562af525ac9e3858d59b990461e869caffb83003a62271a4224414b11f571e77084b739c5b33f7030fbda065be26d41c56d253ba3316b46464ed2a5108bd47629fc068a88cb0b1845795f53415b718d554ca8b99a5673cfa0fc8fd3de94bf7d6f279f14cd285511ca8ad40035c5cd4c581e123c99c9c15c228f04379f64166937a4d0c9cb184c3f76fc00f6d997a956df73c50bfc1219a16988ceb80bebdaeb27822d6a71a33f8e8bcbbfa33a8bc25745b1bfdfd179b2bb9c1c2e5c923810c795a3fcbcdddb2b9f485e89b1d9db52f8fff37fc368aea2883db7772e730e1bd078d080ebf274848fec3676a8d78f86e714a225ad12cbdc9d89cf01143ee59288e0d538694fbc6f2dd26facd688171d2482a99176dd856bd6dd4861faad2d5f9e6e42b05109ae9ba76bf44bc88f3cddbde0ae90a5e8b76e24650fdf453400b93a309b63c571833edead6c8df19f8f371ee7facbe18ce0b1fa659063f23d0fd836c9b71291ba74a522ddaa00bc39c8cae81663a77fabf1abd3cf462c9520f5688eef8b927fd399199a61b7d3199f808fe25d2c967d0e74074f01528c7fa00decb7ced62b1923600290873aa43ab85d38623e82e3ad2207ce22bdbe5cf7999a73cb547788b701a6a0d5f57e0d2b817fcab5fb8b9315dd2d33265e532991fa2bf0ac8e3b2bda56791a736f4c6399f6ba78e5ea4bfa8e3bb0fb74af080bad4a357a0b3f22243c5bc3161f1726b37881a67a3e8a3b85d4bb2bb0cf508b1e2db39a0a311cab8d0e9eaaf684f15700f98baa9aa46a09841cc5e4243b5f2a9be3e1abb9112845f7da82c3a7a9d5c4cf781c39eb5e8fc36eebbb1b893363ca5781c85af72073f01b474fce80a6d1359fe85820c0f08f63b767ad904465be30d722b5ebbf3f3d621fe795c09d902e7e7125802ea4c873007c04e066b3153f44382955b964fb6de4dcf07a8dab884f01fb0d0aa11a42243365a3f287e4950f21658b268d575e9d28a8e524ab8bcdaa5bf160df97deb1a18c4e75441e32435bd48e267e04660965c369df66dd916c2d7c9649ddba56a25c76626c7994b3e7022bc69988e0b7172bb0fe8af80613ccf15fe670cda13d1a2e08df683b9c12356759e80cbdd6b112d5ab32bf5433fbb600ce88adc585edef71e553a6b94662f040de1205449bfff7269ca12ce0a42707b0e5fcf68e1955910524bea69b4be2e69d87fadd4454cf41d9f85bb497ab76c53091009f0c350c9aa3a124f143327cbcb7936cc6a68cf50d2713e066791f195f48b43be09b2e46d696993643e6f5673bfc54d7691fadf6965ca2b9ae8295ec27c72ff24c6e75b8e3be99f5d587f61b55468febfe9e2bf4f9eaabb698768828efe414bd426da31987a2ee286f558ed99f030d518dfa8d5c5c7834da713769fc278e99daad29c9516417ee7548564d61a8b15eb21f54e3c0f85d9d549d0db6eaf115124dcfb8a010789c755a938448571bf6b5b66b17c6912eb48e7ca1fca54d208c0724454666ef68b10db76a792cac2060093f722a0b37b2f62c1ecafb466a84ab4fcf5475ecfb21d8e477c7f2574516bfa98c8b995082d4a9f37d73ebecb20db0fe37619c4fd470747c7fd66a811fd405689ccd75d2fb7ef82598162aea4d598a3c6aa828709f3edec43d3f9998f71a0f37a1a7490091f301418cb5669c6ce6ecd2565bff2195085b014bdb187946c06495aa3e5a41bffbb9b1fe6c5b0a0e522f4bc970b7f2f698ec9201fd51ecf97c31e2af49e8f89e8cd3699e4ca3d413edcdf99fe4518735995be679898f448697c25f057c1941bb92e10ef2d0360aa0ade43d705623ca257300d0b7feecf73a05772ab37f2426a371bc1bfc33db59002b45df97dac5617b8aa6b01478814cb8443db3978875018d383257cc20c925269a28679a85d06f914689ccf6571a2dff608ec636161b8a2cf6b108c805bccc41a8885390a4a433b87e7650bfe7b89866de5fa9e06c2da0906906cb599a72da590ed2cb6ba1e5a5e9b6522fa700c3f471beb8997aca4ee380299877d50243280016765973d29a62ea8dd2037f62e860ee6b75a4e73d2acf03132863c85e9ca94e93548b3c38c0984c63ef045fd6915b0a10b09a21ef33e77d410f123475d3fa6435f79a1e6ecc5e511f033773eafae0417654bc97aa9f43494848c4ac646dd473516b68d88d0b6a071bed6ed36a5907abd43de9dd41d4bc961af1ef587ca3b903dc54f5b02fbb781d3925e65bea31be544fa52b84d379089501a9f5c685f77ae6187ab9567d3f1d1cc28a6c0819c23cee140a254ac63e1c084b7775a9e5026e8e9f3f3d762572aa7377497af6c3cf637867e9bc394f6bcda8ba43e7d789d22c0f8cce42dde4688f286b579d50ddfa61e50fd853cabaa05bbd228d2459ee11a0060d00b287b34ceb321732e85c7a41b18b1d204946784c8480778940cd87311f1c8dd04ff7403762206e6e8ff48c013928ddfb34b9b20e0730f271b5ed616e14ab09fd1ed343fcc2520d2964bb925636d97d5fbc1c03fe7ca770e8c2af084d645706a84a9af7e57ce92f663763bce716b11bf937add1aab237eef57f7746a49605b5e8cb06ef9840b4b9c93eb6cf96af648af9498ab6de7118c6a2c10b60f1efb2fe2c4b153d274325b8333eec30f0fa12e27b5e4630440bdbe7b498dc69364cd28fc4efce9b42e01a89631f69a0d764e85efbd32093a5ed314f944863e091b827cd5adf658d22b215da67a75453067aee5a01e7d05f247cb3ad5407456ec558e8ea5cb9b8f5d981d05ce4722b94d0b883efacc7df67c4a9b4bc1240e6fe83f8d5a00a739bb69c8fff683a3c8545caef66e4ad3d0f9174fe4134c42cf61f52efe01bbad423652e39cc0c4a08dab5fbde036b4f3d50931c64fef928c8dc2d295c0a2c22cfa8541f3d8f170f24786cffa3ee34c2909209ba6a3d69e5a3156bcc49967fa7e28160edd7166f16250bf25efe9d5e2cc1394474a5da3e5e10988258ab9622f1d4f7c3161116e40258b9efa1db8327bd249b70772f7a8eb7e2a203826ed8a81972adb471452f56f7e3ca242420a1f14ee04947aaed9d3594f07be92a7ca87b8ff818e08a576c5ed15e99a5bba9fc1610c59dd272bcf0989ed18055ad1e2ca2ed86a2806b4a764b0850f9481934b263ed7a7a4977413ef5f5c32ae934df8169545ece030db7547a4507073b4892627d5d28b0a704ac200c1d15bb66318fd939683a119cba32bed5fa9f7569ec6226a2e2af61e563d51b87236c67967f13f36659d42dc49916dcde4f85c8a6ba4261293cb8decafeda9432ec130b55603637fe5010c77036546be83cbb9742a320762dd50727b004d7a9c6747141ac1a0aa3c0d9638043dfcc9597466b36a89b6d9fdc927f07df7370ba9a94d20c1bbc3c34674e2a13d60e1cdfcff1dd0bd84d92bc40ed4e4c802df0228992fd9fd1d47c4c25b2edea7dc4a62325dee089adcea01d30d0f67c6b02283bc17d0321b6c7651fdcf20271dac778096d05da43993e926cfebd8a41409c6933b98174d4f5b7ab62172458626c6e818dd5d91d6ef0fbfe787fe60d232d4a9ee305171c37454980eaff6a9f00000000000000000000000000000000000000000a0f12182123'), True)
        # Verification test from test group 11 test id 154 (mu, successful)
        verify_test_mu('mldsa87', unhex('eb0bca48ae470a11c0da46d803d6e1211b7dda01b10c898e2a9b50adf06c3972c3238417f45d5fd4f5d6b3f351ff1832afba26d4bc6482addfcdf7b80023a4ddb5e2c52069e839cc03f7d01cfd3d4e67db72a0ab23474f8b3be9dee557c056b525491ffcd8568ddd0b767cccb63c009d8e4a53dc378d5917cc81e15f5d21f1b4f3b220943d96fc20c106dcb73a32e7fc801078a8ba35858506b4ce0f2fa268c15c2feecb52fc31f1fe8e1556c0d2738f2f4b654f78ebdb4db58948e33d1a0bf4e80c1f9472d659f3ce89cd19b77f04ba89fca31d039f292d8e7b925c1c1a61027e04d7003c2e248e1c658735f3e0cdc64bf50cf67f7fd74227e3f031326944b05232d6853862f36b9035de88835146765c45567ecbd9e4af2febbe9ee4d6320642e95d6f94ad069966f5eee874f4239d47444a1b11089192760036be78298d9ca634f338aa20cdc4f23fd419532d5fedb6d251885d5f32784f9a1384f9d87f161702b08fc7f61108e052e72d79aec0dca51df5e5ed0a38aa7539720620e37ebd66e459f3fe8f704df05545ddb5f17d55d436cb5d0b421403276555bd743a508735842a2707a863aeb82fb5fdaf4707cc54951a87b5d1f87e25234a09ffdc1a9dd9843819e7e4dd18fe1e52302b4c9e2ec0d2e017b4fed1000413d221fb83b21eaa10de3c0f478d88504a1f22bc6a2e5c4d5ccfc16584c4f93b5136813b2041e9eee7056e2e6274cfad5f06cb3ff82445ea2f316103cf2403c9685acca5ccf103c9acc84136c1e9a69a68de9efafa44f29ef10b2581903bea2e90371fe1043cfe78c00eecb90e443399a4cd25043778a8d2f9286f1d0f45ecca4f62027faef7c95cb9e154397f9f99c43ab3feeb582b0cddbdb3567313b792ff8a5ef815c20701c243686201cc593d33929f35825cef70609327818126d2f0f3212378bf87dd74f972fd2f744a1361eb00f3e7d63a77c153bbd7dfc5b5bc69242d9bba4d4cba501b99918dfb815546e8e393ab681ddabd0756a7c0cef61a612098d04a6c4ed1a00bd13e00d4e246bd124393bfc98c59de82622f58ceb034ed111014e357341814b1d728987694683c0e28f67bbe5efb039c86631d94daa7d0c5427e1f1fbacc32db32689afd944a8d71ca8d184173adca61ed63ed89c08d75d777adb2820c08a0a63e1f9873045cfc099a9e7fd0e46644687b81e851257fc6c9e9ed5bd10533accecf2e7beef216fa4116658771a4712cba759c10f8f975beebc2e1a5cf0c57ae30a303b5056774a6e6c4f1885b49cada89445dd4dc4b8b7b71335e4272b4fcffecdd49897292a46f6cf0058ac25eb5f6f346fc30e352047d1b29f6c37a7c2e0a4250298875c2bb018f117a072723b5cbe8294ef281614ed1e0d3f53e3d8502baa92b9baf2090e90f811191e98d44a82480063e5d40f61efefb87149d89cd6e83e92cf15b53ce4c85401da53984481040a58c23a38c1b0b332074faeec80822903b0359e102b71529a30eb893f243bf9d38b17f43f432f1828dafc3203c368d3e5eed90464442d30bebc3d2631b4006bc82ebd4e7dbed9f79e099cb7cdfe5bc65b19fad0e2e92f8696ff58b427414e0bc95f4e013593c8bb430dbb472c4e7164a972d79b139d16efc21ae8fbc206405efc1c1f498e3e6f799148d8dcf8e0d78699d0dfafd38b2388c7557c7aed159ab81a8df23176e0ecfe4d75510969f6ad596732247832605b127e49718927f794fb24fc2dcc3a1821438725c86fa0bd55d48693b5222022d6bf0003ec444583efdf0016138fd00d88232b647d1aaa845ff2a1b956391d17175a47ad0fcd95fec70f6c878e53c74178a0e9d222419bce6aadf1b47bdf26b4ac9009359892b944ef2c62e9f9f068d1e9442098cbf263477e6e977c308237a86903e4892cc463b77d80eab35ac02611d5ae63d9d8286e16514d602d5b20a80f47e4ccff116d87c906235702b9c7175c6356349ad45cba466d42c1d69a5df33f7c4b85412638d45d3e559244e65ab064391692022f1f78f27ce61cf4ba3508702cc74059731783fb336d81ef15133ad39b0936f8402c411e1e187f6e22a0827ca0c591cfbfe50faa029bdf483a41d240e9868f8590dc8a9f2b75435475261d940b1983c7c0468626ea211983e79da87d2e0fc24d5f031c544c8eec89796ce81e7757934d4a45e1626ac94d0edc86923c30943d444a5a11a81131893a966b191e04c3307269feb283dc60595bdc4a2d842392fbd113021dbfa05fba840751c613e42c5b139d658c66524fc5ab4241ec7665bf7671b2afcd99be8f620d28cbfefd4535eca1ff68b2a97473cc7aecc34bfbb40caee7ce90438b80f46eeeabc5c0794b4a4274cc2f73a00ea12a98c5549acc2cfa69b4660a82d59b43061058c1cc8fed251e9e9c7250166be8ce0afd507ea814e1597a3830959c97c058bb24ad9b913b334c516b729ea334de3602c77a30b86931fc35dbda50548bf35004f46342edb202e9699b49acf19cd49251500055b77ed2ea5a017ad21b884421ce93295aed553cf0c7fd02b419c2381d984b7ce26e93a1d6367ad84e4fc4062c00fcc71f90e13ceeb26819f7ec75a2e567ba252d67b5519aff50a317a5c025a4ebc73e3717f42d7e1d0a204fc2f93d8b9e6121383c7bef74a7b544c7dea661f672c9918cb74d80ab055ad519142903805c54d2a5ad629eceae4f8397b232fa86d2f70185cd6ed49d6aba27a1f4f1ce1bf169678ae34d32a5d66640a1781b42977aa32992f4ea5c2baf7e69e2a78cc68cdf889c1bd6b6e9ca102d066f557a326b223a0f401a3a00de75dff2aa39506a8fb6a0e0a071a95b0cf418626baa4c779e9164604995645db79fa0686e436568e1776aba96a95e289787b61255d3e8b14cd7fecee4a4ceacc7614611d125b0daf7d1c6746206fc43b2d0dc2aa6bd48c65ff02cbb399c38de3b43cb4d13390186de45d7d4a43d1fa9f26ee68345f25aec8a5aff5c729811c9556187661f208b1c7369177b57352af5c1bc7af5d2cd7b32929bce599abdda8849141fd77021f2f2e8acfa45767a5cb973aafdb40b5a934fd96d8fa221fc4c3fbfb455382dec2b3e873ac5628fc06b9e2b6c824e445855626f0acad79164ed56e00b5b20cad34dbd421d21e29e69d123c3a4da64c1475a1606ffabd54ea199c871b5cbb1bbd9be1a81b83f6668f14911a3dd6e142cdde06fe30cc895bfd8aa870ddd105b60a998f598972ecfc279b03c6d530fc22afa5c76565bfc8cde57adbed638cdb4aa9445c90ed2506a4ac9196087fb0e02a1b40ae245a6029b79df7ff22c9ae5208a0cd2a292024abc64f84aaebdee8bd2d8916386f6f80eb2e6fbe368768f0b6aebd86ca797823df0503dc028a70d4e93411e08c398485c6b648f19ef5ae773eed3003fcba8d0549a706d8a78eecb5df8e0580e8cf62328ddb34f4a21344c87d09a48d2b0bc1ca2acca6f7b7c1fbebb50d52dfd0b7f26ce7baf24b06f66cf6c2a40beef84a1a3fafa3d8d96fa780f64d0bc1b37d6be4f9456a695710ef17de663cf67e74183ca569f6e9bd6e4d850c4577a556f3092f70d389c738d6b707d1e2a9acc06b31fc84c01550ab7a4eb7a8f49d9eb62093902938a24cc2b737d957dac34198d827d30e112bb4f071e0e9a5921ce58476c6'), unhex('44d73a0af6644c72f56c481a982ccc84c5f2a9950c675cfb921a2925bdbd7727bd2d490c19e0638fd825d2fe6bb3af992744a1ea83959f8ee354ea59f32598c7'), unhex('2d627e5a8e8ef2259e3bb4c55215851e4ac67751166ae6b02963813d807b0bffffa5a3a574bc5ed1cf491c7ba4cc42f8775beaae3ede7f5c1304675a9f127e75236836587d2d69be1eb6df8714beb3be981f2cb156915c2ee0456fd3567c059ce5116c7041ba501974b73496c2b7d30e469f16fec6ba40ea9854ec59687a618dd365a69651f000361218b827cc31d50bd14238e41ca60d28aad6321f79d7c7760a99633ca55f29bfcb7731f622768ab08bc27c2461a81b69021000bfb501a10f707441843d43b99dab6b4913b98fe3cfd80d0387cac952917fba7d05e73dbbfe117fb9a33ee1e7d98db090a431cffd971ae26bbd0a489c6111a8cd635984326614ebb7f5c78cd19a6ae79e6b0683a7043fea38464841d3a906ab31becc254452d11072ff7d5abc4d348965dc5f626edc2297f8e125f6fcd023a85e12a5406f05102fb69baafbf109cc00ab476d5e1ed4076821bf7c8c1fb07cdd6ecf846ef85fd606ebef9af7077297e1b22ed630fb376b6e1b223aa97304573284d28466f1917cb025dbada1dd44b251d952367a6a6ef9d2da4562998c20ef62e513736debd3ccf8796d2e3cf1616ec0b229a7e62015c328303615174822758d55ced9844fa92bd8d54cd9058a6fe6397f4145b96c150da2ab4b1000759dda09dca83fe20d8ef7f5a92436a5aa9f1a2974117e54cf1f58c7784c1c1d44eaa62945be3afeaac038e28fe1cef3fc8217dddaaa3e9bd2cce2999fd21829e5c73a220f97613911e4f8d2f336b440d9296062a7f77966313faaeb8afce1a5f62832195ef8ccbde1bb0a496654d531fdfc956dd8aaf4136dec57b43806cb6e01a605194c0f2484c24a7492c774c73c941e6b0a65836c28b5781d6b7a757c231c2749c44bf3e89427d962cb2e0983e01e41fca71761bff24cb744bec36ef2ecd24f4351a49a295cedbbd9b2ed8cc4b05ae7913df3b15d777b8dcc6075d422195a58510336c557daf3b071a07e83cb985ff62b30b2ceb5548680644d1b9b0be9a46a43c81aed7e9a42b7c417d9c410e2fc9ab49abb9ad24509b9d99712913d87f44bdd16b9c536da53c61ed7eb3a1d7c07d67bbbc1ceb9dde2f244be2b74d8e7bcd41c9443476931856b4093198ed86a9bcfe5c5e0c615ca88b0cdecc534e5e39dd15bec3b3899581f56d8a9f1cddb1045f3e1b3333e105e944b678a794302e4cde156f1327befaf7f12d063e2619c61fe23d7ceb7e774120036bbc64cde966eeaef886b5d7c4bac39b715a3dc73d26905bc7691d049df84d2504bb6faeb459fd52bf27b989b3121abb1a037ddc812b206afae3a9f1d19551c0a970e7ea906902938225f66707236f40af6ade8a004474e1bf7a29371340359eadf21c978f1fb1ce7887c7f60ffac05834b9aee037dafb277abe535db21579d2f4929634fce48bfc25b2aeda355930fffd1417fdb53071313ff2b216c7ec90c527134887e22a29455ca34d12648e12d73b0e8cf63597f5adce4cc692c62aa6d55f309d9d1c4078839ed85cdb6bd239d12b4d93e72890faaa6bb33206c1269f9bd1c5cffcb785d6bd9a3f45925ebfb157f8e3dc0952119a7477e44409b06e03b03a96e0c931b234c5e54afc4b5bf502d7e6f6782570bc8f9464f7c06845a4c1421b8010a5f78e8aff76579da0df57c0ead142820f06c56ed52bd146ff9ff197fbde85d80a365430cd3f3ed20bf6809aadc6316b050e06e0a002e5b793fa38de9fe401171efc3141096a0a4e3a1b790e9e85cdb93fcfc7c1225c3f1ded174fd944664d3c6e100641e3764c6ce3f766ea084b7efc633b975a52c38ca6ee24c7297661ddf2e6d8d9a4743eaa4ce59f7fb8ee2b2fef84cd21c7fcec884fc0a25e162bb627f0bad0cbc3c8440a56a3f5dfa64739ec5d0c5eacfa40c3cef975b7fddd60175326e0c480a3e621400e719864b6fcaff97a47c6b67a20ec264573632c521762822946823436c763322e7e2e95daf1fe6b64f8a46ae34d7060651c087aaf455e93a07f539f449440af5544d480accf5b981204edf1c123c89b7b1ba2d5d9049d644251657ad279956350b7bd1eeb6b31ef65a1080b3cf56feb9d8733428c6534d9065d068e53844f0f35bde5d85b00cadf83fa3b1ce00c4630f571694a7638c32e60004a4616d56315053efeae31732b3be65ab530ede1fe13426f8d2c96b7838564444c68d0bb5d03377a793755ba521b097145ddc8edc76c0c3c79de666fb15fe2e9b711c2593f9f96a2b22eebec7f6f3e0f50c8cfc699d5406cc57a0bc08109b547703d225f8b0922d5d09e43336be9e6eacd43e76f138da2f99145d89e8747ea15444b83bf0bcfa0052740b925734c45f4984db181eed0a1f12fc7efff7e4651ee2a3dd49cf865500cb4088fcbee65f77acd14faa63834b3a5deb853914b0fad419987e5653efef04f4210bf44b966b1517a7a595cbb5cabf2d82a5e69c98e234c782b56d5c7d0baabba1e0e4e785bf6b455bbf12e0bd120e1bb44d9624862539c0f29cdd3e415d61549521c0791cb12753b12efdc7bdc5271d511923f648fb86de0e81a46283c22e58b131bbec14b7f77d2b34e08a49d579b3e42eb1c689b96cd8a4867da7129bc6e619ea19e89d08cd2620d75e5786e43b299ed47837b22361fa295080c765bbbe8e6f172cf525d7c638c07cb50bd226008127d19d20c92431a64c59b58f7a4c24361132f807ee44f19d6d9820e317aa955bade1ac07ae5704b9962a8082451d50448411c19fbe7f540654e1c53092b1010fb822dca91c3dea3175220d9b89e95c0237d448e324562ce59d388b103833d7b233ac892cb38967e084907988ce26c641b59cfae0502ad1a17e2b696cb220fdcf53f5770cc346542e5d15d3c8a40b76fe39116c48011b7f6110c5150b7fd7a33de28d573dddbd6215d052f935bd4f2e094b8a464a72cd006b8baa6fa1b767f831ff027f410266d1bfc11d104b3daea9ba7944021a1120d18d69d9ca7501028e0f04391a374e6fd0d75cd5435c70d8c3f4aa2f1fbd5a3d0d4918001074d788d131f37c96302364d1cf27f510296104b08202aadb4d2b842d84ee8373af6bd1f3154bcd2327d6c059ffaed5dafbe1fc9d9ab0d3b018ba6794dbb65293a699802c5f12c339c9b9a567bcdd9dd9dbb69bf88ed578ffe504440d2f15040665e4f7dd9065219d9ebb1257f8e731ce2cbfeec552ce0e34914a86aac89230359215a9c9b32d5d33f89743238e8035335af39dc53046878684231fb3f447b7c842003c9877f1114da1adb1e7bb34c977e2166935984fdcde6d889c7a37f2fee9b8598c81c88e083719b0a8546d10125f75ccee53bd70b620e6f49dd611fa9cc9b5d9bdbce6bc3a7f5987007f2e377bdc250c3894fd9711e1907def8e66fbaf9ff55932cf438e946965c7d39f678d713b44685afa10a1e9a142b7fa4418e6575488729429edd4ac290a21c30cd4e71e2678873bbfb7f8ce8be84552665e713cf72ee0a6227f2b87aa3bbdd7c36e7081216543c6c1bf3947141a356af891be4faef5dbc653546b3efc5d13bffecd758279b7da89ee41f497fed62a5c3395b1d643025c0f78916591f09652985e75699f40b118d7b28e0da50f8fc1447a95760d62d41e020b6d70a2b48e3f4ade4c23e1aa358980d96a6ae968df459d339fa4d82057af0ed6d0c69c808a2ceec88a6fe77c32fb715a58cf558568b43e3809326f1ea43e9ad99e1ff9ac27229bb4f9111988f295f6e7a85ecc03fbd8f1ade62526369196841318e34f6e3a177957a111f44011987d9cd997bd7857006156a4d7c9e08717c1fa3a944d9fcd331b8fe302a6b91b39e755e946f946b9f7cea0daeaf5bfa6bbb63c654b9d19342077843f126c57ccdfb4bf1855379cbad716439ccee1b4c9c3f8bb8a9dde9a9fd839298b335a0408cde8d30ca270f80b69bd4eb554e1dd94b6e9d1c1da84da0fc5a3325487ebf4b3da356d4a31083148421d1d863aaffa2b9aa6e19807be4b30b9d7b19e9d3824797de6093bee2f46fb50e1a5610bee03d47829d1969403003e7f250f90486a4d96c5a8d83b3c7eb008c3e8f9bc6915359f592737477687ee1360aa0f1d0b1b830b9c847fb3b8a99909e7598d22cd340d43505879056d49c7e8732c3f574e233ffe33512b51f672857bc6aaafc9c4b1990e2f937f3ff21903ab95dda6c9a0bfc60119d9f6329510c44a57393faaa12297be63698abb63c19b91ad73363bd887bea7bafd6db17f3886a38f1345e90591c8b4ca12c8e091624646d1733d0f0c08aa04aafc0bd67afc6ae480fd084629ea0266c95ba4ba5f81c34c3dc4181a07f5b714d2f63cab470dd5c96d75ef8e4ede518608dd410be4f4a4c2c82a053363879c141f9e908da742b6d904bcf4b1b73ca2c5f6d9e6456e0a97b9236cf385509e66cc97531fe4ff0f8b6008029caf5dafbd6622d2be635d4d4bf9dfcdd13af3804dc2999fa2f55d6c396f7fb70ae732be998bc0492925facedfd7f286dc38f10ea7d261b8883b457964a9aa1a2ac32110cc379ce4c4f486a9926e03f65b6759baa6a247cf400f946a8e0e50c4166a88bc6ae6d73fbfe93af401370ec62dabcd4be8c94aa3a9104961d811b1d9fa9e83659a817b91b3ca0baefab64f085834d80b9401b2bb79969de2a1e873b11fd73b316961a18acb7f94ff4317ba390ba56536ac03d62d23a5dc61616aa7a87e6188f4a8c528f6e30dc2737672e1d98655b6c7a5d8671c7c4536112a3c5e23f835d1a451996a5bcb4ba02b2af0be1561e44be0741c347d91ae13201e30fe4ce094d335a3863e179ac6307d4439ae5cc1c9eb3b46bc701f3bfb023155cade15de38988edc7b3a4ddc98999526034e32c2be6c800f231c23cf1fc33eefc5b80714bd10a9b1fb0dc8863e0547c472bd6fffce9514221b77c0223758490182aa257b8f641be022927d3a029a8fc9ca912218a2f88e33c541cbdc7cc22485c1d3aec4f8381c24be456ec58ae8ee43f6d82a68eedb9c78c2b97be1778c9da123e422113ee2186ac94aabea41eac4c7812ac05e8898d77decf1c9d748cf89a3cfeab6a90369e4cff2d473bb8fd121636691ee1b9c74d8c59c5d4cb7d3457690aea632add468bcee1f71358b15bfb6c3c41007394d018369bb824eb7fdb287d35a7b1e7b515399e363b6ae782cb5501780be6e8111809037b70152ff21a9b58aafab2dade702853ca217b757d6fc18da907c0dba198f5b83f29957d5d3349b5175f38e8b7cc13a2a5e690f3a0441d6daa039108b15a828452b627a2c4ed817361a161e61f9e0323ad108572f0caf4685816cae836175b717342f934fbcc1e140c5285464fecffc14e5be163fa13d0ff23d767ed4e07484444c7549668e7f6ae0dfdd36dfa3e42606be0e398320c27b96a03d2edab928f084fc7a27abd51015dc532d6a817377da47c31fb1a4e45935ae59f9deea855db424a91e85be45abd7a3f42405ae2446b535945a8757ae693b9d62727ed7b63d7185ff32cc4814a6e802691266b7c0f00d7d84948adc28aae890429fd0d836ea9ede8fa91e72f434202b99221c145a9c4e492130f7ce7b575ff1fbe2996db1f6f34c7e816bbf9382600efae6fa7a127d8989e98cacdc84e3613436908e1aab2753888ebc6962d7e5720e750860962b643526db02ab36b0cb8dedd03d781e0138352eecf7e4bb17c4e8cb0cb1ac6f01995cd5664d8ca9a34d4c17b98908f2c08675e28e192f8b26c810a8c096658b4bd94a63d10a3fa9393dec792fb82fa92e5bfc1454031941fab39cbe9645b7a24d201dacc7f43ddf7be9eceb3ae3cf36136b0ac3b04db51b90ff9747432dea5ddf4c7cce880eb058faa55a4f788d56cc9655140e7987aadd332020acc15ccac3a297b2bab923642a7c584b5a884dc92061db029e66b7f011adf3a42d7e29cc4e671937870117c8fb9cca7a55b393e41e214726dbf56ea4b7fb3230f9d85fac4700dcdd6dbb515d6afc31311c69d11ceee2271df5eaa81c44023e0f9791500c92151162ec7f5de83ba93956428d7d67f509278efb8da3cac339a432d5a06fbd51773d0f0229b03964472f6b01a59938c5ea105099edbde5520eef6e2bd3a195d24550d5c246dc5b29c7ad9243b74214d89c8bdd08ede79b8f6f47255be990fdfbbcf53d7c7b2e9f0232c2381a416213dfa7c14a5dc439443cb3f10692a0e756be7a3f10ec566900c13ce01484e49af67077ca1f1997b6dd855eb36dc0262fd4d49cf2537bea5a61ef194920adcedf563df371a33df856e7a3434b032a356b8127884fc0799616aa27cd7e264b6b9f2cfaf7ed6bb4165d78b0b1de80eba5986acf4b9e4120dff1159514089118aa99d87fc8c903962c82a965dc48b0ad220e71b22d96afb30a271756fb9f6e5df5234cd70fbcdc38e32d8ccb74e5ef36a96b7e7f87e04f6e8ed6e2e407667c7e92b12f328fa3afd7dde5f1f7012a596f86b4edf0378cc75e6372b4cdf62c3b4f89a1b1b3c5ecf9000000000000000000000000000000000000000000050b111b23262c36'), True)
        # Verification test from test group 7 test id 96 (mu, wrong message)
        verify_test_mu('mldsa44', unhex('50d1c106574796d82adb40169ce265b287004dc29e53f32906f8078b9bfed49dba369e52c6e179e354a0cc130ad46c37be768e5aee9868952d83e0d9d6e942053f4145565e9df2f9ed30656b45fb387263f83b2ead4b62150baac0bb757c549fde78b48b0c65bec3540b6a7af7ddb06102f07b60787c7b0c8b7c405b8bc16db8565d10365f476b0528e4d14ae61d7dbdc3b0b6d546c4b892e09c018efc2a139233acfb63c1f965265be71a65fe5f2cb62979b022103897e0c3aef2d461fbcbd9a438a610f1eae0ccbd81db831128b4a1306314e5c24af1c7396dc7e1653369a3963979eca472d4c52c1633add1122fb4c7d8938423713127c75c27b12c901691e77191d8ecf489e38fd3c7ec5b7518669bec7034cbb55cebbd3024788df24296a911a398846e29cac254c4cc2a89e2b9af0df37d716d7777f9f213e17592896872474f190078e09f199d6b7c10695b35fdf8d138b5dacff43b838ef4b86385ad7a99116e6a6f3a094201368f9d069e481242b29b2527d92e0947a842841f4cc716e5f4cf66a27b2f3511e2a60876ca1cf4ba6e2d42a39930ce42b3fcc2c5444dd822b1b8f9344dd7584f5aa3130814b2053575c76bfa49d9c1fda9356333a1ce50e64ebd7d2997495d125d14a91e8cc90d90aa47b4ea85b62388172fa2118d2e75f1905add71cb731ce1f989fffe74e5d34723f6262f512257e351c100008c4a953a5c923c789dd3f228bbfcafaf27c65dd68acb148f901908793437020cb3098419fd4b81093933a5920cbd1935d06c0b4ddd3cedb05d6db4e77b6f563fa3f183864d0a68daf865b7c2071cdc4ef3c13a9bd5d79519a6b1dcfd20a29c19e96be3a5ee3e25f27d60244f2eac41bcc0979f5bb6b6fcbd560ccd47a3c927865300d2de08d246663984ccf67ddb0f8c84d955157e90fd2e100fbc7dbbe3c83306488479142f3f030995caea4b9006f63cc3a26aa45e58136892e16dffb02ffb7bacb1f18c0f7986dcb6a9bbfc90438c302cd85c280c4ed7152f1d622ff685b34a096fad6d4debb66206b327e52e29a6b39832ae2386d97e27d34ee8d235d0cd5fb394c984c4ccbfdaea9a40c816540be3033328d3656c969b894ac89714a92e485c9fcd790158822a427e28d44fcde2f03465058e6ff8b808aaccbe82597677ed3a3d7c8d8e41d03b1fca6d5e0489ad1255ca7dcf68fc7083aa466cee4a9c139d038e4e9d7179464816a684304f74279e92b9cd6fcd35f92297b2fa05f1caa41574215636d5224da4e0cbe1f82576d82aaa207f26db9bed4fd6d9e03eb6955a727df4d431200e8e38acc931298e471a53cca49d1f7e5ef8d7eb6e6e31444099636611017c4c0dfb195b2f28b68731433bc1eaf6ed9098648248c3887abdfd13788fa7a15fb60ee1b3d9b06ca0d97db6f4b4fd38698bd09a2fb309d59c8ed912aa7a5eac27f44bdc004d972bfaab2d8bd76f2613cf598aa1d41d30941eb74659e99a4ed59e9270214782eb41c4dfb489094b83f49e6f0bcaf4c7b006f1d852a7e79b9bec5996f8f5562bb72f7a5e4fa58485c9e117e8e81ca55ecf43d1ce9756a42a67e38c24af4e21a5395aba2f5f4bcdad84de17b27278431c010d824353034d967c3aefd4ea68b0887cc03bc1043f6e9037cdfde02edb83c40bc9043ee7e4a7a028c090915d83b35ae5e87d23f09c70b0f74b6c1cef689a6e6793aaed6ccf3e8f40a82c0c021d84f8bf7c61e530482fae51bf6acfe0e5960708d8f33a199fee7c69151b8bdab6022e5bb1eac470279cf94a264b17ef4939fe31544bba36eed3041f110828f997bee44bf98935e07d22dae64298bc57e9c7ed4a9e8dba565f9304'), unhex('edec82a3b0d4653a8c004a4cad25a17c4aa86fd2a99012b7599f0213f848fb107b3edcdc02bbab9256a44f00af946f5d7fefe91a6b7dd8cac8845e5b67bbdfdd'), unhex('b16134195bfd9afec314aed74ee80d2f0ff86a7f04aad7e33e882d57495d3817685e593b776d50c027496e7ce1c221694d2c9e8687c38237b8968ae12f321131e65591ed630b5ae4c06476ba3989d93cef01eaeb2517bad4e24432e7906a5eb170bf22fa61be5d650551c9c42073c81e57670cf357d9cb3158a4bd3c23bd550c7799b4aa342da4542514e5c515ccad625d50e13a54341ee6106484dec3d19da3e2baf1b39b0d5b2a3a96e027afb6b57ccd6caa2e5db40b3553b57df1172abf64069ffef75ce29bc20858c86a7b5d3ba7f672bad4aa13fdc3a8330f5a060c1a802dd22eb3936bf70e2e79b4c148df48c33a65cb6752b0290526ee4778633226b26bfbebc34fd2e617a2aefcb9c3896cb815d874d4b66dc08edfb45101bd6e2b13fefbfcd6e56eddf873a9274fd3a7982c659b4e8a9517fbc7b4bb9552bbc2dbabafaf62e1e06c12a808d3c9e3ccc1a0b3dfe8d3b244e369a78bb3f7ba28bffb84d115a0a2379bf2c52b51af09646db506d16999978bfedc831c7dfef7d5ec50c1b9905685bc3a93e9b3b0325922177f8188ce573e2475c7b93d1c7dfdea03bbf67fd5f6f77b6377abc3c3f2d2e4685cc93ba052fbd4fceec0896b306a2a638d52bc3cd3cfef47294b5629582f2ea2c0428be765120089dbe56327899aec9bb8821bc15c68a2ffb580d415bcefa310cf756c74f92c2c47a64aa882f4c83dedf01255f1eef98f49b856c9317f2ef4415d189f46182d46ec9f1b7d118ad5e1d73d3fbd087e31fc306e6ca1d6e32a76c0d175bcdc191d537babb01ee52cf997e7d99afc08483bbe7e8233c1830b0d5a66c0a2535d2077926a81ddca283b2778fdfd59e3e2ceb5c4f60ec80ac4a73e1b1f9401f56caa192c07b5ab8e0411a96ba7c77898c105f6562c606bd0f3601bc28f14f9844d8a095519934f3200afe5cfcbbdab4f6e2e0c31bd01ebed8b824e3611e6b377754b92b44f429c08b3b656f62c033e703accdf54970e7a903e389ab9d8bcfc4ae039d73e804f7569585e0d4792c732d67fe6ec95aa94799685cd0c3aa882238a3893b54731abe6cffb23296fa3c877f465653e5c8704652b41d8e1ce987e513a3759afcd66dc23e4589ef44f00925ebba72a32211015910894224215984b23beceb8f0908d96a2c7d35272c8d5534fde0511dc1054b1c6d81038208676338adf1424eaec93fcd815f2fb8f95bfeb950b5d1f2a99c7af3802e603f103483d33fc7d2f19702b01b3a6413e4049731644831b10fd6494a10a7ad07e17fc1598dc479163905d72f2de01314ce4fefef7283a969575bca46c7fea68ada3cda3bc2fc38ffc8b7a6f65a00166b355565acfcfdce7af267ccefea0b27b7ce20c8dcc78105c77edb614ff0105b4764331efa5bcb32b7ab01d3a6106b20b4ae297aade809205efb9eeda56cdae7b84219ba7a85e06df4e1bd7da34a820548d8769fe48f2e495cb7a854e0fd3737c697feb9c60aa5663bedf39f351342e37d83455fbb85d812341002839eefdac7e08df2942a657ff391b40da4581e0b81e1730e239e7731ce6fc2317d2d2cfb1774e59a5ae0af7fd5dde35551d3b6bf5edf31d0d79b666b0cadbc55bc7e94f8abdf0b7fd17aa7fc1667d45a8303b2cd76f358697a4b2a6bfcd44e0c4c5879f6b2cb49261cbf6c93bebf1ef4553b901ea357f276dc4bbfafe6f48df43cc35e4ac892b5d88e2c269e09879710fc5ec91dcbb9a30a99594730c97d12f30dc55d6e258b5ff47519847bf6086500ba9d5da2646e46418a02a462aba6df9ff430c1c690f0017dc429b8a5685a64c57351c677579e8b25096a3e04150c9c9d441752d9e1fc27a49f442cee3285bc3570f7f812f5190fbfc0e02c986a7ebf4becf5a510a463a175b90f2334bb9980f22f00f6c5e8eece9245798ac10f09c35a69bdfb83653b079c113d7799a4b7e84eaf1015dfe424d10c161d5f87b9644a70c0f27efdf34ad50d1785680414d359f52d4512c956caf0ff1786c17811621565d414ee1d52ebd5fa24d5a4d1ce8ed883a35c8906a2520c71246aae929b9570c3c98fdab9a8f1a9d6d12cbc76cc9389973d25605e90a683fadb60b82300fc325d78f3c8759ea564473af2117ab07280fa1f190ccecf7c2bec73ed5a0352bd71802185a8c38da2aaf47f2cd348b4011759d8f74ac36f683ba8bb8a566aab605420c118358fe01b10f5cd1268f7d2acc98b8c30a8c96f60412cebf49db657d988dd00806ef2dadacc8100f8f76afaf8402e0e3006376c8f902d29f0a76eb956d187f4e9a5b940da81b153853d984573b698d40fc07b6767913e5d35d17b14b3218dc0a5c7daa726ac0e5ff42f1ad8e4e7a39c01d4438e15907eb148534166aa2c76f342fe92327b1c033194d838fb6e90897859d8c098b3e441ce9a03d98913be12ba46183fbb10fa03fd3eb21604a9636e35ae8d3120ccbccfb418129ad90d8cb92b2715c001cf11e92790404ace94ff653a5659b97f7dafcf617f3f19205ae7edf01b9c7b9df7f2ea9cee59585928eebb897df649d0114122311dfe8a8891274df9a98d7cfea82afc7ca76fe8d91d54c7cf2007735ca10b46561d29acbc503d069521af8e650ca027fc4e47628310882d95fb79047d2d7e28ba9c9b4b61b7dfda2ccea09e182d5624bbced03dfb896fe90f7f24b1809e4fc7ba4a4537c33972801e87e13d0ac2d1edfbe00e230c77923e50bc0bee681a6e1ddddb6645908452f9935409f2ff9320e47c9a68da74ba0d9aef41a4a079385cf900150773079f1c8b301d02c09efbb6d1b44747513e71bceb0fe93ed8b400593554f226370d892ac536bdbff75ef1f52b91fee9d920a4102ceab1a30729544c1ecd97e533829faf9029334f7dfecadd94cdc03dbd824b3ffb080ff54ea04032c73e55cda64e8f1e10fe1520677acc672448988e222f536691829b7bd2479df56cd7695ffbb40ab3334433cb7a55375f339c9a59c5263707b595606f2b5ded0eaf7591891ac4145c53d9fb0c86fc3dc20ef481559ed8ba576728d50f487588f09425152fa801ca443a644ed61471d2ef5fa24631bd594b68dfb84f4a156eb1462d5319458e103634d05161951c3530dec69aa4644e27baaca6a0a1311826beedc551a9a7ba49fa4e7e6c5dbe43e751a8d84d3d91a7f0e06e39285fcaa25d568ee26f561403cc6cdda5a608650c2a9039d0c69673bab3be0b80a5968d57477f11ce1926c04e365192d0c84e77bdce6cab8c853440191d2a5667bc5b915f32f97a8688ba7767fb9978d94fc27238e661dbd0cc92ee6072d34383951616c86a2b9c4e3f6f70d1021316b6f788790a7abb0bacfd3d4fd02334f586667788e9799a3d91139585c5e718da2afc1d4d8e8eaf40000000000000000000000000000000000000000000f202c3b'), False)
        # Verification test from test group 9 test id 131 (mu, bogus hint)
        verify_test_mu('mldsa65', unhex('544de4dc77a7061b27fde2e4e9b3674a596eb98db2e56c8cff7566a232d7109ef018275beda38001280dfcd8649c39d503223ef01b4a85b52c6091d65834ddc5c92325e27c5af4f7fd1874416f2ead1d410d75fc52eef7a02c8630886210c0bd0ac1d33f4924739809a4c088a6446ccc43d3e5091da4b637bd421e619d6b67efa027d2f2038dee34dfc1ecd38d20104e4349324856bb7ccc5793cb0c960cd91527a0cf89ac041b6f809b7df0954f90bcd1fcbf12bafaa85060b84bc66319161d1d52603d2aadacf91b46beff5673b46c42ef86133da4fb81e0197405774c589cccf1fb036d341cd5cff56a5fab8ea2ca0cc8f69dc4ba2bb913f0c56828424603381c32ca54bac4452494339db5e8bc2553b2bdd90882dfa348141ff44ecfb477c3cf88dc5e5051a480366dd6770a4a8e31c226742893c9aadac56f0b80f0c8964939352e85917fd85796bf151e0b93f9d496db42c2797b3163078d30022d653a0b61c4a87a247fa02d9f4479427011e3e3aaf0073c7478767cd95e90a6c633f9e785c112b4e940e5fd8a77a0e71dbe84582fb81882fbfb576ae2345c5c1f1c5a9cf9f7604d7afa42ace8c5c1896a418dd4892e148f5d62f880587a8740d1ea9b239d57b19e7c52fd2a1e57806464baa5886463caaf66def593c0f7711438f1dad7dd990af81aa34b91661929431cbc22fffbe1a556938e4a8c8b9d1066c9cbd613d8ccd011637ec18cad6b5550186695a84a3803176ea07c57bf7353b8da6d180893ec1a64c66e7b6abb17e59eb74dcc39c93bbae627f155092d63140d4f12f8f08d5ce7cdad315998c0435750774d06decee854a7cc045906f44ae5ee7bc84cd5f2b8166b0c01375a82b4c5d6856216e93bcde8d43afefe13ee00697ac21fc38ff33b58618fb006850c169f8aa6f4c6efbf065d66c3fc350aba1c2e10a73aed795d7dedf5668d144c17a8780c278f0b3247482d7f6178740ceabdcef96f8dcee1704718d5aa80b983b525a5190c2af1f58661d376aadf285630d637c7b7de9eb9878cac5f95389b6d85b38e1b5656ec5631454bb7407901036833e48faa8a28cdef8bfb1e6ec0295eeab6347defe4e234a1e27886fe958cad62aed57fd9dd7e92bca30abbbbd3c4fcd80050e0b1c09959af5a1ba1b643e19b9828d4384a6684ce66823f5ad44c115f95303b1578fc5ec2aa8704192f7e9558112bab7259a1adfd434554e74cc153c5dc5ca959684f485b735fb5450a322194893b4ca887ce53ff465c5fe282d0b70bf24d7454108ddd708318e3e237b14140bef339f4feb7cbcbc17d3a309c3ce490b59af7cacfdd735767d110720351c1c3e5ce6bc7c9b267dbab4495ef5db7e3b09c1469abdacf8712087ace0cfd020b7d678b9500e4282a284c786313c9b67e0e996c6bf34f897d9f4d7f0007fd01dd342418abdded486a54e93909030fdaae225944895e3630d8ac08007aac8b42b70b8c0f7a47efeed8480c4c624e30a28ab2e73b276dfd95dd4bfd56f7e913afc42e2fc92692a7e83bf8d182aa92c657b786d6f8cac2469bf54facef4766805b31e0a0216b1f1d4e919b1e4cd55a32b1a805b66af78edf4de2e3c513058f1900ea4a7bf53941653c2b28d654bd95e0d815faca1f4eb65e74f5a90b282e9412d3e16f0f13ce2ecaddb86403cc8af0deae5ef99dd63bd1eb14d136eb911ddffddd259a822f9532f13d69a93ec8b482aac77560c668bce5c7ae7a087ef417da288d918aff7fe44cd31897cc5e099923aee7dd3c409a6d97c9c70a4c8a62282c315bfb12a543295510313f243a5fdc9aeda8a94c408a07adebc4de8a3c606b2e6611a0f82b87394609de72527f8713ed63c4c862830709ea923bba736fed1010cd98266cab75687702e8bcfdf03fe8cbc7ba9f401b9edabce0aad0d9e94c8c6cfe4d4340576494d9b402b176e4989f5f53438ab308ff5f18ff66677238a396b825640555b0c48d7e5b7412163ce9f64fae4d514519e7e4220dcd4b5d40ca803922e19733d58f96210002d587132922d649d75c214e7bb10b2e26384fd245c69a340979058868817814f1115645b6f20bd10c17e0afd3a273cd1327a04fd35dea0c80390ab166c353945ff506dc54e74937bbd14677813487e95a2eb290c7c821db509f7063939749151bd3c21255afa6a22f2a161ea57a9dc313bd741e7a83d0285b56592ce4262f8796647a0705ac8f59da7e465668d334e77b1fa6b1e236f741f420ffa9a44ffa22eaa7adac2261bc1c17a57b537bc60a00d8ac05b196085f3e3ff01bbd6e8c60adad91abfbb3fa4778ccf9f5307a69d0b571d5f881fc5bae62aa90deab61e54f378636dc2263ee485a536d567c19903172dedb91bf5de7c5f9033f4eeff2edeec4dd284b5273ea140a0f6c90fa5b3ffe8bce233cd800626be0af04649040da31714e8ea567c16c97fef3b44bff5c82c7621cf0b5760439adff12c31885da5c681acc56d16ba5ef9c400604e880c4768ca1d9656f34c43e170fda750a1d4e0f55fa15ffe61932c10b9d9f20a9439f92634563f31d6e50c267248d3e8a319c875d2db515df27b4b1102ae365a112865dc014131f2e6a6975212aad563f5323c7cadd873069cc794025765b96653953c70b625ea5469a4d2c30b5ffac1fc80a7e6876e70af711a97afa59a9ef737864ba7d7dc8b0910b5f0b66bf631829b73e4bb6f3364bc10b14bc0d3b70c4b53929b045aa864da458b3bcbfb160e6fbf0d78179a8c2cd'), unhex('cca3b77cefce0e471f7e9a14806686d513947e55a13f9897950b8aab392276dfa4e6dff3804c5d2de225431b3af14ee36aa11d006cf066ac9638c94dfbf06d62'), unhex('69f7828f0ddff769540f5234de83d9082618772bb8b11e62b4602a01ea8a24db57482ed4120c23a515a0feb1925785178408eea9917f0a101f8e5aad10ac68ff942ae533eec3bfe2219aa89b437ec774bda99c2d8e9c83487865ae248092c5456af617443af841ac88662927797c06922081c5c5a82078d4e41b9e5727ac8a885b4936916948619fbd342f136dd772d09e3cd0aba438f9bc3865cfc97f50ef113faf237643448a234f7d50891e97765e36825c642731b6c8b63b81852410a83a770977392014fd661014e72fee71711995252918b0970c4b47297cd8f8d1b6df50a752e069b262bb871c3fd5717393a589e62e712e7ad7259eeb59444c6c6dcbf0b42e1e5f4d1b2bc963e8802e4fab143b999203296fa8ebc9df8d29505cb1f7333d7a8f66d5d231f0d4aeb9ac4a143aaae35264ad4142a0dabb6d10a5471472cd641813621194bbb6ae3eaea5dc1a95eeaa660e6cbf9223e00703a54c4f4cc809b71f209dc8a9f50aa2ba3c3c001a54913436e384f9a67977ef18fd97c9628d45f524d536c1dd2bd3462e70fe0c27a630a8562d2a67000eb9c30bf24d3f58fe3d1c62e9574aa9faa7f1609bdf57890ef841e9115d2e59aed4c0fb2c24d59fc28a98cabc74648ac6b04b07473007134e363934e2c599e90b76eda1908fb5a6455e279c8b493401426f56f05a5d452d0cc7a47d887225dd94ac199c0c1d56f777239fc478fb48b4013c6bc58f204dbed69cc19c98eeaceb79cfbb32773189ce79b96d1686bf716ca4eeba12727572d60042ac0926d48786f42b1b85adb26388a72aaa7df1642dcadec462f0b5d9bf1c1ef8a7f86db8151cc45a995d8321fcc55472c91290cf429277138b7aa230a27c74fde2364ccbfac3297bd0f4c9fbbd15966219d62f0e65b0b51effbf112b077eb0cdb927c241b54c6b8e4fad7ae830aa04e1ffd36e92ed52330fd8c34fca3c4ddc68839c72483ed2a5f82e67f2b16305d5f099ac55560046f0a86c073751ce2685a41339fe0a33253192775163abf50a2e114e9c9a2d87ece9da841b15aa485d941f5241376d580da66ee7d56f1bdcab60232bfe884e27fd1cabb29086118e59c56999aaf9866e37eaaf9c74d699ab19925a9678905cf2732928e75eb076b352bf73b32e7bd4191410aba15b2f5d42eb06b58550226d892b0dad39133f572d908e24993f447d1ef1ab07b41d79d0cd30d630f46248792d8aa1c4b21a6e0be1163b3e6e7340f20091883da8e698438fb4724fce6a73077ed0aa408aee7bb0c0d9d282a57c930835a980cc27a6b91afdd136cc1baa6ee377cd3cfebe610f3fdd1d5dd2b4c0675d5298fe62eb452bc2e32ce0be056804c2b2129100e2836e8f5e1c0e22aac657a673e868e2aeb2422d3c9448f9ee2083da53c5a1d993d0f56c94f16fe1655735a1cc71fd5cfcc1d21ce0e4164457c2e8e0adae00e020bc255a5a8318ed01e072890b013e002f838661a91d057b4d9abb79ba919c0bd5da6b663967a73263916c6b58bff75243aae8929d21f265a335896273f32c7fc803599206e0e54eda241bcad4af6ec365907f1de07e2b465dcf9be4e077cc55d87bde9fa441d4bb766c541b57f98fc3de15a31d0033054bcc438789e5cfa2085b826cdf2bacee9751de6881b9587a707f6ac7cdd585f944ad598038f5bdb11c11f731f8d3bdd1e4eacc5ac94adc86bd029ccc09ad702c1ab286ef4caffcc86916be8102295b82297555d3f29b7887b984b327d6c6f68a2573ed7bcf8fe52d07db21d4f6a92e82681489213069b4c92b67f66a7cb5ef958211853116671958607a8143c37ced797e1ed5b4959067a2958d3b5677bafac67f64e14ecee4741e6b8d6f324bc99a03576f9d37f71f267d9f33de2f9877c3ccc9e8890f040a26f2ad2e2c3e59efc6061c0140b20c45d092e8ea627c0d09c6063831fb38e242d35ca0c2f3f8adc7099665ff53f754ccbcc8cb329725cf58df797f43ab4d86cb119d75202b0f2eed2a6f2ecdfdd729c79afbd14e41677bbbf7de628e98ca73af88652ed2c60c51a39d4f5682c668a445b71ffda361ad6fe36d08673b6153a275c8b15c00455b5bf50ce6d6c96fd8b7d112b1ee8b3aa751dc8ab0fca2b3856cf16e966cabcc23099c5001e66d305cc13525880f7c5144c09614a67b90acbcbf38038fde5445aa01c39ccd3698e25c48ac1afe4eb4ab1388a1e13c356bef6f040477092d531c714dca20b7a2c31853a4e960c97902d6f01098437e48d93bc0cb4b0cd7c9960e3ccd8cedfb0f9a732f67747a1ce42a35afc55d23ea20566cc41ed1ef7289b4337e645af866d3384fa1ad11ee1a07304c0e459f957ef6e4580c12448c855dc192c2ed06ddec61e5bf134afe554f2fddcbda4541669aa90f16d1a93361cbb45a6ef6c327d10a6ff2d99414f7b6ce135b92b3d21d101ff9c31702294841c976b0175b856ae81a151b14a53ef2bd4b29012fb87cb44240ae1a0e111f892c707538d5cfe817d22696dd0105b79115702d073f0c0ce5a6fa238ea0bc109f06979515293432eeb0f94a9862cc41ffc69021b774b4a5c0c7d91bbc38aa7856391f4307d0d44ca65805762aea514e45c9ae83a87439c1ebb40d3f16b2c3c777ce1be857a65d183381f82b01d7045c3da214b901b5d9f531a1bc9790f733f38d9bd625688c4f0a95681d80f7652a51e45200c7845886e2388dfdda24c2372ea26981ea622b9d097cfb51f3eed72c7b7fe24c7fad7bd7edd3eecf0367a5ac267f0c7fd9941aeb19f7e1e5c608e10f6f38ee2230e1a9dc24ffee48714b747be9b4a6d86d73300f62955829151c1856db6e73b8ae15d36f175c601186c9b3d770d5fbcc50afb267f0299e257bc813471f5db6d1d1c3d447508e9489bb9d23f962e39a94b2ee40ee4481083820bb7cd3a8b53b5135bd6d777614dca64cdb31f4adba483484d2272f60ba7bf83e4f1ef0ebcde1d4708f6cfa49bea724d35ad20baae1aa01093a1f296ede5fdc1e5387c8944b1e42778cb7204bc88901ca571080ba068b07603cf477378d00b67830d13ee6343a92c33e12ea7fc346fbd82513d1a3005f3ef6247a12f48ff39196505180985c654e7581cbaded0855aeeacf68f7b72d51b38258323d382f32c3c178458fb6ccde5e50543225a8eb93e453d15825396c534ecc2c70e3338d15737bc598974b371118cfd6fb8aca9dc32f699286b41796eedad91a9aaa70d84af10e73f05585dd814c7e33c35f872c276c6e34919ff303eb65dbb90e2e1059957dca3af946c720bc0412c270421c35b2b0ef0029eb470270dc60090f36d1d3123be308fd5c8ed9e5d276fdd9ac8dd1d148eb6b9b8153ba831e4cc2b4117a10614a2593b44aeda68487034329272957748b114e1717f68483f7eba049102d588418294b05a409a5b0b5f692eade651f15e496bd246bd97b2c07fa6862a9e1737f9b345d14ea520a1ae2750ec65561f31a4f271ee047ded581b144485b41818d63925c1b9241d604d297842129e0d3597ddbf4d8904bae60f61f795b9b0da4fcd1ff111f76f40771aab8767a1b1c99e9990dc884ac32083b62435cc1fe28b97ed62e8a99100899b04bf478642e9b838ed077f652a955e370258e68d9d0ad139efc7fcd3d85cdb468096aeadb22aa08e8a01ae09978d3a2e3a6c4a140240e68f574de65a7e3d9e0e2c98257f762f0f6964f13937b3b798700eb5c6297b65be370699cb4b9e2ed8a9da58186adbd1722ec993b3f3e07602070d20c8a9752ba6fa338afbac9bcc6d407a6fab85eed25eae158610a198812f78ec051e0883313fb25c593da8af3e145661ad64568a0967c4f104f141494fc141a34ec91935e06b7ca4f48c95883dca68bd04bce55e7914989c74205911633ea60c7e888675efac2359a4f518ba52751a43d6e97edc7427eae5c636006c123d543d316412a17a88e995dcc5100fcd633986604cde8e3df5b222960c589623ea572948ad3deefbd40cf85efcce61ccc29b83b3c4e52efacbbe88b6295b13c56ed4d54e2455cd6a0523eab77553915c9ca6b4a71274f12aa78b30b3618d8f88daed1e0b249c0bd2a2de59adbab36627c7e6e4867b45f0d0c3fc8ad60ef451e6ffc1b8e5d4bd738ed391691a55ca8037075886e2164a201378a4060657b6814cd337b299c97fe41b05564d79819fc2e4f468916ac84200711cbbc5b8e9eb9cbe5b77c5ef577f3214f56c31ae63feb1139e7c76143e5235a3a21347444701a3b50b483094c004c6ddf80a1190943311d1ce0243e47ab3179e34cb860070955bc2d6c7364334b10fd08bbd80828d420c45eb36c7974fb40270619e4c91b99f4727ce6870b880b53e0909ee140fa6ed4566a9372bf96a052efb1521822f0690c6538b29b47d78205eb777fb560cb3f03ff32b4affa12aa0f11f881684528f40d18bfe1615ad7e6a419ad02de2a403c3b16c13f11f3547f75fe4d3d52dfadce50ec31bcc516409c8ea4becbd1fa2517ff0b473a528c2817d0685d352bc65146c5e36516f8033a134307f0de4a13e006a869cd7e7ed509e1bd9e969bcffed29a6adb1ef0bf83c2397db4841731f53b11192e305e7e8c8f9dced4ddf6082737607cf2040729466fe90f113c5b6f7e80c5e1e6e7f439759fb3e0ee081f346d747aacafb8ff00000d1319252b34'), False)
        # Verification test from test group 9 test id 135 (mu, bogus z vector)
        verify_test_mu('mldsa65', unhex('23b2cd8f4b587b1b557556e67ce8bd4a4c7931e4a85402ac21222bed77006e3f6e8f203dd71cd4d99e125fc5efc5c79db83572503519bbeca2d22cfc1f4b711d9bbf61385017806475b7e8660ae6287e578ccc453e7058e61137ee669edb0d1ae2141d8a1583d8c34f162e5b777ee708093b8d68b43222e758a0db152981f25c9c912cae7e47ba2d7faa7a2d2f07beb167af87bb0aa452f0bdf3fe8c156993eae8cc9890c40834b97a57611784965cefc56ef72fe2eca9d72d6e5cdf937575dd7f4c1300bcecbe1eb4e33625a13484531a578da9a24901820523b5649c92cbbdda862bee1615fbf8f6df231b5f3454774821eb68e3dc9fe17f9a873f9dbe0bb24a61179568f5d808f029b36d6920facdb664dfbacf57fba97ff646a8fa827ee9bf163f25ad15e2515f9695faa7df068c4122ca68cf0d746f6c1f3e6a5a5d94345169110e14d17bb09ace2552c9e81f892023730a8bd33c87941e4d1dbe5ddefd46383bd3360426befa6db9a7352c93207cbf80d8d2dcaf271a72de26ab04d45fd6b0c618c6ae21532faaf97bb5b5cb8e4325aa50b94863e6ee466afa82af28279df14376acf14e58ac429b2b084a8c216b59aa9fc0e807d11f685f563478bec2057f984760e30966409d2733ff69edb85210c468a0cb1c8a9075fb1b189ef8a050921260e5f0137d0e5ac5da91ccca536283fdb1b601d6451a867783c8afa1af2aa1c0102dfeedf356214f30130e4bc29771ca4e2e1d7ca5b1249032c5862797e1fde406a728443d97f8266130c80cf91407859af4b4471b1838e8f30c70a05914f49e42b3b59c66ed8991102b9320866477b0e49a007e8bd00c831a95f7cde9e78f7a45551de5820f5f9fde7a45937816b6871fd1a4a1f6771d97a37b2dcc1a1273d25f06d5f6c8728c3da7e94888fbf33d2f5c554acd2218fc67a110c7d75114faef0c31b5ba9cc8dec67b22e73e56bbcb95dfb93b1eb17df362ac90982fe3d1ab60bee5359fd0c9cd5df83093295e70e24b06fd670afb6acfa7ccce912114c20bef977075b959dc6b5b72614c88b46f32a211f435557ca32e8420abaa538fd89039ff98225885e565122478694aafcd0a4dcc4f2d5ebc6e74ac853cae67e7c8b0ff27dd0e8e72ad20e4e58bc604ce568b922df5614986b0d4de5c0f9aeef6a7dd8d474201962350100e6498e15326ea397b1744433da68fe921fed1e1a8957e5caa5f7fee0e6a9b8915c0b849d914f4e8e0d1b4752552c6b2d2d4ad761a5cf3031234b89db777f555fa382b03a77c33e97fcbda6e17099e275f246ff14ee18185fc8edb6674e250f367dc2c8f9855e5e25aecb33f99fef0a93edf29ef18739f30cfc757ac2cf634a55a59ceee8a093fb2b4caab7ce011d5ed09792a8e3f22451a6590f955444ea0787806095bec61d87b1c7c25338d548326fcfaa7744c4a0fb5f4ba1f4d7744f52daf79ab09a3d2aa08056a97b5161ddf351e0f2a959ade931ce822151055ef474abc1646ddad8b6b3c718e0cf55105b94d1f42913df7a16f757db277209b7ed6e5d202ea40d6cad366d07a407c4acf2558c14ca3a1623e9de4625e1ded8637e6f701d853c09a1fea83580a084076bf7383e4f4031ac52fe772dff88474ace4bacc960d91b9797d57903e54407744d6cddd2d61bb7bca7213f6b124a6530bcfbe97e0c20a422c1105858e02f98e1eb64c2391947f09d048b4fb1aecd707dad26b9952bfed7aba0e85f337e5da49e6bbfd613e571dce6788cc81ba63d18775ba8f2bb62135a2dc7e6340d715d0a043bb5137f1efc35495824fd4e4dcd64e9451c5500e53132fad5ddb4bbc99080ddff29d9a320520020973732672dddb13e3b8772112b2816af6efb9d87537183a3be69aabf2621720a2c4c1de37db9f886aacc79f144da088f6a34883f009e145466642b45373da264da7c4aaf977c77e12d7d30dd94bec3197262021f58559a59e00805d1a4c8bfcde00e55b72fd2995509c5264a2148d822322da7f54b9b6a4776f7a3921ed819ca6b69bd37a5c55e8166d20977fb1bb28db1a2971fc0bd5554c3cd0738f99f9db3127738807d15f882f46fb05892ccfeea1fb26a5aa23db88bdcb149e78920261956692bcfe5bc3fe6aa599d2bdac562e44fcfe566746fbbcdd5cfea2131096fe159dc2011e7f0a15dba061fddff2e76420e072e5a76b3d5240b0dcddc33b50f53791740c54b5cfeedd5807b1a52fc272c94f4b1d90eeb34ffb9507f512e041a6f802735693ef19d7ff609e5531f023c48848468e3754918a866703b3ce44b65e89ff4b3f5247fcae8a4bfa469270aa82ae9a24255a690d9c0116848a659a621aa59a5e158fe09f1fafec1c76f1a62a52fb8ba80ffba2a64bbfb6df4d41ee4a04287bc6d01151e14c778b6ffbd7a972cc0ff4a96c731b91b6fbb8c5072ddf3a3b2f56d996e0f132cd87d509900b4601d58ccc3232acd2595c2109a160921f14b86e77cd3b31440ccf955d7cdaad5377ff164e58787923de0f3fc427b338e90242a79e2f9b0d9e74803d7071c4eead55aeec3e142eda7992bdca4f8b36e6d2d19b666f0dcfe6db8a581ca1deefe91eedacfaafc5b885379b0fc115bd67695614a75f95c5a942519a1321e35564a423e1b084e30e71ff369c13306de95f92c185bd51f4e6b2bb4dedba88ebeab481d9b09834c86cadff083fffe2526715050fac613e475c67dc026aea198bafd1b49383333c44a07c33f4daf8f0cfd1b1fdcfd2286916'), unhex('567061b1a50805483b2bcd70469f7960097fed7e1a777156ba990dd177245fa8cbfae259990f893b2b180cadf74269bffc490bcafb0d0c39cafbc02f43306047'), unhex('4b66b02f220608aed8950e0601a46a655b296bd54f9a671acb881fa8d917f9963d6e508e543d926ccfad46118a7a365ee47b3935ae27cec6e23d9edde88c0b450f725bd03836d4e8691b1132707521fe3698dd31e6bd872f8ae7df55af250811c19857990ba8c9e8d0bf23c0a054b0821a485dc68eb1b5178ddfdaef01e84642084ae46db3240eeec6fccbbaf3509ebe341d47eb31ea6fbd371008131bbc99d773ce6b7a4161f13aafdbf628eecf526f3265d19f5a80e098f8ce1d9e900dc34420b506827f4d180a7deca74e3fcfbac366fafb2edb741130eb68eff7db9991912ee85ad062b363c7eb285c89b2ff5534127456b7cfc5a988c6c17c542584a4411d7d5584645e0eb45c56d3a2c274ad53eaad3f466403d8a52b1c9891d63be28f7039b98054bb89e3d79a7ac669f268e0f9a55f59055b1f7c60187b9494b4943110325af755db1582b335e11d542545a569a367bc6f82fb0f9b7224c6256488a522feef90c1e2171a7c45df7684df281efb66399ba1be089f856bdde21fced0771c1b2a1c6c44716c5adce8f516f65d2974fb5f37a6fe836b47ac63ab21fc97c1dde6bafadf45e12bb24a75c640d4d073b28f86afd9c8ab2442db75c884bfb55bfc09148395d2508e3bfc690a860618d377499b7e2ceeb0568d42d051e566615a98f8e4ada86099025e0472383509d90e2d146feca521be6927cc811432964e85b10dd2800583842ec134cae02ebd705787e58d3b68e9a205a27ed0b3fea34d9ae799ec92b6e5b8dbeca3ba481fc21234bba7ac3c0317522f525d2b9a4c6301355d3084e87fda02a76eb6f364be80134f74c7b473e6fb62cd81984065b6bdd01d4fa14a6e3c4992153531fc9fa0b4407650d4ef524acd48f62cd96dd7b22a7ba83ae068455f3eb5a8f9a030f2ace2d897079c59b09ed1eb640b0621e438557f3eb462cad339c288eba1dc4e232d07f555c9bc2fe659c90140fea5a09374e47bd1e0b34a8ea8c07349db8c6a94f0d7ea54a9baf8b79982116ca7c102ea6e7bc42af463e93bed3cd53b56777b4cf7cccb7680bd5af4710e751fb899536c87f2a598530ae6bfb4fed657917ff9b6ace10709ea616e5c18934e43750d1722ee6913c19c8e6224346bd48e5f9e45a6a8450454fbd7ebbdc80f78311b00b04fe013c866c37a1e450dc610eb2417979e2157e01113a7f2e82d327a12d8c7874b259bec23918b6df9ded3d84682fa5e4e7d2cc6832a95227ba708840bf7c4ae585b5c61a43d80e14c0bc4a885da687cf8c0080b37cea360691edf17629020336c25904ba758cc3b9e102a4b0945aa3a9424a601f3ada5c6dae719a040e778ea83a19347c40d9f2c7e766c019d122b87a16f32f45174bf12e9e15ddf8228760fa6de3e09e84be8a04f266437806875a212241058939a68b3ff7b40ee588aef16a47fc1dfde44ccd8029d1ed76513bb5ea689a75e657a357a888dcfbfb90f24ef393944b9003bfe1d5e0e9ad19e409ddf999d5992d6c51b5f35bff6b344283fab73cb5710615d238b5f5a2c226466e68ef246fcce071f601366e9a0adaa2d919e9d423cdf4b10b4581f0f5da51239723f0e03042501b03b1a07fc302c0f1623211a07824f820bf8303ff7e481ad526761c537997ac07741ab5a18bfc042e8d366c53a48afff6bd21b7a0c34b2e10ba417fcc475f855ad3a12864553c12e8bc985b6fdd4bd2e9a46cf346c050cffac298223572e7a4c45382c021087a080731f9f1fa49a32eedff10fce2d5e79550bf4de5ec1f97591103deac330f314e09339ccefbf7f8c8f8cead03a7bd17b02e5ad6027cbebf810f661ced7d5926dbcb04b63c7a8aced14de8902d6ed19438121a45e4f271c6f607e451bbed824741748f57e856a82a5db45b270ba2bbcac2649b5dba3c8de58fb247ac129e4a484ddeb61fdf9e9130c13df053edeb2105cd7d8fb2ab68c6f1634855d7a74da5b4f6a727fff82e0752e913d050d860bd811ac5bc6030a664ba11fc4aaea3dafc1b5af9b36190e9648458e84a6c6d3890507c003d10e95a865131e60843ae979e55974af19f10072d269f7869f3f9c85b787ababc1d573a89dc97a3fa6c4b8a4c9c7f49efd93b267161349be4bcbfff86e406d1258da97cad7a328b047909a47433b05ae7297c6d33a7ba90f21702aedffdc09fe77827db76d6216e155702aa273cfae3227ad22b4d3428b3216dbda0d3d4e21a41e91403d8d094272006eea9cb1909f47d63b89829248bc5a944bc52dea96f12a71475bceb8d59426d39d460ef9e1837b8f6be667f735a53c5b643327ca7a87174ae55a54428fdc2b815205f0f49df9cacb1b1ba880704282fe1ffb31fd0c0dad7d25bc9035c74138053e1617338d940579f444b265be63335c3b24e26092f304756fad6d39abb334f223d0d96bd7d32ca9efbf55df07811c7f65afd9a0b9d387df47bfecb623dbe116b462284f21769e18d47a9e44f5e0060487d34587eee919cf8ec80cf07518ffe25478bd56b0af9593cda3ee91958b56e7f2d319b0dd49e744bc0a321752839bdeebf33cd22fda8822cb0b2f6148d2910c499e58deb3c6b0dd87198d1ebc07bbdff62612ddbf72c11594eaa1e6e94a0f2b8694b52650f4bf69b83d4e85541bb5745d61650575ba281a2e99def78302ede50441b53a877f2f9aaa2c87a91402c369754ab13da4910b35350731eb8cf493f0add00cf58bd8aa5e528a9decf2329bf276676bacecea72c4dd892a0301968cdc3d3082b36fbfec8c0b1f692c1b311d14b28fc77f088ddb59678b427ee0684374ccfa70fde091435076ed678b9c16b02ba051f81185b37d9ad08125f74109e346745763edafcdc4fd79e0421e43003fcfac99a47885ed7b2a658204192635dfa238a2158f5a86c3d8edbfcd3232660ce6951b8c2bb676f14f8b3d4e963d1362ae8f26570825c25b41298db51663ea573c489a5dc7639ea15c5d5bdb58d687a39fc1e0d8ab1e6f15df85a1670d980faef822937bcd8c3d06cc63c2eb9f36caa000e201fa9518232f6fc1bc113c7de6e885df875919bf6aee997a9db9b87d46eab530127e6e7ac38bf654f3c6fbb7cf6908f0f3d646362ff8d2907badf0501b86c00d35f2863e9df737effebe3750494dd77f7220288772d489cff12b2c4fe3783e5ace39418a577eaf40ca6eff9ff9cdb9360b5ba4e316793fc9aedaab439c8288a63225838d21361f53f111ea9ec7eb76b9d90c2d1181c54705531a144d8503f8ce0f4f2be70d184dbca5a923d68011146b946bd4a81829dbc66ef22002c2637a455f59526e821b2769a15f0480ac0fb66a1b046dfc12359f56736a1fb4dc2215468b2f04c698a6d0249fefb71a561e4cd12a8eb399664f393bace357ff6b6c32e0bcdd0a0b9529982845ce4367de21ac11e8769c815aa99411af218031f818b45ec7e262dbdcd4ddb67989ed5b88c2202d15908e29d576af98367ae81d52e0cd38a5739d65dd6f58097bc2390348d67e37d432e14220d9bc8f17b0792529261fb1429341b5c3e061f96eb4ce7ce02b345a83d018d6257fd08d99e69cb8f3cd2f309827c06be3aea6c78ec3125f819d5a76854296c8b276e2378eeca24039cebc831b393abf487ab4e58fab542e81115cab0f8ffe4be14b18fa0d9183931d87452848c2ef5a7660c80d7ccc6bb44810d2bfae5bb3540784922bde24703fd3cad4d82568ced24fc0ca523c7690a50ca7e36e7fd162a0e4f28aee45a2ac1da61df253d453de1d3d40fd547aa1eae9abf5f12f69002239af4f5636c9f4a811c5be4132d6930247675a3962c5c723224b867ad2c78eaa3397b12848a8249c16462963ca441f486715e9b43b64e179f8bb42ba6599395355dca58af860216d39a63079e91854a44da51ad9faf9a690f1fdf3c0e022c305c048e45184a7123046791fe6927bb40a11172c4edcce00848ebe1ce989454c9571e2e41ef3ea4f4937cfc44b58e6e264588c3264c72d5c50d480470273dfa55cb1567c7cbeab7ae1d54ed237677714f2d648212778e66399d6a8aa78a0f7877f8e4985cd75fa396ccf7ebc87ad3532d45349fe10123ed4186dfc700bc482831cfb0207293f4d8e418cc1e407e5a202d9d05f53866fb31d783338f1beb1a444224e57aad2a741b57017d7ce704aa7a89fdb04d39888309250cdaeda8bb790c9d3b94fb9fe48f57fb7ea92f8b2cdaf57dedab73a2bf59352593de6e150f60b2acbb048143ec732065b991cf167f3a106a0ff72d1a840d497e053bc0feb37da6376db120dca3ff3b88dcca837019720599e978de118526fa16b3e03ff6b051795e2c5355f7fdfaa4b767a616ee947e8e4f0fa83aa6965d634e867b157de728be5b3107b9e1436764cdb44eb20da9f94b16564dcd60f058545b7f4461b38206664754676b18fcd97582c9085d2e27fe22fa9bca4d219f29e444cbd70800d1c68503f3d82cd5926d637630508bf1f0a0e8fc433bca8cc2c8061b74e351a7e0490d54053b522aab5daf154e87b739637d8e28af85797c5d041d037c1fedc6f1090e657d5832a73296814f5761bafe2086a2b602685f641c85e690f84960e3637404e8492ccd1f1141620569ba30109373c5492979dc6064354697980a7c9ff032a5d8cbecf010d0f27666f91a0d6d8fbfc0000000a1019222834'), False)
        # Verification test from test group 11 test id 155 (mu, bogus ctilde)
        verify_test_mu('mldsa87', unhex('56fa867cb489fff6f685bc246e346b658b06c5fbbe344d4d1b030570267376ab34d02cc31fcdc1457dbe3f5991ad40cc6097f24bd387a55594a2fa5c7269c70bcc12ff41575e75fac77676bf33237cb3e28b882da8ff82411ef040032eb79f0379a37eb1d8c20ed080831ee8adaf51293aaa12ebc43dd5bb4220602be7d46f560a783fe2fb8806b18a911a724f624316e620ebe177818ce4cce760231687fd9961a62f946b8f7eb76f8963413876fbd6c42564f4c94410698902205c54d377bcac569f9f37731836816f6f2a8ed542d9b3db599b6a259b44a65e74b0a2f4bdc18f1b153f676c88c6875a68e32fc04043dfa7ff83f2c550e491fa6955a1f84c4228eaa8864a7d34a214ef768a3636aefc099b4c2a8d73e0103538e908f05bb2138d7dfb27fa180996a2d4073e5c55c6afcb313537b4e8c6e9b578c56f69b975cdc878f414a6e8da1137908224ac98a10259ac919a7496617c8361564c09f19d7934935199c1d4287db80a26b636878348028e75ea08e08d786f701716f00b7c3a9dcd3ae7d90124c8d3415f723819fca62a8af46c0b3f835aeef3d17b79b017919e1c62e087328a5c40a0714cb8f53de846f63ac3fc0c2cfc38098ef67d4d3b392968cb0bef64c2d419d16b0921e6edb892609f49e69345be956fc2dc1966ed33a2d229fd281cd3216558476c065f777efd46b11d643d3ff469d14137798654283abc1320fc2b28f39bca2d98308f1eacb565c7b022a27aa49bd6386e1b38a6a6e3a8b4fbb7735730f50a76e96ae5bb7275e21fd947562c3fffb2272873b883e4fbac3d733e933210bf9b0fb25842a5f1f1279df810bf25276f1cafe7f6705971e2bc361e2e73a9a17191bbfcd6776dec0f08d7a5f2374fe2d6c5f29e112373f1e15f1a16a5696030995e832c49f3360200ab019351c84a1603946f1038a875fee8135b4fbf28d8230e0f6f504199f01abc9cd705af8857e6d0e09eafffad45811dca4abd203e4f483b326e0b6dbd6c7f2b837a129a21659ab229ac167072c27163fcc65460bc4bb846f9f91a15fe9e177a679e3d2fe102effc4c6f705d1fde09602fd1fbb689f069d035f22ec17c9e1a16e18ca6f03c0ba3e76a6b1a4c2fdcd2c7306656bcc39e90d1385ebf067ed393987a16830189ca0b1122eba972fb0d92e42a9beaa505980a09cb6c601605dfe48dd93d1a1ee54cb6c07e58577ba17249c0da17ab21931aacbc92f02c8c02230747cb0267495ec6981471b13e6c26c05c5af1672f06145dc861ab1d2275b2fb16455aa41087390be7ef268e95c40af4b8cdec557182f853601c41172884f069029efc440a731d4b23dc8cb034d77d681c40a49414f37527b9cca4c23b34bb830fdac0e38f55e594bd6de2c4344b8103b74cfad19bca076d58deac446614fd0fe0bfd0d81b7d581a80ee97cd15adc27f3d0ef426f3cab7e22a545bea6ae6f132bfee1bfbb228e9ecb2787c601e65546644c345f84b5858447a6dc6983e4149a7bc27e99b40463b4bfa7d8bc1b32344bf493046a81912982ea9a3f89c84609b325127f0afe1c20bdc066040af00d6b8c877f2b47146c9b968f01de0bd895cf9928f5a7d162bbd4e1d0be7a03d3dcc7c008c22e7ebe322cad9b87f0627812cabacd902783ecdc436da3cb166690026b17601468ca0f38fa7d59bb15aedded2d59b38ca839e4e5f77b37ba90790b0a89c8c52120a168c6cf6a25505d3b179c7c180ed678d9a2fabc7ab19af5d51ead751b9f56af8d02d05cf4fb111711429a86f7fff53014e7b7d840d2792b5fe8521db9927f96caab042a4d27498e39d6a75651efb1dab3d1f9b49dc5dcfd42c3d03e6bbb5dfc4353dc372b324823945689f0de96a139f55bb8646d214e028bad578cacc2e50deddbb227e98eca773c874568009220822f065620fa13e2545c6c10134eb3de6aab059080bec52b3f6add9ff4b52c99e2a6ef0f3de7f1bfd5563b85e46593a033876d0b2e1bc69eea2ac39394eeb28d4a2f875a87ce0bc2d3f48d2863f9ab3e45e4b9095bbbe322f02082eb7b42b61d456a54a0c6f527e72773579867f6ecdf9fedf74fbb49d2b2ff44ecd7a1ae2ef432d8fcc615f1b18937a8139996d283c9b224c1bcfecb975193230c42e2fa9fc824d1bc4782545b775b3f503d8c3eccc1c1cc8de9ec155bab908d0d2c93e4684deb92daba7335ff46c16a99ee68be95c59143f702f268b8476fc64bd4ce42b991af7beec61458b6791e9210d6a4c2354a90b590db9c6d8b5ff8e19b667471b31ab6b3788257fcad193957f4c62a6752530fb8d0cab1515e89a5d3cff9ea05bf230aeac7d89c19a1a915ee3d8ad94ecbae2dbf56a285b70a1168a2da6e6c79f6420e3fdf7aa04f3c04ecc4ca2cbccac7473927fc0bd2091a7653f5b5e90a45c6a8804c873d0c4f9768a03c272a0d35ec73c639e481c6c4638b945c6e79e82abd41bca586250f11347105f99c918095b47c1001244b8c6ec7e365c7352455e5d57ef9037bec8f7bc658782643c019547435ca0ca4ed27e799db835b6d82455d5a6caea37ff664cb212da57134abc7049ae4ecfad151e5de5abd199fb6e8fa6196a441a82353bf34042cc7b82cd65a9fb6bbfed9dfb68ff90793984e4bd830333cd6a7e4fab1fedbf6b9d011f57c2cc8358c98e177654753dec962befe5184858343c23a6eb118046838c71140838e6fe8d391b93fcb569a9662fbd794978457cd406976f540dbd0573ee535a92f9ec7362fb1ba7e2482f72905491bbce887784c6ff470940878cce21effc10fd15c00a9b1fd7e1827c7e13b76783db9e095ab57b26dcdb6d95786afa069ee082df313c8f12c23723b2c48620b4b22d523b1e06c10d16d1ac66198e8ce13ecac38837df69acc845a5026c7d2b1041651dfe24af5a407b1f49a984d5f19b6164efb8f14e032e91b24121270c9c6e8faa3c0d9779a514c838d8f24669e80428bf3000358ff4b2f7429bf6a3c15c65d2819c09d22f94a0f5a99b778c4e522dcbc6653947fd965e1aa3b5f150e9a09e8b6c0499a53ea168fb0e68e4dc624aa00263f271b00c728431a5f3c03786ce7d24eb52f21cca8c6716da80599c0d3f63870b2d510154e2f56012a43735006b94a827ce13af0c6879400d01d1011f6e99d87f751ce5ebd3f791480a8592409762b3f2d0e9a37aa8f3b87035be0f1546a3fbe3b42de042bbc793a47a082f5378671d0ca8e707f15029507a2c9f46917aa84271d3a469e06f1d02c28e79b8826fcf049ad6f946b64fc758fb3516975f9168812430478a25a13eafb5e2fbf9a590b137f6a017fca54dff3d72f99971f806e7e35bebc628ce5e13b77bb2ed54d0d267584162f719cd74c4811e5d35f9f109cf5458251b0f4fd2435baf250091b918943d6c456b17e3527efcf73528b5536311f2e029a6ce2d9015e0268267bee180d7e606556fbea236c32071da1df953e7dcc453321a1870b0050096ebf410c232816bc1ab4d46ab2d9740d93790b7b1fc2272fa321b5ae2cf4b409cd63f0e14060793d379ba290e1ebe7bb1e6c5d6cf1fe9ca59fdd6a27448ab168ad0a4cf0d1a7bed2e8abc0960538d7ecec5b6c8f9143a04d1c03e7a34c47b20278ce4c236bafe462fe5ed8c5b4eb3ec880e962a77ded03b517e204a1c29'), unhex('541dad5b3bf223ad0db5d1ce8b231e0ba585f72ec3a05ffdd3fce880d6674330552f8c29c1adc5079421e733170563a95d660a54a7328fe0466f0800fab8cef5'), unhex('a1b7f6e340b5399a6d3a915ed87e32ae82d02656152bc3fce85930d31e2becdd428e6a540cad152afd470fe3eab8d1391d018b08b00447c9d34342e16e7b250f1105fe1a3256a5297cbb0b732a038b7b34658e20a3eda90c199a3914a72715b4bfc40daa7b22a367cac4b93c62be44270c54055e5b3265a111180cc0021be43e9118b867b558e2884e2bfe41e95670aaf40f4a3a86ec116f7c180d2ea3473aeb0fc47529993d2cecb6b4df45cecd8e08fdb380e1d3504b54ae3ab9e9602f5728aa2276e193e36ec77b572118d5f7ab92dac4b76348f8d922bebc024c194d9c9bd619afc6100c11e450f41db24d4de92c30255c7167e6dc37f96b55051fde1c1443042bb67308ad19fe84da95fdbdd2e7adfa5b001bd0d805964c2f164a097fe7d35bb58736921f54180f2e968e524832cc572e5081f60f90a354b40b339c25507f53a97dd5b0681b3c502e384535fab1e66ff073c9387a3e0bdde1f6230b2998cfe0e91fa19ecaf7297eb917b5912b8d0b04770a03747154f5f816aad4d5d3c28cb9cbae2327539b58273b7d43e85535e36c6a472a62386b8b685e4d74a89e80fbc2255023b0d33042ba5dbf39012489931fc83a9d20744905ccfeefc4f18356a1b66ea5541c0b83d4b8f068fc1133faf85948dd29c51987c41b1c8f26fe03be7f25f8e68861179d03b716326d61872c4fcdab46cd7525c1b6f49f899f3d59ca4c30a30b140159e960429dbba4ff50c4b8804b5e73637f0894b64237d76abb8cfaf36dfb183217740435c1205b692be050b9f7044574cd4fe0981fd83a91613f337692808617edba78cb83ecf3af6c2eda8f00fb33e4b1894a9607c901812d316720644d7be40524e8423dee71aa3ce99e449de3c8ce13b5f59d6483559e541b0fb4594527ff6ae191f0e0a91929ec0fe5614e10f8079b256b5af2163b85f174416a8d3f490a0daed5f175fde92d7eec59eef8965e7387a0b3224af62f8ed610d66da15d0ca448aaf691e93c8392706110beade2fdd0b4570bf6b8503c092d05abe44c2150e3cdec6d1ab8f5b5f0cea5884a6981041dfe779d392e8c001b1df2e1d22d607a23ffcf67f6aa25f6d9882c40275cc07120baaf05de6acc594ebe8aec855d9ccef7f326ec0a451ee23aa8b8a58b1fe12841287f40aa492ff5b190ea58e31f40278473ccd59a772213db3a7f5316b09df31637d0f299e665181d975b14659769fa3d3f450ca10e65fefd91a752ec4565235f89134eafa84e054417c4289bbb646ff4e0f102e796adda402a6aa8d00c84cdb663849217246c126907ae597728601bb072167d577ad4d78729ab78edbe39ce8496f89c4827958670d61ef55ada78ae760c6db4bdd4622e1198271ff7771851db99d158f236d1d8f82934a14202c8c149c7a8b99d5570cfed74a9a05288ec319f504b2ee54f4f36d23b3d8b72f0ea62394acea54089f6bb242df21a4fbaadd1b5864cf55072913e29dbfed59e682dba9fbfee28ba2636c0569b09f14b4b2335c91c60bccfcc8248a9a0e0c2a3ced0720b16118d76da949d9c7695003650fc20bfd76fd52bc0cd4a1cb94060c1ea89d355992223656b39889c451b378aba410e52c6daa7136cd0b3ebed92bcd085ca9d8238f701afe1f49b87c9723ddd9a5be5d92489ab3b34410805fbd87ebe67c6d7a0945b2d02b453cd9a1115c1eb33c8e558a47a8bbb8aa79372a5a6b710c2472702ed4fcbfa554316b5d890a9e0cbf5d810277f73ee34e2fbae4f63913f6025a642adeda0bf93252ecaa93505d65b23472047759c762bdd58e090f9a6a4515f41d86cb53c8506c85ed64d8187b084c9f0711af9d4e5abace45c6cf9a5d8821ade47f517fcbc6ff6959c1ebd7f6421bc9c918d5d83c976ea4d40ff9f049f3bb73a41c25f46709e2ad72f42bfd31301f2bd3d625b1a53f9ef9b09e9db2ad650012f87011752f86b6ecdcaa9f0110f0405180fd061e99244850f00332cd0c813d536814cff244d150aabfb886ddfa58a9938d04fdd418abd8d3706873e8b4f5e38738a19d773a18c031b297a9c20054d5440590775ddbbb1f9e70c167a2e61565d8a29f96d4769d3a386c1a6933837f39b73f7c4d5908248264bc14ba4ef9254ae696e2851c427f32300e25a7115641cac8d07df134c8e4c11f3cdc5fa3af187d2659ab8dd33b0e5a7b86c3d1feeffe97290f14a7136fbe4391763d0cc8f72aca21fbbd837f5f14417dd7ee440f726f34d840fd352055541276f185e1f650e27cfc43f0eb3a13cb59df5b259142073f326af3de6e6c7451df4138ff3f5b88e2697982a7e60886e2fb80bb339c22045704ff5a922f184cabe1c4918f0f3d04a88ea267fa359ca11ce94aaab74946e83ad1e777367a8a3c1881a62726ec29d44cb7a2e17740ec9d3667687ce42a342075619266e38ec9c2129686294a56fd4440d0a981ec9656eda379734fc217dc3ef6738bcd2be185fed949428cdc8f1af7bfa95621e541d0ce2df1d0f5d3a09f0d6f4bd0f1d8a678f6b22501f1956465a9e20d5136df6ad65b39fee96ba578ba51fe606a953370bc505279cf077ea2ec88a6e8cc66981397d5531644038cf7cf05fc17badcb332a427add6b1cb13cd69d160216127b4a64a07af5f22ebfe74bbfbe2aa39f193d4e37df3087ea67b0e979a754c1f38aa9ec9cb051be13be1a9bbcfc52e468dddf745b8cbe44fb0c9d788af1a51dad84be856c3193396d9845599bc8d3b830e409b84c81207dc0636f078b89106c139ae5e60a4b5681eeb68b8454cae528a284fbf025aa3f10c3da9901b44c3dd2dc2539dbcad6b0e9026975d06542a07b12862b71f1619cf3ce5686088c7366a76e1d7514ee7d72742fa9499a0efa3381012fee814d3f115d5802921ca938b3e96e1ef66e614d9f6f6283c2096c62524d670931bacd0d5cc3e908e357e32eab4444c3cd62c07e03b4ba49507dcb6b99c469823b6e894f5a19dce2a028030114ffffc9f7bfa41a655dfd4a359b4362502eb510bd16bef2034cc5d86335aaa4b566a2f7dd817ec0d826d36f36cdb1537c2b66f875ca676c1f87b4a214913c92043b538c57096a4db18df637db1fdce8740b538d2ad6e774fcbc7bfb5fe23e4aa7578b1cf3906bba601e1a010ae29e7e6ce65d6e9e03197848e29ffc33ecac6b5decef36d99edd181af9d60cc8ffaee3284c789ceff46793c16d8f67f1ca32e122d86d88864330ad672eb606cbb1bcd3ffa084ae4f7a0404f417342bc29d3d476e9f9f02e94dbbfd13c8ca4b085f2fe7c68f088a870d36b633f625d503fa55069e8032d3d15ea352f4c69dfc9c776ea9d807145416ee8a0dbcf42187a98ac7bb9b2cbc4f2b010fb2818145077a4639621d24153b61103f791eed1bf704a037cc92689a4452849ae327f60cdbcc23cdd6b3cb1517640c16b11db35285e046f9c5343db458c24878efef56569bf2d7fc95571b2ec4929a3c61754d739599483ab0c0e658bf226cd84b78302d72bdca44576d8218faf858ffb3219f6d1652683b2be10323cbcaf690adc16aa178ea0664dd057bf269e29dfb54d51df5fc91871a98932f9565b25145b92526304c62a84965dda406c6c728c97dbb541417ac253f7e0e4675e8bae236d7fcc3ae78bd6fda6969f21a702abc3a590d85dd5c752cd605c435247dff2dd8189e3cfcf7a4d6dfad68786b92b8a6f0063e2fdbf4906cd1067c4d2c0c53ac3659b7b502c114a5c27daf9358b007a42fb3b7fc1a33d067674f06189de47e38fa1d7d97bfd81575641270cd315cc721b6aed15d85d0885c03b7515baf6496213346edb6a2aae4f25e81007feba59b0cca0bb9d8e1cf16ce942b126b65c1245f4454ae28c047cd7be22f5800391597af52f62e7a95a5c7928605e6f688809827f599bb6c078865f361ed918140e54bece5c4bf53c36054d3199bf811ef02d95962a182f77fda3c480ad8ca5045272e3785e3bdf6b64878d2a79998e07b0d9e5b553cea62544b1067cb6e2621de73390bcd35049ab7ba0a7bc4236a17e24b0197ad33da7c85b968130cd998779661c98e810cc4934751ff612ae09a85cf4f51bc4eb0b05f923e80c934e3b22187f813610040c0103ad1b49ef5a6627030d84e6ff832ae226506c14f5b1fd66bbfd1c6a159424771a8b0a03949037c6f10aad085c028a87b32d5c34a3c430b87570348f3617929b5101d2bf97cb6b8089e760423d493f0ae3f25d76ac9578b0e434e24f2ff601ed9e48f6f21942598cdcde465ee7983731d00269c622d0832e9c79ea5836822894471543db209a8fa73655e3ff8b2ed3556a3458c8d8aab76e5bfb634d16f1c2da25f99bcf49b062b250ac1a67a900426ed674e269f108ff508ee1a71667fe43cf9cc4eb50eda5f20c82718e5bf3e9011111046ccdc36f7332a2d310eda0f8fe090084855ff000e3382e2c2d62b8df1e13cb19ff1898248a809711685fdcaeba0831416c07b55f45682b4b13d16751969533c7584abdf1a020ddb712af891f73c86df533905ae7ea0dca6194ae23c352f61df6bcaf89630a4c108a50989825a14827baf0424f8fcb0442c9dd092dbf03c9dfa75096cd3880b5ff1a2c717155a06f6e46b32341fe20a348848b148e6e151feadc6fcba01da08d9f076e1d757dc0288a73e0727110f761a963c4422af13389084a04e9a731bed69586ac26403df9c1208320eb162175afffa0d1819b47815e85a383391b6f446207701004813112f81e61bd79c1336cb036a5f0252d5c0384ff8fd8397e30adf55f3caede7b5fb3793403d22d244c616f743e6d0015f6da7ae71bd85bb868162427a348a00e05abe67f8193d303466e4da110f76502cfc5db30d8677c49b2d587d0c874d935f876ec4737c5b779a6cc63539c840e79c048ee40917b2578c6f8517107ca3b596164df45eb768b1581d8cbba3ad1c9157274c44f723d83c4035c91fb2fbc2c9d5f6131b261540cca26d9cc2e85315b7d6e87826c205ede750ea4dc6cd271413a949491ed1c968dae52c5aa82a420c1bd3d409d2e1b1c71d61ec386b293514e1e9af757a4fb57b40f24c1209eaa1349a8a9869340477c84a814fe85c161e0637c95fede9ba7ca5548d6c88d0287823a56c86e14c99457509213e9fd5fca42eb4b8b6a8a84d8543985f4367bdab571c4716fd778f72bfdcde117e65308f26d638664a025db05da131aec25b5f2264eae1b28a3706849552af352c50bd3c22ec217fbd4476ee686203c999e4bcd259daa23ff12d707e605a25f47d40568c68c1237d0cb63cb39f0ab419724f41f12a3d52d742433be75fb3720c15d8b6b4acc7fa9e57cadc1945c7a10220f84ed2999ad88628a4b8b384c5162b44aa9bd5c53d07ab0e665b66fff0e7e6498e9b8195c881d23bc725975acccd093b2ae315b5390e649af5a4a7912595e6cac56f06a046e1f6e8ed28889cdb4ec817954fc490e809f5497b0cc37d653b127f32a0b969a20abae3016378ebe574156cc0d92a885535324589a4b4d65321f63ec2826f5c4eabd65d34e14dfc1d8dcc8402458785e87f5b2225ec7d8e2585e7b6483861d93a257013d4487e30ad100b52097e4f4f0173afd73e150f960fc4da8c591d2ca4e2594700c6a96ee00767f65f318e3c3c99c9dcdf8d7e8fb86bda7083c00c6351f84394b31931ddcbaef983567f9072d745b89b63a2a3dfecaf8de2216941c8564039c13c9a986598df4f58c31acc55d83fe5215bd1538e91bbbe6061810dfda58d33ca106cd48403e0b42612d08996dc2eb970752e27cc06cfaeadd7e93c39fc5907fdb9be3882f46bb00bf8805c203997044cd5fc43fb3bbedae81d44b3fd9de039c45b1132357fc3a479c86f8cafe77ee48ae7d2a84c65d948ef4e96505fe481343ff523d33aabe7ba6b1a0fe6d7f6bf60a05ddf1a78515c06af3dec79f240c4379a3c4899ac9cae7995b139f91a9c69868622ad4149ac00e974bc6fe374303cb3df6f90ec9e8f391a33b57850d46d7c7673a78d99ee6691c0e1d25a8c41524719ae5d57cd654d42742e1ea5e59fb90fb7d3dd9c3333be59e14e7606e293899e30e064fe3bd314562deae8182bd5dd2414848b56bd8df2f60fe0edc50b6838e231b1399fd954f2f177e610e9737f185bad78bcf8cc329ab4093d28d9925b547525692e0cc0fbd47401779e62040412a7bf0e0ffd7d5419222f77da4cc8232675930ef58db2f9421c8dc2df00b822b24f0e31f73ca8b674deab777ec10220d5639cf7e22c24b3a881ae6712cfc7faeb87d5829ff0958a100f6df7add118dd0d29058e3a007032ac7a0a93096f8ad36a10d97d0390a67ab77c41b0aefa8f9f44791d32308e6f47341f49ccddd3acf8ad8967a06d99773ef0a7acdc7aa5d71315560f8e60136df1e3d2e720b50fc294779ddf91d72c4a4729380003050f252a98c2def60213282d4c759ec9edfdff1419295c7695b2d6e1f85592283f636f7cb1c6f44146727e7f85b96a6bb2b8fc40445167a2c7db0000000000000000000000000000000009141e20282f343b'), False)

if __name__ == "__main__":
    # Run the tests, suppressing automatic sys.exit and collecting the
    # unittest.TestProgram instance returned by unittest.main instead.
    testprogram = unittest.main(exit=False)

    # If any test failed, just exit with failure status.
    if not testprogram.result.wasSuccessful():
        childprocess.wait_for_exit()
        sys.exit(1)

    # But if no tests failed, we have one last check to do: look at
    # the subprocess's return status, so that if Leak Sanitiser
    # detected any memory leaks, the success return status will turn
    # into a failure at the last minute.
    childprocess.check_return_status()
