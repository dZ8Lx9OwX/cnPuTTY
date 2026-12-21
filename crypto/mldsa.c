/*
 * Implementation of ML-DSA, previously known as 'Crystals: Dilithium'.
 */

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <assert.h>

#include "putty.h"
#include "ssh.h"
#include "mldsa.h"
#include "ctsort.h"
#include "mpint.h"

/* ----------------------------------------------------------------------
 * ML-DSA works mainly mod the prime q = 2^23 - 2^13 + 1 = 8380417 =
 * 0x7fe001.
 *
 * That's too large for the smallmoduli.h general reduction mechanism,
 * so we have to do our own thing. Happily, q - 2^23 has a simple
 * structure, making it easy to do miniature Montgomery reduction.
 */

#define Q                        0x7fe001
#define R                       0x2000000
#define INV_MINUS_Q_MOD_R        0x7fdfff
#define R_MOD_Q                    0x7ffc
#define R_SQUARED_MOD_Q           0xbff90
#define ZETA                        0x6d9 /* 512th root of unity */

/*
 * Main Montgomery reduction.
 */
static inline uint32_t monty_reduce_q(uint64_t value)
{
    assert(value < (uint64_t)Q * Q * 4);
    uint64_t adjust = ((value & (R - 1)) * INV_MINUS_Q_MOD_R) & (R-1);
    value += adjust * Q;
    value >>= 25;
    assert(value < Q * 2);
    return value;
}

/*
 * Fully reduce a number mod q, after it's already gone through
 * monty_reduce_q. This requires only a single trial subtraction.
 */
static inline uint32_t fully_reduce_q(uint32_t value)
{
    assert(value < Q * 2);
    uint32_t mask = -(1 & ~((value - Q) >> 31));
    uint32_t final = value - (Q & mask);
    assert(final < Q);
    return final;
}

/*
 * Extract a number completely from Montgomery representation.
 */
static inline uint32_t monty_export_q(uint32_t value)
{
    return fully_reduce_q(monty_reduce_q(value));
}

/* Perform a single Montgomery multiplication. */
static inline uint32_t monty_mul_q(uint32_t a, uint32_t b)
{
    return monty_reduce_q((uint64_t)a * b);
}

/*
 * Import into Montgomery representation, by multiplying by (R^2 mod
 * Q) and then reducing to remove one of the factors of R.
 */
static inline uint32_t monty_import_q(uint32_t value)
{
    return monty_mul_q(R_SQUARED_MOD_Q, value);
}

/*
 * Add two numbers in Montgomery representation, by just adding them
 * (the Montgomery transform is linear) and then reducing mod q by
 * doing a multiplication by (r mod q).
 *
 * Since (r mod q) is quite small, we can tolerate the fact that the
 * result of the addition might be as much as 4q (since numbers in our
 * Montgomery mode aren't fully reduced and might be up to 2q).
 */
static inline uint32_t monty_add_q(uint32_t a, uint32_t b)
{
    return monty_mul_q(a + b, R_MOD_Q);
}

/*
 * Subtract two numbers in Montgomery representation. Since b might be
 * up to 2q-1, we must subtract it from 2q to guarantee a non-negative
 * input to monty_add_q with the same residue as -b.
 */
static inline uint32_t monty_sub_q(uint32_t a, uint32_t b)
{
    return monty_add_q(a, 2*Q - b);
}

/* An extern version of monty_export_q, for testcrypt. */
uint32_t mldsa_export_integer(uint32_t value) { return monty_export_q(value); }

/* ----------------------------------------------------------------------
 * More parameter values, both fixed ones like D and ones that depend
 * on the ML-DSA variant like the matrix dimensions k and l.
 */

#define BITLEN_QM1    23
#define D             13
#define KMAX           8   /* largest value of k used by any parameter set */
#define LMAX           7   /* largest value of l ditto */
#define OMEGAMAX      80   /* largest value of omega */
#define GAMMA1MAXBITS 19   /* largest value of gamma1_bits */

const mldsa_params mldsa_params_44 = {
    .k = 4,
    .l = 4,
    .lambda = 128,
    .gamma1_bits = 17,
    .gamma2 = (Q - 1) / 88,
    .gamma2_helper = (1ULL << 48) / ((Q - 1) / 88 * 2),
    .commit_bitlen = 6, /* (q-1) / 2*gamma2 = 43 is a 6-bit number */
    .omega = 80,
    .tau = 39,
    .eta = 2,
    .priv_bitlen = 3,   /* 2*eta = 4 is a 3-bit number */
    .commitment_hash = &ssh_shake256_32bytes,
};

const mldsa_params mldsa_params_65 = {
    .k = 6,
    .l = 5,
    .lambda = 192,
    .gamma1_bits = 19,
    .gamma2 = (Q - 1) / 32,
    .gamma2_helper = (1ULL << 48) / ((Q - 1) / 32 * 2),
    .commit_bitlen = 4, /* (q-1) / 2*gamma2 = 15 is a 4-bit number */
    .omega = 55,
    .tau = 49,
    .eta = 4,
    .priv_bitlen = 4,   /* 2*eta = 8 is a 4-bit number */
    .commitment_hash = &ssh_shake256_48bytes,
};

const mldsa_params mldsa_params_87 = {
    .k = 8,
    .l = 7,
    .lambda = 256,
    .gamma1_bits = 19,
    .gamma2 = (Q - 1) / 32,
    .gamma2_helper = (1ULL << 48) / ((Q - 1) / 32 * 2),
    .commit_bitlen = 4, /* (q-1) / 2*gamma2 = 15 is a 4-bit number */
    .omega = 75,
    .tau = 60,
    .eta = 2,
    .priv_bitlen = 3,   /* 2*eta = 4 is a 3-bit number */
    .commitment_hash = &ssh_shake256_64bytes,
};

/* ----------------------------------------------------------------------
 * Low-level utility functions.
 */

/* Comparison function for ctsort() which sorts uint16_t by value */
static unsigned uint16_sortfn(const void *a, const void *b, void *ctx)
{
    uint32_t av = *(const uint16_t *)a, bv = *(const uint16_t *)b;
    return (bv - av) >> 31;
}

/* Comparison function for ctsort() which sorts uint32_t by value */
static unsigned uint32_sortfn(const void *a, const void *b, void *ctx)
{
    uint64_t av = *(const uint32_t *)a, bv = *(const uint32_t *)b;
    return (bv - av) >> 63;
}

/* Allocate and free the public matrix */
static uint32_t *mldsa_matrix_alloc(const mldsa_params *params)
{
    return snewn(256 * params->k * params->l, uint32_t);
}
static void mldsa_matrix_free(const mldsa_params *params, uint32_t *matrix)
{
    smemclr(matrix, 256 * params->k * params->l * sizeof(*matrix));
    sfree(matrix);
}

/*
 * Decompose a number mod q as hi * (2*gamma2) + lo, where
 *
 * 2*gamma2 divides q-1, say q-1 = k * 2 * gamma2;
 * 0 <= hi < k;
 * (-gamma2/2) < lo <= (gamma2/2), except that if hi==0 then lo is
 * allowed to exactly equal gamma2/2.
 *
 * For example, if we had q=17 and gamma2=2 then the answers would be:
 *
 *  r   0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16
 * ------------------------------------------------------
 * hi   0  0  0  1  1  1  1  2  2  2  2  3  3  3  3  0  0
 * lo   0 +1 +2 -1  0 +1 +2 -1  0 +1 +2 -1  0 +1 +2 -2 -1
 *
 * where r=15 is the anomalous input that gives the usually forbidden
 * lo=-2.
 *
 * lo is returned mod q, so negative numbers are instead large.
 */
struct decomposed {
    uint32_t hi, lo;
};
static inline struct decomposed mldsa_decompose(
    const mldsa_params *params, uint32_t r)
{
    struct decomposed dc;
    uint32_t roffset = fully_reduce_q(r + params->gamma2);
    dc.hi = ((uint64_t)roffset * params->gamma2_helper) >> 48;
    dc.lo = fully_reduce_q((int32_t)r + Q - dc.hi * (2*params->gamma2));
    return dc;
}

/*
 * Construct the commitment hash ctilde for a signature.
 */
static void mldsa_commithash(const mldsa_params *params, ptrlen mu,
                             const uint32_t *w1, void *output)
{
    ssh_hash *h = ssh_hash_new(params->commitment_hash);
    put_datapl(h, mu);

    for (size_t i = 0; i < params->k; i++) {
        uint32_t buffer = 0, bufbits = 0;

        for (size_t j = 0; j < 256; j++) {
            buffer |= w1[256 * i + j] << bufbits;
            bufbits += params->commit_bitlen;
            if (bufbits >= 8) {
                put_byte(h, buffer);
                buffer >>= 8;
                bufbits -= 8;
            }
        }

        if (bufbits > 0)
            put_byte(h, buffer);
    }

    ssh_hash_final(h, output);
}

/* ----------------------------------------------------------------------
 * Random sampling operations.
 */

/*
 * Helper function for mldsa_matrix() below, generating a value to put
 * in the candidate samples array. A valid candidate has an output
 * value < q in the bottom 23 bits, and its own array index in the top
 * 9 (so that sorting doesn't rearrange the valid samples). A failed
 * candidate is scrubbed to 0xffffffff, so that those all sort to the
 * end.
 */
static inline uint32_t matrix_candidate(ShakeXOF *sx, uint32_t arrayindex)
{
    uint8_t bytes[3];
    /* Generate a uniform 23-bit value */
    shake_xof_read(sx, bytes, 3);
    uint32_t val =
        ((uint32_t)(bytes[2] & 0x7F) << 16) |
        ((uint32_t)bytes[1] << 8) | bytes[0];
    /* Mask to 0xffffffff if it's out of range  */
    val |= -(uint32_t)((val + (0x800000 - Q)) >> 23);
    /* Combine with the array index */
    return val | (arrayindex << 23);
}

/*
 * Generates the k x l matrix A from the random seed rho. Output array
 * should have 256*k*l entries.
 *
 * Generating each matrix entry (a 256-coefficient polynomial derived
 * from a fresh random seed) cannot be done in constant time, because
 * of the rejection sampling. But we can come very, very close, by
 * generating more samples than we need and using a ctsort() to pack
 * the valid ones at the start of the array. We generate enough
 * samples that there's an absurdly tiny probability of not having
 * enough valid ones. Then, if we do fail, we generate another large
 * block in the tail of the array and ctsort() again, repeating until
 * done. This means that the time to generate a matrix element
 * _almost_ never varies, and if it does vary, it varies by a large
 * fixed-size chunk rather than by revealing tiny increments, giving
 * absolutely minimal information about the data.
 *
 * (Although this matrix is a part of the ML-DSA public key, I'm still
 * being careful, because ML-DSA keys and signatures are exchanged
 * over an encrypted channel in SSH when used for user authentication,
 * and public keys are sometimes used as the sole indicator of user
 * identity - e.g. on Github - so they're a thing you want to conceal
 * on the wire.)
 */
void mldsa_gen_matrix(const mldsa_params *params, ptrlen rho, uint32_t *matrix)
{
    assert(rho.len == 32);
    uint8_t rho_augmented[34];
    memcpy(rho_augmented, rho.ptr, 32);
    uint32_t samples[512];

    for (size_t r = 0; r < params->k; r++) {
        rho_augmented[33] = r;
        for (size_t s = 0; s < params->l; s++) {
            rho_augmented[32] = s;
            ShakeXOF *sx = shake128_xof_from_input(
                make_ptrlen(rho_augmented, 34));

            for (size_t j = 0; j < lenof(samples); j++)
                samples[j] = 0xffffffff;

            /* On the first pass, fill the whole array with
             * candidates. Each candidate succeeds with probability
             * q/0x800000 > 0.999. So the expected number of successes
             * in 512 tries - of which we only need 256 - is around
             * 511 and a half! */
            for (size_t j = 0; j < lenof(samples); j++)
                samples[j] = matrix_candidate(sx, j);
            ctsort(samples, lenof(samples), sizeof(*samples),
                   uint32_sortfn, NULL);
            /*
             * Now, if we don't have enough good samples yet, refill
             * the second half of the array and retry.
             */
            while (samples[256] == 0xffffffff) {
                /* First, rewrite the array indices in the top 9 bits
                 * of the elements we have so far. */
                for (size_t j = 0; j < 256; j++) {
                    uint32_t val = samples[j];
                    /* Clear the top 9 bits, unless the whole value is
                     * 0xffffffff */
                    uint32_t mask = -(((uint64_t)val + 1) >> 32);
                    mask &= 0xff800000;
                    samples[j] = (val & 0x7fffff) | (j << 23) | mask;
                }

                /* Now generate a fresh second half of the array. */
                for (size_t j = 256; j < lenof(samples); j++)
                    samples[j] = matrix_candidate(sx, j);

                ctsort(samples, lenof(samples), sizeof(*samples),
                       uint32_sortfn, NULL);
            }
            shake_xof_free(sx);

            /* Now we have at least 256 good samples. Copy them into
             * the output array, clearing the array indices from the top. */
            for (size_t j = 0; j < 256; j++) {
                uint32_t val = samples[j] & 0x7fffff;
                assert(val < Q);
                matrix[(r * params->l + s) * 256 + j] = monty_import_q(val);
            }
        }
    }

    smemclr(samples, sizeof(samples));
}

/*
 * The SampleInBall subroutine from the spec, which makes a single
 * polynomial with coefficients in {0,+-1} and at most tau nonzero
 * entries, used as the 'challenge' c in the signature protocol.
 *
 * This must be done in a way that the signer and verifier agree on,
 * so we have to use the Fisher-Yates shuffle described in the spec,
 * rather than anything that's easier to do in constant time. (I begin
 * to think the ML-DSA spec is really a sequence of puzzle games for
 * constant-time coders.)
 *
 * As above, my strategy is to oversample from the hash function so
 * that we almost certainly have enough samples, winnow them by
 * overwriting invalid ones with a large sentinel value, ctsort() to
 * push the bad entries to the end, and in the unlikely case of
 * failure, generate another large block in the second half of the
 * array so as not to give away exactly how many more entries were
 * needed.
 *
 * Since this is a particularly tricky conversion of a stream of
 * random numbers into output, I separate it further, so that in the
 * 'core' function the randomness comes from calling an unspecified
 * function. That way the test suite can replace the random numbers
 * with values chosen to exercise the edge cases of the algorithm.
 */
void mldsa_gen_challenge_internal(
    const mldsa_params *params,
    void (*rand)(void *ctx, void *output, size_t outlen), void *rand_ctx,
    uint32_t *v)
{
    /* The first 8 bytes from the XOF give the signs of the nonzero entries */
    uint8_t signbuf[8];
    rand(rand_ctx, signbuf, 8);

    /* By my calculations, taking 384 samples reduces the probability
     * of not getting a subsequence meeting the conditions to under
     * 2^-512, even if tau took its maximum value of 64. */
    uint8_t hashbuf[384];
    uint32_t indices[lenof(hashbuf)];

    size_t read_start = 0;
    uint32_t check_addend = params->tau-1;
    while (true) {
        /* Read some data from the XOF */
        rand(rand_ctx, hashbuf + read_start, sizeof(hashbuf) - read_start);
        /* Transcribe it into an array of larger integers, augmented
         * with its array index, but replace with ffffffff if it's invalid */
        for (size_t i = read_start; i < lenof(hashbuf); i++) {
            indices[i] = (i << 8) | hashbuf[i];

            uint32_t this_sample_bad = (hashbuf[i] + check_addend) >> 8;
            /* If check_addend has underflowed then we're done, so
             * treat all further samples as bad too */
            this_sample_bad |= check_addend >> 31;
            this_sample_bad &= 1;

            check_addend -= (1 - this_sample_bad);
            indices[i] |= -this_sample_bad;
        }
        /* Pack the good samples to the beginning of the array */
        ctsort(indices, lenof(indices), sizeof(*indices), uint32_sortfn, NULL);
        /* Are we done? */
        if (check_addend >> 31)
            break;
        /* If not, rewrite the entries so far to have their new array
         * indices at the top, so that the next sort will put further
         * samples after them. */
        for (size_t i = 0; i < params->tau; i++) {
            uint32_t val = indices[i];
            uint32_t mask_if_bad = -(val >> 31);
            indices[i] = (val & 0xFF) | (i << 8) | mask_if_bad;
        }
        /* Start generating new samples at indices[tau] next time, which
         * must be beyond the end of the valid values we have. */
        read_start = params->tau;
    }    

    /*
     * That's generated the set of array indices for use in the F-Y
     * shuffle. To restate the expected validity criteria, these
     * should be 8-bit numbers (although as stored in indices[] they
     * still have junk in their higher bits), such that
     *  - the low byte of indices[0] is at most (256-tau)
     *  - the low byte of indices[1] is at most (256-tau) + 1
     *  - ...
     *  - the low byte of indices[i] is at most (256-tau) + i
     *  - ...
     *  - the low byte of indices[tau-2] is at most (256-tau) + tau-2 = 254
     *  - the low byte of indices[tau-1] is at most 255, i.e. can be anything
     * and each of those bytes is the earliest one in the XOF output
     * stream satisfying its condition after finding all the previous ones.
     *
     * Now we must actually perform a sequence of array manipulations
     * based on those indices. For this we use the simplistic
     * technique of walking the whole array every time we need to
     * operate on a variable-index entry of it: with <64 passes on an
     * array of size 256 that's only 16k iterations.
     */
    for (size_t i = 0; i < 256; i++)
        v[i] = 0;
    for (size_t k = 0; k < params->tau; k++) {
        /* The new value we're generating is generated from the kth
         * bit of signbuf: +1 if it's 0, -1 (or rather Q-1) if it's 1. */
        uint32_t signbit = 1 & (signbuf[k >> 3] >> (k & 7));
        uint32_t signmask = -signbit;
        uint32_t newval = 1 ^ (((Q-1)^1) & signmask);

        size_t i = 256 - params->tau + k;
        size_t j = indices[k] & 0xff;
        assert(j <= i);
        assert(v[i] == 0);

        /*
         * The algorithm is written in terms of doing the following
         * two assignments in sequence:
         *
         *   v[i] = v[j];
         *   v[j] = newval;
         *
         * i is allowed to equal j, but in that situation, v[i] was
         * always zero (because this is the first iteration of the
         * algorithm that can possibly write to it anyway). So it's OK
         * to just loop through the array reading the old value of
         * v[j] and writing the new one, and then _OR_ the old v[j] in
         * to v[i].
         */
        uint32_t old_vj = 0;
        for (size_t m = 0; m <= i; m++) {
            uint32_t mask_if_m_eq_j = -((uint32_t)((m ^ j) - 1) >> 31);
            old_vj |= v[m] & mask_if_m_eq_j;
            v[m] ^= (v[m] ^ newval) & mask_if_m_eq_j;
        }
        v[i] |= old_vj;
    }

    /* Finally, put all of this into Montgomery representation. */
    for (size_t i = 0; i < 256; i++)
        v[i] = monty_import_q(v[i]);

    smemclr(signbuf, sizeof(signbuf));
    smemclr(hashbuf, sizeof(hashbuf));
    smemclr(indices, sizeof(indices));
}

static void shake256_read_wrapper(void *ctx, void *output, size_t outlen)
{
    shake_xof_read((ShakeXOF *)ctx, output, outlen);
}

static void mldsa_gen_challenge(
    const mldsa_params *params, ptrlen rho, uint32_t *v)
{
    ShakeXOF *sx = shake256_xof_from_input(rho);
    mldsa_gen_challenge_internal(params, shake256_read_wrapper, sx, v);
    shake_xof_free(sx);
}

/*
 * Generate a polynomial with small coefficients, to use as one
 * element of the two private-key polynomials. Again, we oversample
 * from the XOF and sort to pack the valid samples to the front.
 */
static void mldsa_gen_privkey_element(const mldsa_params *params, ptrlen rho,
                                      uint32_t *output)
{
    ShakeXOF *sx = shake256_xof_from_input(rho);
    uint8_t hashbuf[500];
    uint16_t samples[lenof(hashbuf) * 2];

    /* Limiting value for the range check (just a key parameter, not secret) */
    uint16_t modulus = 2*params->eta + 1;
    uint16_t range_check_limit = 16 - (16 % modulus);

    size_t read_start = 0;
    while (true) {
        /* Read some data from the XOF */
        shake_xof_read(sx, hashbuf + read_start, sizeof(hashbuf) - read_start);

        /* Copy 4-bit values from that buffer into samples[], each
         * augmented by its array index, and range-checked to replace
         * out-of-range values with 0. */
        for (size_t i = read_start * 2; i < lenof(samples); i++) {
            uint16_t sample = 0xF & (hashbuf[i >> 1] >> (4 * (i & 1)));
            uint16_t out_of_range = (sample + (16 - range_check_limit)) >> 4;
            samples[i] = (i << 4) | sample | -out_of_range;
        }

        /* Sort to push the FFFFs to the end */
        ctsort(samples, lenof(samples), sizeof(*samples), uint16_sortfn, NULL);

        /* If we've got 256 good samples, we're done. Even in the worst
         * case, which is ML-DSA-65 with 9 out of every 16 samples being
         * good, this fails with probability < 2^-256 given the array
         * size above (resulting in 1316 samples on the first pass). */
        if (samples[255] != 0xFFFF)
            break;

        /* If not, rewrite the entries so far to have their new array
         * indices at the top, so that the next sort will put further
         * samples after them. */
        for (size_t i = 0; i < 256; i++) {
            uint16_t val = samples[i];
            uint16_t mask_if_bad = -(val >> 15);
            samples[i] = (val & 0xF) | (i << 4) | mask_if_bad;
        }
        /* Start generating new samples at samples[256] next time, which
         * must be beyond the end of the valid values we have. */
        read_start = 128;   /* the corresponding index into hashbuf */
    }

    /* Now we have 256 good samples at the start of samples[]. If eta
     * = 4, then they're already in the right range {0,...,8} to be
     * adjusted by an offset. But if eta = 2 then they're in the range
     * {0,...,14} where we want {0,...,4}, so we need to reduce mod 5. */
    if (16 / modulus > 1) {
        uint32_t multiplier = 0x10000 / modulus + 1;
        for (size_t i = 0; i < 256; i++) {
            uint16_t sample = samples[i] & 0xF;
            uint16_t quotient = (multiplier * sample) >> 16;
            samples[i] = sample - quotient * modulus;
        }
    } else {
        /* The loop above stripped off the array indices, so do that
         * in the else clause too to keep the next loop simple */
        for (size_t i = 0; i < 256; i++)
            samples[i] &= 0xF;
    }

    /* Now write output, converted into Montgomery form. */
    for (size_t i = 0; i < 256; i++)
        output[i] = monty_import_q(Q + params->eta - samples[i]);

    smemclr(samples, sizeof(samples));
    smemclr(hashbuf, sizeof(hashbuf));
    shake_xof_free(sx);
}

/*
 * Generate a whole pair of private-key vectors. s1 has length l, and
 * s2 has length k.
 */
static void mldsa_gen_privkey_vectors(const mldsa_params *params, ptrlen rho,
                                      uint32_t *s1, uint32_t *s2)
{
    uint8_t rhobuf[66];
    assert(rho.len == 64);
    memcpy(rhobuf, rho.ptr, 64);

    for (size_t r = 0; r < params->l; r++) {
        PUT_16BIT_LSB_FIRST(rhobuf + 64, r);
        mldsa_gen_privkey_element(params, make_ptrlen(rhobuf, 66), s1 + 256*r);
    }

    for (size_t r = 0; r < params->k; r++) {
        PUT_16BIT_LSB_FIRST(rhobuf + 64, params->l + r);
        mldsa_gen_privkey_element(params, make_ptrlen(rhobuf, 66), s2 + 256*r);
    }

    smemclr(rhobuf, sizeof(rhobuf));
}

/*
 * Generate the nonce vector used in a signature, with length l.
 */
static void mldsa_gen_nonce(const mldsa_params *params, ptrlen rho,
                            unsigned index, uint32_t *nonce)
{
    uint8_t rhobuf[66];
    assert(rho.len == 64);
    memcpy(rhobuf, rho.ptr, 64);

    uint8_t hashbuf[32 * (GAMMA1MAXBITS + 1)];
    size_t hashlen = 32 * (params->gamma1_bits + 1);
    assert(params->gamma1_bits <= GAMMA1MAXBITS);

    for (size_t r = 0; r < params->l; r++) {
        PUT_16BIT_LSB_FIRST(rhobuf + 64, index * params->l + r);
        ShakeXOF *sx = shake256_xof_from_input(make_ptrlen(rhobuf, 66));
        shake_xof_read(sx, hashbuf, hashlen);
        shake_xof_free(sx);

        uint32_t buffer = 0, bufbits = 0;
        const uint8_t *p = hashbuf;
        for (size_t i = 0; i < 256; i++) {
            while (bufbits < params->gamma1_bits + 1) {
                assert(p < hashbuf + hashlen);
                buffer |= (uint32_t)*p++ << bufbits;
                bufbits += 8;
            }
            uint32_t val = buffer & ((1 << (params->gamma1_bits + 1)) - 1);
            buffer >>= (params->gamma1_bits + 1);
            bufbits -= (params->gamma1_bits + 1);
            nonce[r * 256 + i] = monty_import_q(
                Q + (1 << params->gamma1_bits) - val);
        }
    }

    smemclr(hashbuf, hashlen);
    smemclr(rhobuf, sizeof(rhobuf));
}

/* ----------------------------------------------------------------------
 * NTT and its inverse.
 */

/*
 * Table of powers of zeta, corresponding to the table in Appendix B
 * of the spec except that
 *  (a) the values are in our Montgomery representation
 *  (b) zetas[0] is 1 (or rather, again, its Montgomery rep), which is
 *      the obviously sensible value. (The NTT algorithm as written in
 *      the spec doesn't actually use it, so Appendix B just didn't
 *      bother to initialise it, but my generation code did.)
 *
 * Generated by the 'mldsa_microtests' auxiliary program (see main()
 * below). So is the definition of the Montgomery-representation
 * multiplicative inverse of 256.
 */
static const uint32_t zetas[256] = {
    0x007ffc,0x08fe8a,0x7d90e3,0x7cd0eb,0x3bf83d,0x67ce43,0x57cf43,0x5bf73d,
    0x55227d,0x553293,0x52e04a,0x00bfe9,0x0b5c75,0x768a37,0x375135,0x593b8b,
    0x28492d,0x101b41,0x5bc80c,0x784f70,0x6fd33c,0x5fc5d6,0x1849f3,0x04be67,
    0x29b4dc,0x1883f6,0x08d30a,0x6781fa,0x4b22e1,0x5de7e9,0x7f5aa5,0x3af9cc,
    0x194c55,0x5feaed,0x33512a,0x3b5cfe,0x7cae0b,0x537d61,0x2ba790,0x51633e,
    0x7a6b6c,0x03a21d,0x6a5296,0x3e98bd,0x006c08,0x32ea15,0x642eae,0x22e6cb,
    0x42bb65,0x29c356,0x62527d,0x26819f,0x415ac9,0x68a46d,0x23c629,0x7453e8,
    0x5802c8,0x65f6b8,0x0a1a9f,0x2d6b31,0x4c640b,0x4f9df9,0x2c343b,0x5295df,
    0x1a814e,0x7eb19a,0x308384,0x668971,0x22caed,0x126594,0x39342c,0x44be60,
    0x0ad6df,0x0e37af,0x0d7fe1,0x09defa,0x7f7ea6,0x518b26,0x1f8922,0x35f660,
    0x0e64a2,0x7ac33e,0x482f8d,0x613a9e,0x5c8e30,0x348209,0x12eeb5,0x7696a9,
    0x7dcc06,0x6cbf43,0x44ee0d,0x08d5d4,0x22eb98,0x2c1e2c,0x1d314b,0x1dccd9,
    0x169438,0x100416,0x68f549,0x78408c,0x00015a,0x41cdee,0x3c0c9b,0x266f4f,
    0x3580d8,0x01ff3d,0x382473,0x3f8cd4,0x1443eb,0x20f150,0x5eff72,0x77b9d1,
    0x1400c9,0x777591,0x3e50ee,0x09c500,0x6c9b3a,0x1ff296,0x7b0967,0x6e0d70,
    0x5b107d,0x1fc7a2,0x3bd833,0x7db491,0x5d8c5e,0x637090,0x288701,0x276b70,
    0x6d2496,0x265e7f,0x2c3bb2,0x087284,0x0d967f,0x05433c,0x609d18,0x5d7bc9,
    0x0b0566,0x792c0c,0x0fd64a,0x236277,0x5f7c92,0x038c46,0x29d0f7,0x21960c,
    0x2212fd,0x661f3d,0x1a1542,0x260f7f,0x7cefe0,0x75b146,0x7bdfaf,0x03ef0e,
    0x5ed441,0x099e36,0x7c1f02,0x7a4360,0x0292b3,0x29e57a,0x6dcd0c,0x3d82c4,
    0x66f0b3,0x73ebc3,0x3ea5db,0x656421,0x1962a6,0x4488c1,0x3926ba,0x5bef33,
    0x1b4ffe,0x673864,0x459f75,0x0f22db,0x6462c3,0x7c0714,0x2f4021,0x3a2235,
    0x67730b,0x4215aa,0x6f34b2,0x6f77b8,0x7686e2,0x4128cb,0x352cd7,0x59c96e,
    0x41c6d2,0x650c83,0x418a3d,0x50c01b,0x1beb3c,0x3919ce,0x7d45a6,0x11bf9b,
    0x2ccdb3,0x6720c2,0x07b04b,0x52c14c,0x7b0f09,0x191178,0x183e3c,0x315bb2,
    0x4bdc73,0x738c95,0x07cb00,0x28bd63,0x6497e3,0x6d72d9,0x280822,0x60747d,
    0x27b88d,0x752cfc,0x4938a8,0x70deba,0x6821bc,0x684cd2,0x44f46a,0x58c4e8,
    0x418e5a,0x63ebf9,0x781355,0x0f583b,0x5b01fa,0x6618f0,0x188903,0x42b859,
    0x439243,0x4759cb,0x6b5b43,0x3ff83c,0x09414a,0x0bdf38,0x192e2c,0x71f1e9,
    0x3ae43b,0x30289a,0x51b47a,0x18344d,0x67b31e,0x4ccb0d,0x25ee8c,0x2481c0,
    0x1b9f4f,0x50a784,0x22ea68,0x769c7b,0x6cea5a,0x7ac371,0x561bb9,0x567e0c,
    0x2fe315,0x54629f,0x31f207,0x20ce2e,0x366aac,0x1824bd,0x49d3ae,0x322fd4,
};
#define INV_256_IN_MONTY_REP 0x81e001

/*
 * Compute the NTT and its inverse, in place, on a single polynomial.
 */

static void mldsa_ntt_poly(uint32_t *w)
{
    size_t m = 0;
    for (size_t len = 128; len > 0; len >>= 1) {
        for (size_t start = 0; start < 256; start += 2*len) {
            uint32_t z = zetas[++m];
            for (size_t j = start; j < start + len; j++) {
                uint32_t t = monty_mul_q(z, w[j + len]);
                w[j + len] = monty_sub_q(w[j], t);
                w[j] = monty_add_q(w[j], t);
            }
        }
    }
}

static void mldsa_ntt_inv_poly(uint32_t *w)
{
    size_t m = 256;
    for (size_t len = 1; len < 256; len <<= 1) {
        for (size_t start = 0; start < 256; start += 2*len) {
            uint32_t z = Q - zetas[--m];
            for (size_t j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = monty_add_q(t, w[j + len]);
                w[j + len] = monty_sub_q(t, w[j + len]);
                w[j + len] = monty_mul_q(z, w[j + len]);
            }
        }
    }
    for (size_t j = 0; j < 256; j++)
        w[j] = monty_mul_q(w[j], INV_256_IN_MONTY_REP);
}

static inline void mldsa_ntt_vector(uint32_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++)
        mldsa_ntt_poly(v + 256*i);
}

static inline void mldsa_ntt_inv_vector(uint32_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++)
        mldsa_ntt_inv_poly(v + 256*i);
}

/* ----------------------------------------------------------------------
 * Linear algebra operations on values in Montgomery+NTT form.
 */

static void mldsa_scale_poly(uint32_t *polyout, uint32_t *polyin,
                             uint32_t scale)
{
    for (size_t i = 0; i < 256; i++)
        polyout[i] = monty_mul_q(polyin[i], scale);
}

static void mldsa_add(uint32_t *out, const uint32_t *a, const uint32_t *b,
                      size_t veclen)
{
    for (size_t i = 0; i < veclen * 256; i++)
        out[i] = monty_add_q(a[i], b[i]);
}

static void mldsa_sub(uint32_t *out, const uint32_t *a, const uint32_t *b,
                      size_t veclen)
{
    for (size_t i = 0; i < veclen * 256; i++)
        out[i] = monty_sub_q(a[i], b[i]);
}

static void mldsa_mul_ntt(uint32_t *out, const uint32_t *a, const uint32_t *b)
{
    for (size_t i = 0; i < 256; i++)
        out[i] = monty_mul_q(a[i], b[i]);
}

static void mldsa_muladd_ntt(
    uint32_t *out, const uint32_t *a, const uint32_t *b)
{
    for (size_t i = 0; i < 256; i++)
        out[i] = monty_add_q(out[i], monty_mul_q(a[i], b[i]));
}

static void mldsa_scale_ntt(uint32_t *vecout, const uint32_t *vecin,
                            const uint32_t *scalar, size_t n)
{
    for (size_t i = 0; i < n; i++)
        mldsa_mul_ntt(vecout + 256*i, vecin + 256*i, scalar);
}

static void mldsa_matmuladd_ntt(
    uint32_t *vecout, const uint32_t *matrix,
    const uint32_t *vecin, size_t outlen, size_t inlen)
{
    for (size_t i = 0; i < outlen; i++) {
        for (size_t j = 0; j < inlen; j++) {
            mldsa_muladd_ntt(vecout + i * 256,
                             matrix + (inlen * i + j) * 256,
                             vecin + j * 256);
        }
    }
}

/* ----------------------------------------------------------------------
 * Public key structure and operations on it.
 */

struct mldsa_pub {
    const mldsa_params *params;

    /* The 32-byte random seed for the public matrix */
    uint8_t rho[32];

    /* An array of k*256 residues mod q giving the public vector t_1.
     * The values are already in Montgomery representation.
     * The 256 coefficients of each vector element are contiguous and
     * in increasing order of degree (constant term first). */
    uint32_t *vector;
};

static struct mldsa_pub *mldsa_pub_alloc(const mldsa_params *params)
{
    struct mldsa_pub *pub = snew_plus(
        struct mldsa_pub, 256 * params->k * sizeof(uint32_t));
    pub->params = params;
    pub->vector = snew_plus_get_aux(pub);
    return pub;
}

static void mldsa_pub_free(struct mldsa_pub *pub)
{
    const mldsa_params *params = pub->params;
    smemclr(pub->vector, 256 * params->k * sizeof(uint32_t));
    smemclr(pub->rho, 32);
    sfree(pub);
}

static inline size_t pubkey_len(const mldsa_params *params)
{
    return 32 + 32 * params->k * (BITLEN_QM1 - D);
}

/*
 * Decode an ML-DSA public key from its binary encoding. On formatting
 * errors, returns false, and does not bother to do so in constant
 * time: no secrets are revealed by observing that the encoding cannot
 * possibly be of _any_ sensible public key.
 */
static bool mldsa_pub_decode(ptrlen str, struct mldsa_pub *pub)
{
    const mldsa_params *params = pub->params;

    if (str.len != pubkey_len(params))
        return false;

    /* The first 32 bytes of the public key are the random seed rho. */
    memcpy(pub->rho, str.ptr, 32);

    /* The rest is the public vector. FIPS 204 describes this in terms
     * of two translations: convert each vector element into a 23-bit
     * string with LSB first, concatenate those, then convert into a
     * byte string by consuming 8 bits at a time also LSB first.
     *
     * (Literally speaking, according to FIPS, each vector element is
     * put through this packed encoding separately. This would matter
     * if the total length was not a multiple of 8 bits. But since
     * each vector element has 256 polynomial coefficients, it is.) */
    uint32_t buffer = 0, bufbits = 0;
    const uint8_t *p = (const uint8_t *)str.ptr + 32;
    for (size_t i = 0; i < 256 * params->k; i++) {
        while (bufbits < BITLEN_QM1 - D) {
            assert(p - (const uint8_t *)str.ptr < str.len);
            buffer |= (uint32_t)*p++ << bufbits;
            bufbits += 8;
        }
        uint32_t val = buffer & ((1 << (BITLEN_QM1 - D)) - 1);
        buffer >>= (BITLEN_QM1 - D);
        bufbits -= (BITLEN_QM1 - D);

        /* Check that the value is within range: it should be in [0,q).
         * If not, the signature is malformed and we should reject it. */
        if (val >= Q)
            return false;

        pub->vector[i] = monty_import_q(val << D);
    }
    assert(p - (const uint8_t *)str.ptr == str.len);
    return true;
}

/*
 * Encode an ML-DSA public key.
 */
static void mldsa_pub_encode(struct mldsa_pub *pub, BinarySink *bs)
{
    const mldsa_params *params = pub->params;

    put_data(bs, pub->rho, 32);

    uint32_t buffer = 0, bufbits = 0;
    for (size_t i = 0; i < 256 * params->k; i++) {
        uint32_t val = monty_export_q(pub->vector[i]) >> D;
        buffer |= val << bufbits;
        bufbits += (BITLEN_QM1 - D);
        while (bufbits >= 8) {
            put_byte(bs, buffer & 0xFF);
            buffer >>= 8;
            bufbits -= 8;
        }
    }
}

/* ----------------------------------------------------------------------
 * Private key structure and operations on it.
 */

struct mldsa_priv {
    const mldsa_params *params;

    /* The 32-byte random seed for the public matrix */
    uint8_t rho[32];

    /* The 32-byte random seed for creating signature nonces */
    uint8_t K[32];

    /* The 64-byte hash of the public key */
    uint8_t tr[64];

    /* The private vectors s1 and s2, of length l*256 and k*256
     * integers each (l and k ring elements). */
    uint32_t *s1, *s2;

    /* The private vector t0, of length k*256. */
    uint32_t *t0;
};

static struct mldsa_priv *mldsa_priv_alloc(const mldsa_params *params)
{
    struct mldsa_priv *priv = snew_plus(
        struct mldsa_priv,
        256 * (2 * params->k + params->l) * sizeof(uint32_t));
    priv->params = params;
    priv->s1 = snew_plus_get_aux(priv);
    priv->s2 = priv->s1 + 256 * params->l;
    priv->t0 = priv->s2 + 256 * params->k;
    return priv;
}

static void mldsa_priv_free(struct mldsa_priv *priv)
{
    const mldsa_params *params = priv->params;
    smemclr(priv->s1, 256 * params->l * sizeof(uint32_t));
    smemclr(priv->s2, 256 * params->k * sizeof(uint32_t));
    smemclr(priv->t0, 256 * params->k * sizeof(uint32_t));
    smemclr(priv, sizeof(priv));
    sfree(priv);
}

static inline size_t privkey_len(const mldsa_params *params)
{
    return 32 + 32 + 64 +
        (32 * (params->l + params->k) * params->priv_bitlen) +
        (32 * params->k * D);
}

/*
 * Encode an ML-DSA private key.
 */
static void mldsa_priv_encode(struct mldsa_priv *priv, BinarySink *bs)
{
    const mldsa_params *params = priv->params;

    put_data(bs, priv->rho, 32);
    put_data(bs, priv->K, 32);
    put_data(bs, priv->tr, 64);

    uint32_t buffer = 0, bufbits = 0;

    /* Encode s1 and s2 in sequence, which is convenient since the
     * private key stores them contiguously (though check that by
     * assertion before relying on it!). */
    assert(priv->s2 == priv->s1 + 256 * params->l);
    uint32_t monty_eta = monty_import_q(params->eta);
    for (size_t i = 0; i < 256 * (params->l + params->k); i++) {
        uint32_t val = monty_export_q(monty_sub_q(monty_eta, priv->s1[i]));
        buffer |= val << bufbits;
        bufbits += params->priv_bitlen;
        while (bufbits >= 8) {
            put_byte(bs, buffer & 0xFF);
            buffer >>= 8;
            bufbits -= 8;
        }
    }

    /* Now encode t0. */
    assert(bufbits == 0);
    for (size_t i = 0; i < 256 * params->k; i++) {
        uint32_t tval = priv->t0[i];
        uint32_t val = fully_reduce_q(Q + (1<<(D-1)) - tval);
        buffer |= val << bufbits;
        bufbits += D;
        while (bufbits >= 8) {
            put_byte(bs, buffer & 0xFF);
            buffer >>= 8;
            bufbits -= 8;
        }
    }
}

static bool mldsa_priv_decode(ptrlen str, struct mldsa_priv *priv)
{
    const mldsa_params *params = priv->params;

    if (str.len != privkey_len(params))
        return false;

    /* The first 128 of the public key are various random seeds. */
    const uint8_t *p = str.ptr;
    memcpy(priv->rho, p, 32); p += 32;
    memcpy(priv->K, p, 32); p += 32;
    memcpy(priv->tr, p, 64); p += 64;

    uint32_t buffer = 0, bufbits = 0;

    /* Decode s1 and s2 in sequence, using contiguity as above. */
    assert(priv->s2 == priv->s1 + 256 * params->l);
    uint32_t monty_eta = monty_import_q(params->eta);
    for (size_t i = 0; i < 256 * (params->l + params->k); i++) {
        while (bufbits < params->priv_bitlen) {
            assert(p - (const uint8_t *)str.ptr < str.len);
            buffer |= (uint32_t)*p++ << bufbits;
            bufbits += 8;
        }
        uint32_t val = buffer & ((1 << params->priv_bitlen) - 1);
        buffer >>= params->priv_bitlen;
        bufbits -= params->priv_bitlen;
        priv->s1[i] = monty_sub_q(monty_eta, monty_import_q(val));
    }

    /* Now decode t0. */
    assert(bufbits == 0);
    for (size_t i = 0; i < 256 * params->k; i++) {
        while (bufbits < D) {
            assert(p - (const uint8_t *)str.ptr < str.len);
            buffer |= (uint32_t)*p++ << bufbits;
            bufbits += 8;
        }
        uint32_t val = buffer & ((1 << D) - 1);
        buffer >>= D;
        bufbits -= D;
        priv->t0[i] = monty_import_q(Q + (1<<(D-1)) - val);
    }

    return true;
}

/* ----------------------------------------------------------------------
 * Signature structure and operations on it.
 *
 * The most difficult part of handling signatures is encoding and
 * decoding the hint vector in constant time: logically it consists of
 * 256*k booleans, but the binary signature encoding instead stores
 * something more like a list of the positions of the ones that are
 * true. Since we might be verifying a signature on secret data and a
 * secret public key - that is, known to us but not necessarily to any
 * old eavesdropper - we must convert between these representations in
 * constant time, which is a fiddly process consisting of a lot of
 * steps of the form "make a list of things to do in the wrong order,
 * ctsort() it, go over the list, sort again to extract the outputs we
 * care about".
 */

struct mldsa_sig {
    const mldsa_params *params;

    /* Commitment hash based on the signed message and the signature nonce. */
    uint8_t *ctilde;

    /* An array of l*256 residues mod q giving the main signature vector z.
     * The values are already in Montgomery representation.
     * The 256 coefficients of each vector element are contiguous and
     * in increasing order of degree (constant term first). */
    uint32_t *z;

    /* An array of k*256 residues mod 2 giving the hint vector h.
     * Each value is stored in a separate uint8_t which is either 0 or 1
     * (there's no real need to bit-pack this little data).
     * The 256 coefficients of each vector element are contiguous and
     * in increasing order of degree (constant term first). */
    uint8_t *h;
};

static struct mldsa_sig *mldsa_sig_alloc(const mldsa_params *params)
{
    size_t ctildelen = params->lambda / 4;
    size_t zlen = 256 * params->l * sizeof(uint32_t);
    size_t hlen = 256 * params->k;
    struct mldsa_sig *sig = snew_plus(
        struct mldsa_sig, zlen + hlen + ctildelen);
    sig->params = params;
    void *aux = snew_plus_get_aux(sig);
    /* Store z first, so that it's correctly aligned */
    sig->z = aux;
    sig->ctilde = (uint8_t *)aux + zlen;
    sig->h = (uint8_t *)aux + ctildelen + zlen;
    return sig;
}

static void mldsa_sig_free(struct mldsa_sig *sig)
{
    const mldsa_params *params = sig->params;
    smemclr(sig->z, 256 * params->l * sizeof(uint32_t));
    smemclr(sig->h, 256 * params->k);
    smemclr(sig->ctilde, params->lambda / 4);
    sfree(sig);
}

static inline size_t sig_len(const mldsa_params *params)
{
    return params->lambda / 4 +
        params->l * 32 * (params->gamma1_bits+1) +
        params->omega + params->k;
}

bool mldsa_hint_encode(const mldsa_params *params, const uint8_t *h,
                       uint8_t *encoded)
{
    /* To encode a hint bit-vector in constant time, start by making
     * an array with an 0xFFFF for each 0 bit, and an index for each 1
     * bit. Then sort so the FFFFs go to the end. */
    uint16_t indices[256 * KMAX];
    for (size_t i = 0; i < 256 * params->k; i++)
        indices[i] = i | -(1 & ~h[i]);
    ctsort(indices, 256 * params->k, sizeof(*indices), uint16_sortfn, NULL);

    /* There had better be at most omega useful values in that array,
     * i.e. the element at position omega needs to be 0xFFFF. If not,
     * fail. (Doesn't need to be in constant time, because this is
     * "fail an assertion" territory.) */
    if (indices[params->omega] != 0xffff)
        return false;

    /* The low bytes of the start of that array give the output
       coefficient indices, except that 0xFFFF has to be turned into
       0. Meanwhile, the high bytes give the current vector index, and
       again, 0xFFFF must become the one-beyond-the-end index. */
    uint16_t prev_vindex = 0;
    uint16_t endposns[KMAX * (OMEGAMAX + 1)];
    for (size_t i = 0; i < params->omega + 1; i++) {
        uint16_t val = indices[i];
        uint16_t mask = -(val >> 15); /* all 1s if the input was */
        encoded[i] = val & ~mask;     /* zero out a value that was ffff */
        uint16_t vindex = val >> 8;   /* extract the high byte */
        vindex ^= mask & (vindex ^ params->k); /* replace with k if ffff */

        for (uint16_t j = 1; j <= params->k; j++) {
            /* Write an entry that marks this location as the end of
             * vector element j, if this is the first value >j */
            uint16_t prevless = -(1 & ((prev_vindex - j) >> 15));
            uint16_t thisless = -(1 & ((vindex - j) >> 15));
            endposns[i * params->k + j - 1] = i | (~prevless | thisless);
        }
        prev_vindex = vindex;
    }
    ctsort(endposns, params->k * (params->omega + 1), sizeof(*endposns),
           uint16_sortfn, NULL);

    /* Now the first k elements of endposns hold the output end positions. */
    for (size_t i = 0; i < params->k; i++)
        encoded[params->omega + i] = endposns[i];

    smemclr(indices, sizeof(indices));
    smemclr(endposns, sizeof(endposns));

    return true;
}

bool mldsa_hint_decode(const mldsa_params *params, const uint8_t *encoded,
                       uint8_t *h)
{
    /*
     * Step 1: use the second list to determine the high-order part of
     * the array index for each element in the first list.
     *
     * We make an array containing 2n for each position listed as the
     * end of a vector element, meaning "increment the vector index",
     * and 2n+1 for _all_ positions, meaning "output the vector
     * index". Then we sort it, interleaving those operations into the
     * order we want to perform them. Then progress along the array
     * tracking the current index, replacing "output" with a copy of
     * the index and "increment" with 0xffff. Then sort again to push
     * the 0xffff to the end. Then we have an array of all the vector
     * indices.
     */
    const uint8_t *endpos_encoded = encoded + params->omega;
    assert(params->omega <= OMEGAMAX);
    assert(params->k <= KMAX);
    uint16_t indices[OMEGAMAX + 1 + KMAX];
    for (size_t i = 0; i < params->k; i++)
        indices[i] = endpos_encoded[i] * 2; /* "increment index" ops */
    for (size_t i = 0; i < params->omega; i++)
        indices[i + params->k] = i * 2 + 1; /* "output index" ops */
    ctsort(indices, params->omega + params->k, sizeof(*indices),
           uint16_sortfn, NULL);
    uint16_t curr_index = 0;
    for (size_t i = 0; i < params->omega + params->k; i++) {
        uint16_t increment = 1 & ~indices[i];
        uint16_t mask = -increment;
        indices[i] = curr_index | mask; /* 0xffff if increment, else index */
        curr_index += increment;
    }
    ctsort(indices, params->omega + params->k, sizeof(*indices),
           uint16_sortfn, NULL);

    /*
     * Step 2: now we have the full array index of every 1 bit, we
     * expand it into the full length of the logical bit vector.
     *
     * We make an array containing a value 2n+1 for each index
     * mentioned and a value 2n for each possible index. Then sort it.
     * Now each 2n+1 (representing a 1 bit we want to keep)
     * immediately follows a 2n that we want to throw away, so
     * overwrite each of those with 0xffff, and then re-sort. Then, in
     * the initial segment of the sorted array, the low bits are the
     * output we want.
     *
     * Trailing zeroes in the omega array will translate to a 2n+1
     * value citing an index (k,0), just beyond the end of the vector.
     * So we must include a 2n entry for that value, to be overwritten
     * by the first 2n+1 value.
     */
    uint16_t onepos[256 * KMAX + OMEGAMAX + 1];
    for (size_t i = 0; i < params->omega; i++)
        onepos[i] = (indices[i] * 256 + encoded[i]) * 2 + 1;
    for (size_t i = 0; i <= 256 * params->k; i++)
        onepos[i + params->omega] = i * 2;
    ctsort(onepos, 256 * params->k + params->omega + 1, sizeof(*onepos),
           uint16_sortfn, NULL);
    for (size_t i = 1; i < 256 * params->k + params->omega + 1; i++)
        onepos[i-1] |= -(onepos[i] & 1);
    ctsort(onepos, 256 * params->k + params->omega + 1, sizeof(*onepos),
           uint16_sortfn, NULL);
    for (size_t i = 0; i < 256 * params->k; i++) {
        assert(onepos[i] >> 1 == i);
        h[i] = onepos[i] & 1;
    }

    smemclr(indices, sizeof(indices));
    smemclr(onepos, sizeof(onepos));

    /* Finally, check whether the encoding of the hint was canonical.
     * All the arrays of indices should be in increasing order, and
     * any unused bytes at the end of the length-omega segment should
     * be 0. We could test each of those properties one by one, but I
     * think we minimise the risk of missing one by simply re-encoding
     * the whole hint vector ourselves, and checking whether it
     * matches our input byte for byte. */
    uint8_t reencoded_hint[OMEGAMAX + KMAX];
    bool reencode_success = mldsa_hint_encode(params, h, reencoded_hint);
    bool success = smemeq(reencoded_hint, encoded, params->omega + params->k);
    smemclr(reencoded_hint, params->omega + params->k);
    return reencode_success && success;
}

static void mldsa_sig_encode(struct mldsa_sig *sig, BinarySink *bs)
{
    const mldsa_params *params = sig->params;

    put_data(bs, sig->ctilde, params->lambda / 4);

    uint32_t buffer = 0, bufbits = 0;

    /* The vector z is stored similarly to the vector in the public
     * key, except that instead of storing the high bits of each
     * value, we store only the low bits, because the coefficients are
     * all small - offset to allow the value stored to be on either
     * side of zero. */
    uint32_t minuend = monty_import_q(1 << params->gamma1_bits);
    for (size_t i = 0; i < 256 * params->l; i++) {
        uint32_t val = monty_export_q(monty_sub_q(minuend, sig->z[i]));
        buffer |= val << bufbits;
        bufbits += params->gamma1_bits + 1;
        while (bufbits >= 8) {
            put_byte(bs, buffer & 0xFF);
            buffer >>= 8;
            bufbits -= 8;
        }
    }

    /* Now encode the signature hint */
    uint8_t hint[OMEGAMAX + KMAX];
    mldsa_hint_encode(params, sig->h, hint);
    put_data(bs, hint, params->omega + params->k);
    smemclr(hint, params->omega + params->k);
}

static bool mldsa_sig_decode(ptrlen str, struct mldsa_sig *sig)
{
    const mldsa_params *params = sig->params;

    if (str.len != sig_len(params))
        return false;

    const uint8_t *p = str.ptr;

    /* ctilde is just binary data */
    memcpy(sig->ctilde, p, params->lambda / 4);
    p += params->lambda / 4;

    /*
     * The coefficients of z are encoded in such a way that they can't
     * possibly decode to a value <= -gamma1 or > gamma1. But in fact
     * they're required to fall within a range slightly smaller than
     * that, which we must check separately.
     *
     * We don't need to check this in constant time. It can be
     * regarded as a pure formatting detail of the signature: anyone
     * can see it from just the bits of the signature, without even
     * knowing the public key or the message.
     */
    int32_t limit = (1 << params->gamma1_bits) - params->tau * params->eta;

    uint32_t buffer = 0, bufbits = 0;
    for (size_t i = 0; i < 256 * params->l; i++) {
        while (bufbits < (params->gamma1_bits + 1) ) {
            assert(p - (const uint8_t *)str.ptr < str.len);
            buffer |= (uint32_t)*p++ << bufbits;
            bufbits += 8;
        }
        uint32_t val = buffer & ((1 << (params->gamma1_bits + 1)) - 1);
        buffer >>= (params->gamma1_bits + 1);
        bufbits -= (params->gamma1_bits + 1);
        int32_t ival = (int32_t)(1 << params->gamma1_bits) - (int32_t)val;
        if (ival >= limit || ival <= -limit)
            return false;
        sig->z[i] = monty_import_q(Q + ival);
    }

    assert(p - (const uint8_t *)str.ptr ==
           str.len - params->omega - params->k);

    /* Now decode the signature hint */
    if (!mldsa_hint_decode(params, p, sig->h))
        return false;

    return true;
}

/* Pure validity check for a formatted signature, exposed for testcrypt */
bool mldsa_sig_decodes_ok(const mldsa_params *params, ptrlen str)
{
    struct mldsa_sig *sig = mldsa_sig_alloc(params);
    bool ok = mldsa_sig_decode(str, sig);
    mldsa_sig_free(sig);
    return ok;
}

/* ----------------------------------------------------------------------
 * Key generation.
 */

void mldsa_keygen_internal(const mldsa_params *params, ptrlen seed,
                           BinarySink *pk, BinarySink *sk)
{
    struct mldsa_priv *priv = mldsa_priv_alloc(params);
    struct mldsa_pub *pub = mldsa_pub_alloc(params);

    uint8_t rhoprime[64];

    /* Expand the input seed into the 3 subsidiary keys */
    {
        uint8_t fullseed[34];
        assert(seed.len == 32);
        memcpy(fullseed, seed.ptr, 32);
        fullseed[32] = params->k;
        fullseed[33] = params->l;
        ShakeXOF *sx = shake256_xof_from_input(make_ptrlen(fullseed, 34));
        shake_xof_read(sx, priv->rho, 32);
        shake_xof_read(sx, rhoprime, sizeof(rhoprime));
        shake_xof_read(sx, priv->K, 32);
        shake_xof_free(sx);
        smemclr(fullseed, sizeof(fullseed));
    }

    uint32_t *matrix = mldsa_matrix_alloc(params);
    mldsa_gen_matrix(params, make_ptrlen(priv->rho, 32), matrix);

    mldsa_gen_privkey_vectors(params, make_ptrlen(rhoprime, 64),
                              priv->s1, priv->s2);

    /* Make the matrix product A * s1, by NTTing a spare copy of s1 */
    {
        uint32_t s1copy[LMAX * 256];
        memcpy(s1copy, priv->s1, params->l * 256 * sizeof(*s1copy));
        mldsa_ntt_vector(s1copy, params->l);
        memset(pub->vector, 0, params->k * 256 * sizeof(*pub->vector));
        mldsa_matmuladd_ntt(pub->vector, matrix, s1copy, params->k, params->l);
        mldsa_ntt_inv_vector(pub->vector, params->k);
        smemclr(s1copy, params->l * 256 * sizeof(*s1copy));
    }

    /* Add s2 to that product, making the full vector t */
    mldsa_add(pub->vector, pub->vector, priv->s2, params->k);

    /* Split up t into public t1 and private t0, by rounding at D bits */
    for (size_t i = 0; i < params->k * 256; i++) {
        uint32_t rplus = monty_export_q(pub->vector[i]);
        uint32_t r0 = -rplus & ((1<<D) - 1);
        r0 -= (r0 & (1<<(D-1))) << 1;
        r0 = -r0;
        pub->vector[i] = monty_import_q(rplus - r0);
        priv->t0[i] = fully_reduce_q(Q + r0);
    }

    /* Copy rho into the public key, or it will encode wrong */
    memcpy(pub->rho, priv->rho, 32);

    /* Encode the public key into a local buffer */
    char pkbuf[MLDSA_MAX_PUBKEY_LEN];
    buffer_sink bs[1];
    buffer_sink_init(bs, pkbuf, sizeof(pkbuf));
    mldsa_pub_encode(pub, BinarySink_UPCAST(bs));
    ptrlen pkpl = buffer_sink_data(bs);

    /* And write it to the output sink */
    put_datapl(pk, pkpl);

    /* Hash the public key, completing the private key */
    hash_simple(&ssh_shake256_64bytes, pkpl, priv->tr);

    /* Encode the private key */
    mldsa_priv_encode(priv, sk);

    smemclr(pkbuf, pkpl.len);
    smemclr(rhoprime, sizeof(rhoprime));
    mldsa_priv_free(priv);
    mldsa_pub_free(pub);
    mldsa_matrix_free(params, matrix);
}

/* ----------------------------------------------------------------------
 * Signing.
 */

struct mldsa_sign_context {
    struct mldsa_priv *priv;
    uint32_t *matrix;
    uint32_t *all_vectors;
    size_t all_vectors_total_size;
    uint32_t *y, *yntt, *w, *w1, *c, *cs1, *cs2, *ct0, *wmcs2;
    strbuf *mu;
    strbuf *rhodblprime;
    struct mldsa_sig *sig;
    unsigned valid;
};

mldsa_sign_context *mldsa_sign_setup(
    const mldsa_params *params, ptrlen sk, ptrlen mu, ptrlen seed)
{
    mldsa_sign_context *ctx = snew(mldsa_sign_context);
    ctx->priv = mldsa_priv_alloc(params);
    ctx->matrix = mldsa_matrix_alloc(params);
    ctx->mu = strbuf_new_nm();
    ctx->rhodblprime = strbuf_new_nm();
    ctx->sig = mldsa_sig_alloc(params);
    ctx->all_vectors_total_size = 256 * (
        params->l +        /* y */
        params->l +        /* yntt */
        params->k +        /* w */
        params->k +        /* w1 */
        1 +                /* c */
        params->l +        /* cs1 */
        params->k +        /* cs2 */
        params->k +        /* ct0 */
        params->k +        /* wmcs2 */
        0);                /* end of list */
    ctx->all_vectors = snewn(ctx->all_vectors_total_size, uint32_t);

    uint32_t *p = ctx->all_vectors;
    ctx->y = p; p += 256 * params->l;
    ctx->yntt = p; p += 256 * params->l;
    ctx->w = p; p += 256 * params->k;
    ctx->w1 = p; p += 256 * params->k;
    ctx->c = p; p += 256;
    ctx->cs1 = p; p += 256 * params->l;
    ctx->cs2 = p; p += 256 * params->k;
    ctx->ct0 = p; p += 256 * params->k;
    ctx->wmcs2 = p; p += 256 * params->k;
    assert(p == ctx->all_vectors + ctx->all_vectors_total_size);

    if (!mldsa_priv_decode(sk, ctx->priv)) {
        mldsa_sign_cleanup(ctx);
        return NULL;
    }

    mldsa_gen_matrix(params, make_ptrlen(ctx->priv->rho, 32), ctx->matrix);

    mldsa_ntt_vector(ctx->priv->s1, params->l);
    mldsa_ntt_vector(ctx->priv->s2, params->k);
    mldsa_ntt_vector(ctx->priv->t0, params->k);

    put_datapl(ctx->mu, mu);

    ssh_hash *h = ssh_hash_new(&ssh_shake256_64bytes);
    put_data(h, ctx->priv->K, 32);
    put_datapl(h, seed);
    put_datapl(h, mu);
    ssh_hash_final(h, strbuf_append(ctx->rhodblprime, 64));

    return ctx;
}

unsigned mldsa_sign_attempt(mldsa_sign_context *ctx, unsigned index)
{
    const mldsa_params *params = ctx->priv->params;

    ctx->valid = 0;
    if ((index+1) * params->l > (1<<16))
        return 2;            /* index will overflow during this try */

    /* Generate the nonce vector y */
    mldsa_gen_nonce(params, ptrlen_from_strbuf(ctx->rhodblprime),
                    index, ctx->y);

    /* Multiply it by our matrix (preserving the not-NTT version for later) */
    memset(ctx->w, 0, params->k * 256 * sizeof(uint32_t));
    memcpy(ctx->yntt, ctx->y, 256 * params->l * sizeof(uint32_t));
    mldsa_ntt_vector(ctx->yntt, params->l);
    mldsa_matmuladd_ntt(ctx->w, ctx->matrix, ctx->yntt, params->k, params->l);
    mldsa_ntt_inv_vector(ctx->w, params->k);

    /* Round to the high bits */
    for (size_t i = 0; i < params->k * 256; i++) {
        struct decomposed dc = mldsa_decompose(
            params, monty_export_q(ctx->w[i]));
        ctx->w1[i] = dc.hi;
    }

    /* Calculate the commitment hash */
    mldsa_commithash(params, ptrlen_from_strbuf(ctx->mu),
                     ctx->w1, ctx->sig->ctilde);

    /* Create the challenge from that hash */
    mldsa_gen_challenge(params, make_ptrlen(
                            ctx->sig->ctilde, params->lambda / 4), ctx->c);
    mldsa_ntt_poly(ctx->c);

    /* Multiply the private vectors by the challenge */
    mldsa_scale_ntt(ctx->cs1, ctx->priv->s1, ctx->c, params->l);
    mldsa_scale_ntt(ctx->cs2, ctx->priv->s2, ctx->c, params->k);
    mldsa_scale_ntt(ctx->ct0, ctx->priv->t0, ctx->c, params->k);
    mldsa_ntt_inv_vector(ctx->cs1, params->l);
    mldsa_ntt_inv_vector(ctx->cs2, params->k);
    mldsa_ntt_inv_vector(ctx->ct0, params->k);

    /* Set valid to true; we'll set it to false if any of the
     * following range checks fails. */
    ctx->valid = 1;

    uint32_t limit;

    /* Construct the response value z for the signature, and check its
     * bits to see if they're in the valid range */
    limit = (1 << params->gamma1_bits) - params->tau * params->eta - 1;
    mldsa_add(ctx->sig->z, ctx->y, ctx->cs1, params->l);
    for (size_t i = 0; i < params->l * 256; i++) {
        uint32_t zval = monty_export_q(ctx->sig->z[i]);
        uint32_t offset = fully_reduce_q(zval + limit);
        uint32_t top_bit_set_if_ok = offset - (2*limit + 1);
        ctx->valid &= top_bit_set_if_ok >> 31;
    }

    /* Subtract cs2 from w, and check the low bits to see if they're
     * in _their_ valid range */
    mldsa_sub(ctx->wmcs2, ctx->w, ctx->cs2, params->k);
    limit = params->gamma2 - params->tau * params->eta - 1;
    for (size_t i = 0; i < params->k * 256; i++) {
        uint32_t val = monty_export_q(ctx->wmcs2[i]);
        struct decomposed dc = mldsa_decompose(params, val);
        uint32_t offset = fully_reduce_q(dc.lo + limit);
        uint32_t top_bit_set_if_ok = offset - (2*limit + 1);
        ctx->valid &= top_bit_set_if_ok >> 31;
    }

    /* Range-check ct0 as well */
    limit = params->gamma2 - 1;
    for (size_t i = 0; i < params->k * 256; i++) {
        uint32_t tval = monty_export_q(ctx->ct0[i]);
        uint32_t offset = fully_reduce_q(tval + limit);
        uint32_t top_bit_set_if_ok = offset - (2*limit + 1);
        ctx->valid &= top_bit_set_if_ok >> 31;
    }

    /* Make the hint vector, and count up its nonzero entries */
    uint32_t nonzero_hint_entries = 0;
    for (size_t i = 0; i < params->k * 256; i++) {
        uint32_t ct0val = monty_export_q(ctx->ct0[i]);
        uint32_t wmcs2val = monty_export_q(ctx->wmcs2[i]);
        uint32_t r = fully_reduce_q(wmcs2val + ct0val);
        uint32_t z = fully_reduce_q(Q - ct0val);
        struct decomposed r_dc = mldsa_decompose(params, r);
        struct decomposed z_dc = mldsa_decompose(params, fully_reduce_q(r+z));
        uint32_t diff = r_dc.hi ^ z_dc.hi;
        assert(!(diff >> 31));
        uint32_t hint_bit = (diff + 0x7fffffff) >> 31;
        ctx->sig->h[i] = hint_bit;
        nonzero_hint_entries += hint_bit;
    }

    /* Final validity check: need at most omega nonzero hint bits */
    {
        uint32_t top_bit_set_if_ok = nonzero_hint_entries - (params->omega+1);
        ctx->valid &= top_bit_set_if_ok >> 31;
    }

    return ctx->valid;
}

void mldsa_sign_signature(mldsa_sign_context *ctx, BinarySink *bs)
{
    assert(ctx->valid && "Never call mldsa_sign_signature if attempt failed");
    mldsa_sig_encode(ctx->sig, bs);
}

void mldsa_sign_cleanup(mldsa_sign_context *ctx)
{
    const mldsa_params *params = ctx->priv->params;
    mldsa_priv_free(ctx->priv);
    mldsa_matrix_free(params, ctx->matrix);
    smemclr(ctx->all_vectors, ctx->all_vectors_total_size * sizeof(uint32_t));
    sfree(ctx->all_vectors);
    strbuf_free(ctx->mu);
    strbuf_free(ctx->rhodblprime);
    mldsa_sig_free(ctx->sig);
    sfree(ctx);
}

unsigned mldsa_sign_internal_mu(const mldsa_params *params, ptrlen sk,
                                ptrlen mu, ptrlen seed, BinarySink *out)
{
    mldsa_sign_context *ctx = mldsa_sign_setup(params, sk, mu, seed);
    if (!ctx)
        return 0;

    unsigned result;
    for (unsigned index = 0;; index++) {
        result = mldsa_sign_attempt(ctx, index);
        if (result != 0)
            break;
    }

    if (result == 1)
        mldsa_sign_signature(ctx, out);
    mldsa_sign_cleanup(ctx);
    return result;
}

unsigned mldsa_sign_internal_msg(const mldsa_params *params, ptrlen sk,
                                 ptrlen *messageparts, size_t nmessageparts,
                                 ptrlen seed, BinarySink *out)
{
    /* Hash tr with the formatted message to make mu. Unlike in
     * verification, we don't have to make tr itself by hashing the
     * public key: it's stored at bytes [64,128) of the private key
     * string. */
    if (sk.len < 128)
        return 0; /* prevent overread before priv_decode catches this */
    uint8_t mu[64];
    ssh_hash *h = ssh_hash_new(&ssh_shake256_64bytes);
    put_data(h, (const char *)sk.ptr + 64, 64);
    for (size_t i = 0; i < nmessageparts; i++)
        put_datapl(h, messageparts[i]);
    ssh_hash_final(h, mu);

    unsigned toret = mldsa_sign_internal_mu(
        params, sk, make_ptrlen(mu, 64), seed, out);

    smemclr(mu, sizeof(mu));
    return toret;
}

unsigned mldsa_sign_external_with_seed(const mldsa_params *params, ptrlen sk,
                                       ptrlen message, ptrlen context,
                                       ptrlen seed, BinarySink *out)
{
    assert(context.len <= 255 && "Context length doesn't fit in a byte");
    uint8_t context_len = context.len;

    ptrlen messageparts[4];
    messageparts[0] = PTRLEN_LITERAL("\0"); /* not pre-hashed */
    messageparts[1] = make_ptrlen(&context_len, 1);
    messageparts[2] = context;
    messageparts[3] = message;

    return mldsa_sign_internal_msg(params, sk, messageparts, 4, seed, out);
}

void mldsa_sign_external(const mldsa_params *params, ptrlen sk,
                         ptrlen message, ptrlen context, BinarySink *out)
{
    /* Get some random input to the signing process, if we can, but
     * it's OK to fall back to deterministic signing if no randomness
     * is available */
    uint8_t seed[32];
    if (!random_try_read(seed, 32))
        memset(seed, 0, 32);

    /* Do the signing */
    while (true) {
        unsigned ok = mldsa_sign_external_with_seed(
            params, sk, message, context, make_ptrlen(seed, 32), out);
        if (ok)
            break;

        /*
         * In principle, it's possible for signing to fail, because
         * the attempt counter is marshalled into only a 16-bit field
         * in the hash preimage in mldsa_gen_nonce(). So if you get
         * very unlucky it can run out.
         *
         * The ML-DSA spec doesn't discuss this at all that I could
         * see; certainly the ML-DSA.Sign_internal algorithm has no
         * check or handler for index overflow, as if it just assumes
         * you can keep incrementing kappa forever. I assume that the
         * probability of this happening is so absurdly small they
         * felt it wasn't important, although in other situations
         * (e.g. the optional limits on number of retries for
         * rejection sampling) they do at least state _that_ there's a
         * tiny probability of some kind of a disaster, and what they
         * think it is.
         *
         * This implementation will detect a counter overflow and
         * return failure. In that situation we have some fallback
         * handling: try again with a fresh random seed.
         */
        if (!random_try_read(seed, 32)) {
            /*
             * Or, if we can't do that, increment the existing seed as
             * if it were a large integer.
             */
            uint32_t carry = 1;
            for (size_t i = 0; i < 32; i++) {
                carry += seed[i];
                seed[i] = carry & 0xFF;
                carry >>= 8;
            }
        }
    }

    smemclr(seed, 32);
}

/* ----------------------------------------------------------------------
 * Signature verification.
 */

unsigned mldsa_verify_internal_mu(const mldsa_params *params, ptrlen pkstr,
                                  ptrlen mu, ptrlen sigstr)
{
    struct mldsa_pub *pub = NULL;
    struct mldsa_sig *sig = NULL;

    /* Decoding failures due to illegal formatting need not be spotted
     * in constant time */
    pub = mldsa_pub_alloc(params);
    sig = mldsa_sig_alloc(params);
    if (!mldsa_pub_decode(pkstr, pub) || !mldsa_sig_decode(sigstr, sig)) {
        mldsa_pub_free(pub);
        mldsa_sig_free(sig);
        return 0;
    }

    uint32_t *matrix = mldsa_matrix_alloc(params);
    mldsa_gen_matrix(params, make_ptrlen(pub->rho, 32), matrix);

    uint32_t c[256];
    mldsa_gen_challenge(params, make_ptrlen(
                            sig->ctilde, params->lambda / 4), c);

    /* Do the main linear algebra calculation. It's OK to overwrite
     * elements of the decoded pub and sig, because we'll throw them
     * away again at the end of this function. */
    mldsa_ntt_vector(sig->z, params->l);
    mldsa_ntt_poly(c);
    mldsa_ntt_vector(pub->vector, params->k);
    mldsa_scale_poly(c, c, Q - R_MOD_Q);  /* negate c */
    mldsa_scale_ntt(pub->vector, pub->vector, c, params->k);
    mldsa_matmuladd_ntt(pub->vector, matrix, sig->z, params->k, params->l);
    mldsa_ntt_inv_vector(pub->vector, params->k);

    /* Apply the hint. */
    uint32_t m = (Q - 1) / (2 * params->gamma2); /* 88 or 32; not secret */
    for (size_t i = 0; i < 256 * params->k; i++) {
        uint32_t r = monty_export_q(pub->vector[i]);
        uint32_t h = sig->h[i];
        struct decomposed dc = mldsa_decompose(params, r);

        /* Decide whether this hint bit means add or subtract 1 */
        uint32_t r0_negative = (uint32_t)(Q/2 - dc.lo) >> 31;
        uint32_t addend = 1 ^ ((1 ^ (m-1)) & -r0_negative);
        addend &= -h;

        /* Apply it */
        uint32_t r1_adjusted = dc.hi + addend;
        assert(r1_adjusted < m*2);
        uint32_t mask = -(1 & ~((r1_adjusted - m) >> 31));
        r1_adjusted -= (m & mask);
        assert(r1_adjusted < Q);

        pub->vector[i] = r1_adjusted;
    }

    uint8_t ctilde_reconstructed[64];
    assert(params->commitment_hash->hlen <= sizeof(ctilde_reconstructed));
    mldsa_commithash(params, mu, pub->vector, ctilde_reconstructed);

    /* And now the signature is valid if our reconstructed version of
     * ctilde matches the one we received. */
    unsigned ok = smemeq(sig->ctilde, ctilde_reconstructed,
                         params->commitment_hash->hlen);

    smemclr(c, sizeof(c));
    smemclr(ctilde_reconstructed, params->commitment_hash->hlen);
    mldsa_pub_free(pub);
    mldsa_sig_free(sig);
    mldsa_matrix_free(params, matrix);

    return ok;
}

unsigned mldsa_verify_internal_msg(const mldsa_params *params, ptrlen pkstr,
                                   ptrlen *messageparts, size_t nmessageparts,
                                   ptrlen sigstr)
{
    /* Hash the public key to make 'tr' */
    uint8_t tr[64];
    ssh_hash *h = ssh_hash_new(&ssh_shake256_64bytes);
    put_datapl(h, pkstr);
    ssh_hash_final(h, tr);

    /* Hash tr with the formatted message to make mu */
    uint8_t mu[64];
    h = ssh_hash_new(&ssh_shake256_64bytes);
    put_data(h, tr, 64);
    for (size_t i = 0; i < nmessageparts; i++)
        put_datapl(h, messageparts[i]);
    ssh_hash_final(h, mu);

    unsigned toret = mldsa_verify_internal_mu(
        params, pkstr, make_ptrlen(mu, 64), sigstr);

    smemclr(tr, sizeof(tr));
    smemclr(mu, sizeof(mu));
    return toret;
}

unsigned mldsa_verify_external(const mldsa_params *params, ptrlen pkstr,
                               ptrlen message, ptrlen context, ptrlen sigstr)
{
    assert(context.len <= 255 && "Context length doesn't fit in a byte");
    uint8_t context_len = context.len;

    ptrlen messageparts[4];
    messageparts[0] = PTRLEN_LITERAL("\0"); /* not pre-hashed */
    messageparts[1] = make_ptrlen(&context_len, 1);
    messageparts[2] = context;
    messageparts[3] = message;

    return mldsa_verify_internal_msg(params, pkstr, messageparts, 4, sigstr);
}

/* ----------------------------------------------------------------------
 * SSH integration, as a set of hybrids between ML-DSA and elliptic
 * curve signature algorithms.
 *
 * The general hybridisation scheme is given in RFC 10073 (specific to
 * ML-DSA). In brief:
 *
 *  - a hybrid public key is just the concatenation of the ML-DSA
 *    public key (which has fixed size) and some ECC public key
 *
 *  - a hybrid private key doesn't store the ML-DSA private key at
 *    all, but rather, the 32-byte random seed from which it was
 *    generated by mldsa_keygen_internal. The ECC private key is
 *    concatenated to that. So the ML-DSA key must be regenerated from
 *    that seed on each use. (But that's fine, because keygen is fast
 *    and also can't fail.)
 *
 *  - a hybrid signature is the concatenation of two signatures (again
 *    the ML-DSA one comes first and have fixed size). But they're not
 *    signatures on the original input message. Instead they are
 *    signatures on a block of data consisting of
 *     + the string "CompositeAlgorithmSignatures2025" (with no prefix
 *       length field or terminator of any kind)
 *     + another string (again with no length or terminator)
 *       describing the pair of algorithms, e.g.
 *        - "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
 *        - "COMPSIG-MLDSA44-Ed25519-SHA512"
 *     + a Pascal-style string (one-byte prefix length, hence limited
 *       to 255 bytes of data) giving 'context' for the signature; in
 *       our case this is always empty
 *     + a SHA-512 hash of the original message (as specified in the
 *       COMPSIG description string above).
 *  - when signing that block of data with ML-DSA, we reuse the
 *    "COMPSIG-FOO" string shown above as the context parameter to
 *    mldsa_sign_external.
 *
 * For SSH use, we add the usual SSH wrapping around this, so that
 * each of the public key and signature consists of an SSH string
 * giving the SSH algorithm name, then another string containing the
 * format described above.
 */

#ifndef MICROTESTS   /* don't inflict dependencies of ecc-ssh.c on microtest */

struct ssh_mldsa_extra {
    const mldsa_params *mldsa_params;
    const ssh_keyalg *trad_alg;
    const char *alg_desc;
    const char *compsig_id;
    const ssh_hashalg *compsig_hash;

    /* The public keys, private keys and signatures for the trad
     * algorithm aren't stored in the same full forms the trad
     * algorithm would normally use, but instead as some kind of
     * abbreviated form which at least omits the SSH algorithm id
     * string at the front, and inconsistently also omits an extra
     * layer of string wrapping. These functions convert back and
     * forth. */
    void (*hybrid2pure_pub)(ptrlen pub_suffix, BinarySink *bs);
    void (*hybrid2pure_sig)(ptrlen sig_suffix, BinarySink *bs);
    void (*hybrid2pure_priv_openssh)(BinarySource *privsrc, BinarySink *bs);
    ptrlen (*pure2hybrid_pub)(ptrlen pub);
    ptrlen (*pure2hybrid_sig)(ptrlen sig);
    void (*pure2hybrid_priv_openssh)(BinarySource *privsrc, BinarySink *bs);
};

struct ssh_mldsa_hybrid_key {
    strbuf *mldsa_pub;                 /* always present */
    strbuf *mldsa_keygen_seed;         /* present if we have the private key */
    ssh_key *trad;                     /* may or may not have a private key */
    ssh_key sshk;
};

static void rfc10073_message_representative(
    const struct ssh_mldsa_extra *extra, ptrlen message, BinarySink *bs)
{
    put_dataz(bs, "CompositeAlgorithmSignatures2025");
    put_dataz(bs, extra->compsig_id);
    put_pstring(bs, ""); /* empty context string */

    char hashbuf[MAX_HASH_LEN];
    hash_simple(extra->compsig_hash, message, hashbuf);
    put_data(bs, hashbuf, extra->compsig_hash->hlen);
    smemclr(hashbuf, extra->compsig_hash->hlen);
}

static void p384_hybrid2pure_pub(ptrlen pub_suffix, BinarySink *bs)
{
    /*
     * The data stored in the hybrid public key for P384 is just an
     * SSH string containing the public curve point. To make that into
     * a full public key acceptable to ssh_key_new_pub we must prefix
     * two further fixed strings: the SSH algorithm name and then
     * repeat the curve name.
     */
    put_stringz(bs, "ecdsa-sha2-nistp384");
    put_stringz(bs, "nistp384");
    put_datapl(bs, pub_suffix);
}

static void p384_hybrid2pure_sig(ptrlen sig_suffix, BinarySink *bs)
{
    /*
     * The data stored in the hybrid signature must be wrapped up into
     * an SSH string, and prefixed with the algorithm name.
     */
    put_stringz(bs, "ecdsa-sha2-nistp384");
    put_stringpl(bs, sig_suffix);
}

static void p384_hybrid2pure_priv_openssh(
    BinarySource *privsrc, BinarySink *bs)
{
    /*
     * The data in the hybrid private key is a single mp_int giving
     * the private exponent. Here we don't need to worry about it
     * being an mp_int; we can just treat it as an opaque string.
     */
    ptrlen exponent = get_string(privsrc);
    put_stringpl(bs, exponent);
}

static ptrlen p384_pure2hybrid_pub(ptrlen pub)
{
    /* Invert p384_hybrid2pure_pub: just strip two strings off the front. */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, pub);
    get_string(src);                   /* algorithm name */
    get_string(src);                   /* curve name */
    return get_data(src, get_avail(src)); /* return the rest */
}

static ptrlen p384_pure2hybrid_sig(ptrlen sig)
{
    /* Invert p384_hybrid2pure_sig: strip one string and return the next. */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, sig);
    get_string(src);                   /* algorithm name */
    return get_string(src);            /* main signature */
}

static void p384_pure2hybrid_priv_openssh(
    BinarySource *privsrc, BinarySink *bs)
{
    /* This is the same as p384_hybrid2pure_priv_openssh, because
     * we're just moving a single SSH-encoded string from A to B */
    ptrlen exponent = get_string(privsrc);
    put_stringpl(bs, exponent);
}

static void ed25519_hybrid2pure_pub_or_sig(ptrlen suffix, BinarySink *bs)
{
    /*
     * The data stored in the hybrid public key _or_ signature must be
     * wrapped up into an SSH string, and prefixed with the algorithm
     * name.
     */
    put_stringz(bs, "ssh-ed25519");
    put_stringpl(bs, suffix);
}

static void ed25519_hybrid2pure_priv_openssh(
    BinarySource *privsrc, BinarySink *bs)
{
    /* The Ed25519 private key data is just 32 raw bytes (not the
     * actual exponent, but hashed to generate it). Wrap it up as a
     * string. */
    ptrlen data = get_data(privsrc, 32);
    put_stringpl(bs, data);
}

static ptrlen ed25519_pure2hybrid_pub_or_sig(ptrlen data)
{
    /* Invert ed25519_hybrid2pure_pub_or_sig: strip one string and
     * return the next. */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, data);
    get_string(src);                   /* algorithm name */
    return get_string(src);            /* main signature */
}

static void ed25519_pure2hybrid_priv_openssh(
    BinarySource *privsrc, BinarySink *bs)
{
    /*
     * The Ed25519 private key data is a string in our representation,
     * but 32 bare bytes in the OpenSSH hybrid private key material.
     *
     * In case data.len somehow manages not to be 32 bytes long, we
     * take care re-emitting it, truncating or zero-padding as
     * necessary.
     */
    ptrlen data = get_string(privsrc);
    const uint8_t *p = (const uint8_t *)data.ptr;
    for (size_t i = 0; i < 32; i++) {
        uint8_t byte = i < data.len ? p[i] : 0;
        put_byte(bs, byte);
    }
}

/* Key generation API for use in PuTTYgen. This isn't complicated
 * enough to need to move out into the separate 'keygen' library,
 * because all we need to do is get a random seed and run
 * mldsa_keygen_internal. So it's easier to just keep it here, and be
 * passed in the trad key as a parameter. */
ssh_key *mldsa_generate(const ssh_keyalg *self, ssh_key *trad_key)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)self->extra;

    assert(trad_key->vt == extra->trad_alg);

    struct ssh_mldsa_hybrid_key *hk = snew(struct ssh_mldsa_hybrid_key);
    memset(hk, 0, sizeof(*hk));
    hk->sshk.vt = self;

    hk->mldsa_pub = strbuf_new_nm();
    hk->mldsa_keygen_seed = strbuf_new_nm();
    random_read(strbuf_append(hk->mldsa_keygen_seed, 32), 32);
    null_sink ns[1];
    null_sink_init(ns);
    mldsa_keygen_internal(
        extra->mldsa_params, ptrlen_from_strbuf(hk->mldsa_keygen_seed),
        BinarySink_UPCAST(hk->mldsa_pub), BinarySink_UPCAST(ns));

    hk->trad = trad_key;

    return &hk->sshk;
}

/* Shared code between new_pub and new_priv_openssh, which makes the
 * public parts of the key structure given just the inner string of
 * the public key data (the one which consists of the ML-DSA public
 * key unwrapped, followed by a trad suffix). Also, if trad_priv is
 * not NULL, then it contains the private half of the trad key. */
static ssh_key *mldsa_hybrid_new_innermost(
    const ssh_keyalg *self, ptrlen inner, const ptrlen *trad_priv)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)self->extra;

    /* Separate the inner layer into the two component public keys */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, inner);
    size_t mldsa_pub_len = pubkey_len(extra->mldsa_params);
    ptrlen mldsa_pubstr = get_data(src, mldsa_pub_len);
    ptrlen trad_pubstr = get_data(src, get_avail(src));
    if (get_err(src))
        return NULL;

    struct mldsa_pub *mldsa_pub = mldsa_pub_alloc(extra->mldsa_params);
    bool pub_ok = mldsa_pub_decode(mldsa_pubstr, mldsa_pub);
    mldsa_pub_free(mldsa_pub);
    if (!pub_ok)
        return NULL;

    strbuf *trad_pubstr_full = strbuf_new_nm();
    extra->hybrid2pure_pub(trad_pubstr, BinarySink_UPCAST(trad_pubstr_full));
    ptrlen trad_pubstr_pl = ptrlen_from_strbuf(trad_pubstr_full);
    ssh_key *trad = trad_priv ?
        ssh_key_new_priv(extra->trad_alg, trad_pubstr_pl, *trad_priv) :
        ssh_key_new_pub(extra->trad_alg, trad_pubstr_pl);
    strbuf_free(trad_pubstr_full);
    if (!trad)
        return NULL;

    struct ssh_mldsa_hybrid_key *hk = snew(struct ssh_mldsa_hybrid_key);
    memset(hk, 0, sizeof(*hk));
    hk->sshk.vt = self;
    hk->mldsa_pub = strbuf_new_nm();
    put_datapl(hk->mldsa_pub, mldsa_pubstr);
    hk->trad = trad;

    return &hk->sshk;
}

static ssh_key *mldsa_hybrid_new_common(const ssh_keyalg *self, ptrlen pub,
                                        const ptrlen *trad_priv)
{
    /* Unpack the outer layer and check the algorithm name */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, pub);
    ptrlen algname = get_string(src);
    ptrlen inner = get_string(src);
    if (get_err(src) || get_avail(src) ||
        !ptrlen_eq_string(algname, self->ssh_id))
        return NULL;

    return mldsa_hybrid_new_innermost(self, inner, trad_priv);
}

static ssh_key *mldsa_hybrid_new_pub(const ssh_keyalg *self, ptrlen pub)
{
    return mldsa_hybrid_new_common(self, pub, NULL);
}

static ssh_key *mldsa_hybrid_new_priv(const ssh_keyalg *self,
                                      ptrlen pub, ptrlen priv)
{
    /* To keep things simple, my own format for the private key data
     * is two strings, one containing the ML-DSA keygen seed, and one
     * containing the full private data fed to the trad algorithm. */
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, priv);
    ptrlen mldsa_keygen_seed = get_string(src);
    ptrlen trad_priv = get_string(src);
    if (get_err(src) || mldsa_keygen_seed.len != 32)
        return NULL;

    ssh_key *sshk = mldsa_hybrid_new_common(self, pub, &trad_priv);
    if (!sshk)
        return NULL;
    struct ssh_mldsa_hybrid_key *hk = container_of(
        sshk, struct ssh_mldsa_hybrid_key, sshk);

    hk->mldsa_keygen_seed = strbuf_new_nm();
    put_datapl(hk->mldsa_keygen_seed, mldsa_keygen_seed);

    return &hk->sshk;
}

static ssh_key *mldsa_hybrid_new_priv_openssh(
    const ssh_keyalg *self, BinarySource *src)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)self->extra;

    /* We expect to see the inner public key string first */
    ptrlen pub_inner = get_string(src);

    /* Now we expect another string containing two lots of private material */
    ptrlen priv_inner = get_string(src);
    BinarySource isrc[1];
    BinarySource_BARE_INIT_PL(isrc, priv_inner);

    ptrlen mldsa_keygen_seed = get_data(isrc, 32);

    strbuf *trad_priv_blob = strbuf_new_nm();
    extra->hybrid2pure_priv_openssh(isrc, BinarySink_UPCAST(trad_priv_blob));
    if (get_err(isrc) || get_avail(isrc)) {
        strbuf_free(trad_priv_blob);
        return NULL;
    }

    ptrlen trad_priv_pl = ptrlen_from_strbuf(trad_priv_blob);
    ssh_key *sshk = mldsa_hybrid_new_innermost(self, pub_inner, &trad_priv_pl);
    strbuf_free(trad_priv_blob);

    if (!sshk)
        return NULL;
    struct ssh_mldsa_hybrid_key *hk = container_of(
        sshk, struct ssh_mldsa_hybrid_key, sshk);

    hk->mldsa_keygen_seed = strbuf_new_nm();
    put_datapl(hk->mldsa_keygen_seed, mldsa_keygen_seed);

    return &hk->sshk;
}

static void mldsa_hybrid_freekey(ssh_key *key)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);

    /* These fields are always expected to be present */
    strbuf_free(hk->mldsa_pub);
    ssh_key_free(hk->trad);

    /* This field is absent in a public-only key */
    if (hk->mldsa_keygen_seed)
        strbuf_free(hk->mldsa_keygen_seed);

    sfree(hk);
}

static char *mldsa_hybrid_invalid(ssh_key *key, unsigned flags)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);

    /* ML-DSA keys have no signature flags, so once we've loaded a key
     * at all there's no reason to only find out this late that it
     * can't be used. For the sake of form I pass the question on to
     * the trad key, although at the time of writing, those are always
     * EC keys and so will have the same property. */
    return ssh_key_invalid(hk->trad, flags);
}

static void mldsa_hybrid_sign(ssh_key *key, ptrlen data,
                              unsigned flags, BinarySink *bs)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)hk->sshk.vt->extra;

    /* Make the message representative */
    strbuf *mrep = strbuf_new_nm();
    rfc10073_message_representative(extra, data, BinarySink_UPCAST(mrep));
    ptrlen mrep_pl = ptrlen_from_strbuf(mrep);

    /* This will be the main string containing the concatenated signatures */
    strbuf *sigs = strbuf_new_nm();

    /* ML-DSA signing. First generate the actual key from the private seed. */
    strbuf *pk = strbuf_new_nm();
    strbuf *sk = strbuf_new_nm();
    mldsa_keygen_internal(
        extra->mldsa_params, ptrlen_from_strbuf(hk->mldsa_keygen_seed),
        BinarySink_UPCAST(pk), BinarySink_UPCAST(sk));
    mldsa_sign_external(
        extra->mldsa_params, ptrlen_from_strbuf(sk),
        mrep_pl, ptrlen_from_asciz(extra->compsig_id),
        BinarySink_UPCAST(sigs));
    strbuf_free(pk);
    strbuf_free(sk);

    strbuf *trad_sig = strbuf_new_nm();
    ssh_key_sign(hk->trad, mrep_pl, 0, BinarySink_UPCAST(trad_sig));
    put_datapl(sigs, extra->pure2hybrid_sig(ptrlen_from_strbuf(trad_sig)));
    strbuf_free(trad_sig);

    put_stringz(bs, key->vt->ssh_id);
    put_stringsb(bs, sigs);
    strbuf_free(mrep);
}

static bool mldsa_hybrid_verify(ssh_key *key, ptrlen sig, ptrlen data)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)hk->sshk.vt->extra;

    BinarySource src[1];

    /* Unpack the outer layer and check the algorithm name */
    BinarySource_BARE_INIT_PL(src, sig);
    ptrlen algname = get_string(src);
    ptrlen inner = get_string(src);
    if (get_err(src) || get_avail(src) ||
        !ptrlen_eq_string(algname, key->vt->ssh_id))
        return false;

    /* Separate the inner layer into the two component signatures */
    BinarySource_BARE_INIT_PL(src, inner);
    size_t mldsa_sig_len = sig_len(extra->mldsa_params);
    ptrlen mldsa_sigstr = get_data(src, mldsa_sig_len);
    ptrlen trad_sigstr = get_data(src, get_avail(src));
    if (get_err(src))
        return false;

    strbuf *mrep = strbuf_new_nm();
    rfc10073_message_representative(extra, data, BinarySink_UPCAST(mrep));
    ptrlen mrep_pl = ptrlen_from_strbuf(mrep);

    /* Verify the ML-DSA signature, using the compsig id as the context. */
    unsigned mldsa_ok = mldsa_verify_external(
        extra->mldsa_params, ptrlen_from_strbuf(hk->mldsa_pub),
        mrep_pl, ptrlen_from_asciz(extra->compsig_id), mldsa_sigstr);

    /* Verify the trad signature. */
    strbuf *trad_sigstr_full = strbuf_new_nm();
    extra->hybrid2pure_sig(trad_sigstr, BinarySink_UPCAST(trad_sigstr_full));
    bool trad_ok = ssh_key_verify(
        hk->trad, ptrlen_from_strbuf(trad_sigstr_full), mrep_pl);
    strbuf_free(trad_sigstr_full);

    strbuf_free(mrep);

    /* Of course, both signatures must verify successfully to win! */
    return mldsa_ok && trad_ok;
}

/* Shared code between public_bloc and openssh_blob, which emits the
 * whole public blob except for the algorithm name string at the
 * front */
static void mldsa_hybrid_public_blob_without_alg(
    struct ssh_mldsa_hybrid_key *hk, BinarySink *bs)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)hk->sshk.vt->extra;

    strbuf *inner = strbuf_new();

    put_datapl(inner, ptrlen_from_strbuf(hk->mldsa_pub));

    strbuf *trad_key = strbuf_new();
    ssh_key_public_blob(hk->trad, BinarySink_UPCAST(trad_key));
    put_datapl(inner, extra->pure2hybrid_pub(ptrlen_from_strbuf(trad_key)));
    strbuf_free(trad_key);

    put_stringsb(bs, inner);
}

static void mldsa_hybrid_public_blob(ssh_key *key, BinarySink *bs)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);

    put_stringz(bs, hk->sshk.vt->ssh_id);
    mldsa_hybrid_public_blob_without_alg(hk, bs);
}

static void mldsa_hybrid_private_blob(ssh_key *key, BinarySink *bs)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);
    put_stringpl(bs, ptrlen_from_strbuf(hk->mldsa_keygen_seed));
    strbuf *trad_priv = strbuf_new_nm();
    ssh_key_private_blob(hk->trad, BinarySink_UPCAST(trad_priv));
    put_stringpl(bs, ptrlen_from_strbuf(trad_priv));
    strbuf_free(trad_priv);
}

static void mldsa_hybrid_openssh_blob(ssh_key *key, BinarySink *bs)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)hk->sshk.vt->extra;

    /* Start with the public key material, which will be a single
     * string. (The algorithm name comes first, but our caller has
     * already put that on.) */
    mldsa_hybrid_public_blob_without_alg(hk, bs);

    /* Now a string containing the private data */
    strbuf *priv = strbuf_new_nm();
    put_datapl(priv, ptrlen_from_strbuf(hk->mldsa_keygen_seed));

    strbuf *trad_priv = strbuf_new_nm();
    ssh_key_private_blob(hk->trad, BinarySink_UPCAST(trad_priv));
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, ptrlen_from_strbuf(trad_priv));
    extra->pure2hybrid_priv_openssh(src, BinarySink_UPCAST(priv));
    strbuf_free(trad_priv);

    put_stringsb(bs, priv);
}

static bool mldsa_hybrid_has_private(ssh_key *key)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);

    bool mldsa_has_private = hk->mldsa_keygen_seed != NULL;
    bool trad_has_private = ssh_key_has_private(hk->trad);
    assert(mldsa_has_private == trad_has_private);
    return mldsa_has_private;
}

static char *mldsa_hybrid_cache_str(ssh_key *key)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);

    /* Keep the ML-DSA public key in its standard binary form, encoded
     * as base64. Then follow that with whatever the other format
     * likes. */

    strbuf *sb = strbuf_new();
    base64_encode_bs(BinarySink_UPCAST(sb),
                     ptrlen_from_strbuf(hk->mldsa_pub), 0);
    put_byte(sb, ',');
    char *trad_cache_str = ssh_key_cache_str(hk->trad);
    put_dataz(sb, trad_cache_str);
    sfree(trad_cache_str);
    return strbuf_to_str(sb);
}

static key_components *mldsa_hybrid_components(ssh_key *key)
{
    struct ssh_mldsa_hybrid_key *hk = container_of(
        key, struct ssh_mldsa_hybrid_key, sshk);
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)hk->sshk.vt->extra;

    key_components *kc = key_components_new();
    key_components_add_text(kc, "key_type", "ML-DSA hybrid");
    char *mldsa_name = dupprintf(
        "ML-DSA-%zu%zu", extra->mldsa_params->k, extra->mldsa_params->l);
    key_components_add_text(kc, "mldsa_parameters", mldsa_name);
    sfree(mldsa_name);

    struct mldsa_pub *mldsa_pub = mldsa_pub_alloc(extra->mldsa_params);
    bool pub_ok = mldsa_pub_decode(ptrlen_from_strbuf(hk->mldsa_pub),
                                   mldsa_pub);
    assert(pub_ok && "somehow we managed to load a bogus key");

    ptrlen rho = make_ptrlen(mldsa_pub->rho, 32);
    key_components_add_binary(kc, "mldsa_public_matrix_seed", rho);

    /* Dump the whole public matrix, converted out of NTT format */
    uint32_t *matrix = mldsa_matrix_alloc(extra->mldsa_params);
    mldsa_gen_matrix(extra->mldsa_params, rho, matrix);
    mldsa_ntt_inv_vector(
        matrix, extra->mldsa_params->k * extra->mldsa_params->l);
    for (size_t i = 0; i < extra->mldsa_params->k; i++) {
        for (size_t j = 0; j < extra->mldsa_params->l; j++) {
            for (size_t k = 0; k < 256; k++) {
                uint32_t val = monty_export_q(
                    matrix[(i * extra->mldsa_params->l + j) * 256 + k]);
                char *name = dupprintf(
                    "mldsa_public_matrix_row%zu_col%zu_coeff%zu", i, j, k);
                key_components_add_uint(kc, name, val);
                sfree(name);
            }
        }
    }
    mldsa_matrix_free(extra->mldsa_params, matrix);

    for (size_t i = 0; i < extra->mldsa_params->k; i++) {
        for (size_t j = 0; j < 256; j++) {
            uint32_t val = monty_export_q(mldsa_pub->vector[i * 256 + j]);
            char *name = dupprintf("mldsa_public_t1_row%zu_coeff%zu", i, j);
            key_components_add_uint(kc, name, val);
            sfree(name);
        }
    }

    uint8_t tr[64];
    ssh_hash *h = ssh_hash_new(&ssh_shake256_64bytes);
    put_datapl(h, ptrlen_from_strbuf(hk->mldsa_pub));
    ssh_hash_final(h, tr);
    key_components_add_binary(kc, "mldsa_public_key_hash",
                              make_ptrlen(tr, 64));

    if (hk->mldsa_keygen_seed) {
        strbuf *pk = strbuf_new_nm();
        strbuf *sk = strbuf_new_nm();
        mldsa_keygen_internal(
            extra->mldsa_params, ptrlen_from_strbuf(hk->mldsa_keygen_seed),
            BinarySink_UPCAST(pk), BinarySink_UPCAST(sk));
        assert(ptrlen_eq_ptrlen(
                   ptrlen_from_strbuf(pk),
                   ptrlen_from_strbuf(hk->mldsa_pub)));
        strbuf_free(pk);

        struct mldsa_priv *priv = mldsa_priv_alloc(extra->mldsa_params);
        bool priv_ok = mldsa_priv_decode(ptrlen_from_strbuf(sk), priv);
        assert(priv_ok && "somehow we managed to load a bogus key");
        strbuf_free(sk);

        assert(ptrlen_eq_ptrlen(make_ptrlen(priv->rho, 32), rho));
        assert(ptrlen_eq_ptrlen(make_ptrlen(priv->tr, 64),
                                make_ptrlen(tr, 64)));

        key_components_add_binary(kc, "mldsa_private_nonce_seed",
                                  make_ptrlen(priv->K, 32));

        for (size_t i = 0; i < extra->mldsa_params->l; i++) {
            for (size_t j = 0; j < 256; j++) {
                uint32_t val = monty_export_q(priv->s1[i * 256 + j]);
                char *name = dupprintf(
                    "mldsa_private_s1_row%zu_coeff%zu", i, j);
                key_components_add_uint(kc, name, val);
                sfree(name);
            }
        }

        for (size_t i = 0; i < extra->mldsa_params->k; i++) {
            for (size_t j = 0; j < 256; j++) {
                uint32_t val = monty_export_q(priv->s2[i * 256 + j]);
                char *name = dupprintf(
                    "mldsa_private_s2_row%zu_coeff%zu", i, j);
                key_components_add_uint(kc, name, val);
                sfree(name);
            }
        }

        for (size_t i = 0; i < extra->mldsa_params->k; i++) {
            for (size_t j = 0; j < 256; j++) {
                uint32_t val = monty_export_q(priv->t0[i * 256 + j]);
                char *name = dupprintf(
                    "mldsa_private_t0_row%zu_coeff%zu", i, j);
                key_components_add_uint(kc, name, val);
                sfree(name);
            }
        }

        mldsa_priv_free(priv);
    }

    mldsa_pub_free(mldsa_pub);

    key_components *tradkc = ssh_key_components(hk->trad);
    for (size_t i = 0; i < tradkc->ncomponents; i++) {
        const key_component *ci = &tradkc->components[i];
        char *name = dupcat("trad_", ci->name);
        key_components_add_copy(kc, name, ci);
        sfree(name);
    }
    key_components_free(tradkc);

    smemclr(tr, sizeof(tr));

    return kc;
}

static int mldsa_hybrid_pubkey_bits(const ssh_keyalg *self, ptrlen blob)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)self->extra;

    /*
     * For purposes of the bit count at the front of an SSH key
     * fingerprint line, apparently OpenSSH counts an ML-DSA signature
     * (of any size) as being worth 256 bits on top of the bit count
     * of the trad algorithm, so that we return 640 in total for
     * ML-DSA-87+P384 and 512 for ML-DSA-44+Ed25519.
     *
     * We assume here that the trad algorithm has a fixed bit count,
     * so that it doesn't actually need a public key blob to examine
     * (as RSA or DSA would). That saves us constructing one the same
     * way new_pub above did.
     */
    return 256 + ssh_key_public_bits(extra->trad_alg, PTRLEN_LITERAL(""));
}

static char *mldsa_hybrid_alg_desc(const ssh_keyalg *self)
{
    const struct ssh_mldsa_extra *extra =
        (const struct ssh_mldsa_extra *)self->extra;
    return dupstr(extra->alg_desc);
}

const struct ssh_mldsa_extra sign_extra_mldsa87_p384 = {
    .mldsa_params = &mldsa_params_87,
    .trad_alg = &ssh_ecdsa_nistp384,
    .alg_desc = "ML-DSA-87 + P384",
    .compsig_id = "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
    .compsig_hash = &ssh_sha512,
    .hybrid2pure_pub = p384_hybrid2pure_pub,
    .hybrid2pure_sig = p384_hybrid2pure_sig,
    .hybrid2pure_priv_openssh = p384_hybrid2pure_priv_openssh,
    .pure2hybrid_pub = p384_pure2hybrid_pub,
    .pure2hybrid_sig = p384_pure2hybrid_sig,
    .pure2hybrid_priv_openssh = p384_pure2hybrid_priv_openssh,
};

const ssh_keyalg ssh_mldsa87_p384 = {
    .new_pub = mldsa_hybrid_new_pub,
    .new_priv = mldsa_hybrid_new_priv,
    .new_priv_openssh = mldsa_hybrid_new_priv_openssh,
    .freekey = mldsa_hybrid_freekey,
    .invalid = mldsa_hybrid_invalid,
    .sign = mldsa_hybrid_sign,
    .verify = mldsa_hybrid_verify,
    .public_blob = mldsa_hybrid_public_blob,
    .private_blob = mldsa_hybrid_private_blob,
    .openssh_blob = mldsa_hybrid_openssh_blob,
    .has_private = mldsa_hybrid_has_private,
    .cache_str = mldsa_hybrid_cache_str,
    .components = mldsa_hybrid_components,
    .base_key = nullkey_base_key,
    .pubkey_bits = mldsa_hybrid_pubkey_bits,
    .supported_flags = nullkey_supported_flags,
    .alternate_ssh_id = nullkey_alternate_ssh_id,
    .alg_desc = mldsa_hybrid_alg_desc,
    .variable_size = nullkey_variable_size_no,
    .ssh_id = "ssh-mldsa87-p384",
    .cache_id = "ssh-mldsa87-p384",
    .extra = &sign_extra_mldsa87_p384,
};

const struct ssh_mldsa_extra sign_extra_mldsa44_ed25519 = {
    .mldsa_params = &mldsa_params_44,
    .trad_alg = &ssh_ecdsa_ed25519,
    .alg_desc = "ML-DSA-44 + Ed25519",
    .compsig_id = "COMPSIG-MLDSA44-Ed25519-SHA512",
    .compsig_hash = &ssh_sha512,
    .hybrid2pure_pub = ed25519_hybrid2pure_pub_or_sig,
    .hybrid2pure_sig = ed25519_hybrid2pure_pub_or_sig,
    .hybrid2pure_priv_openssh = ed25519_hybrid2pure_priv_openssh,
    .pure2hybrid_pub = ed25519_pure2hybrid_pub_or_sig,
    .pure2hybrid_sig = ed25519_pure2hybrid_pub_or_sig,
    .pure2hybrid_priv_openssh = ed25519_pure2hybrid_priv_openssh,
};

const ssh_keyalg ssh_mldsa44_ed25519 = {
    .new_pub = mldsa_hybrid_new_pub,
    .new_priv = mldsa_hybrid_new_priv,
    .new_priv_openssh = mldsa_hybrid_new_priv_openssh,
    .freekey = mldsa_hybrid_freekey,
    .invalid = mldsa_hybrid_invalid,
    .sign = mldsa_hybrid_sign,
    .verify = mldsa_hybrid_verify,
    .public_blob = mldsa_hybrid_public_blob,
    .private_blob = mldsa_hybrid_private_blob,
    .openssh_blob = mldsa_hybrid_openssh_blob,
    .has_private = mldsa_hybrid_has_private,
    .cache_str = mldsa_hybrid_cache_str,
    .components = mldsa_hybrid_components,
    .base_key = nullkey_base_key,
    .pubkey_bits = mldsa_hybrid_pubkey_bits,
    .supported_flags = nullkey_supported_flags,
    .alternate_ssh_id = nullkey_alternate_ssh_id,
    .alg_desc = mldsa_hybrid_alg_desc,
    .variable_size = nullkey_variable_size_no,
    .ssh_id = "ssh-mldsa44-ed25519",
    .cache_id = "ssh-mldsa44-ed25519",
    .extra = &sign_extra_mldsa44_ed25519,
};

#endif /* not MICROTESTS */

/* ----------------------------------------------------------------------
 * A small test program for checking aspects of the code that are too
 * slow to do in Python cryptsuite (like checking every residue mod
 * q), and for reusing parts of the code (like regenerating the table
 * of powers of zeta for NTT purposes, in the same Montgomery
 * representation this code uses the rest of the time).
 */

#ifdef MICROTESTS

#define HALFTESTS 2909

void modalfatalbox(const char *p, ...)
{
    va_list ap;
    fprintf(stderr, "FATAL ERROR: ");
    va_start(ap, p);
    vfprintf(stderr, p, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

int main(void)
{
    /*
     * Generate the powers of zeta, already in Montgomery form and
     * correctly arranged to be the array needed by NTT.
     */
    uint32_t zetas[256];
    uint32_t zeta_to_m = monty_import_q(1);
    uint32_t zeta = monty_import_q(ZETA);
    for (size_t m = 0; m < 256; m++) {
        size_t mrev = 0;
        for (size_t i = 0; i < 8; i++)
            mrev |= (1 & (m >> (7-i))) << i;
        zetas[mrev] = zeta_to_m % Q;
        printf("// zeta ^ %3zu = 0x%06x (%7u) * 0x%06x (%7u) = ",
               m+1, zeta_to_m, monty_export_q(zeta_to_m),
               zeta, monty_export_q(zeta));
        zeta_to_m = monty_mul_q(zeta_to_m, zeta);
        printf("0x%06x (%7u)\n", zeta_to_m, monty_export_q(zeta_to_m));
    }
    printf("static const uint32_t zetas[256] = {\n");
    for (size_t m = 0; m < 256; m++) {
        printf("%s0x%06x%s",
               (m % 8 == 0 ? "    " : ""),
               zetas[m],
               (m % 8 == 7 ? ",\n" : ","));
    }
    printf("};\n");

    printf("// Non-Montgomery values for comparison against Appendix B:\n");
    for (size_t m = 0; m < 256; m++) {
        printf("%s%7u%s",
               (m % 8 == 0 ? "//   " : ""),
               monty_export_q(zetas[m]),
               (m % 8 == 7 ? ",\n" : ", "));
    }

    /* 256^{-1} mod q is needed in the inverse NTT */
    uint32_t f = monty_import_q(8347681);
    assert(monty_export_q(monty_mul_q(f, monty_import_q(256))) == 1);
    printf("#define INV_256_IN_MONTY_REP 0x%06x\n", f);

    uint64_t ntests = 0;

    /* Test Montgomery reduction */

    /* Make some test values that span the whole range of inputs,
     * clustering at the top and bottom. */
    uint32_t testvals[HALFTESTS * 2];
    for (uint32_t i = 0; i < HALFTESTS; i++) {
        testvals[i] = i * i;
        testvals[HALFTESTS * 2 - 1 - i] = (2*Q-1) - i * i;
    }

    printf("Testing Montgomery reduction...\n");

    /* Test every product of two of those to make sure both partial
     * and full reduction work as intended. */
    for (size_t i = 0; i < HALFTESTS * 2; i++) {
        uint32_t vi = testvals[i];
        for (size_t j = 0; j < HALFTESTS * 2; j++) {
            uint32_t vj = testvals[j];
            uint64_t u = (uint64_t)vi * vj;
            uint32_t p = monty_reduce_q(u);
            uint32_t f = fully_reduce_q(p);
#if PRINT_ALL_TEST_RESULTS
            printf("%6x * %6x -> %12lx -> %6x -> %6x\n", vi, vj, u, p, f);
#endif
            assert(u % Q == (uint64_t)p*R % Q);
            assert(u % Q == (uint64_t)f*R % Q);
            assert(f < Q);
            ntests++;
        }
    }

    /* Test mldsa_decompose */

    printf("Testing Decompose...\n");
    static const mldsa_params *const paramses[] = {
        &mldsa_params_44, &mldsa_params_65, &mldsa_params_87
    };
    for (size_t pi = 0; pi < lenof(paramses); pi++) {
        const mldsa_params *params = paramses[pi];
        for (uint32_t r = 0; r < Q; r++) {
            struct decomposed dc = mldsa_decompose(params, r);
#if PRINT_ALL_TEST_RESULTS
            printf("Decompose(r = %7u, gamma2 = %7u) -> %2u : %7u\n",
                   r, params->gamma2, dc.hi, dc.lo);
#endif
            fflush(stdout);
            assert((dc.hi * 2 * params->gamma2 + dc.lo) % Q == r);
            assert(dc.hi <= ((Q-1) / params->gamma2));
            assert(dc.lo <= (int32_t)params->gamma2 ||
                   dc.lo >= Q - params->gamma2 + (dc.hi != 0));
            ntests++;
        }
    }

    printf("%"PRIx64" tests passed\n", ntests);
}

#endif // MICROTESTS
