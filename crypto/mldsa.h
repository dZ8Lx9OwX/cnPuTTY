#ifndef PUTTY_CRYPTO_MLDSA_H
#define PUTTY_CRYPTO_MLDSA_H

typedef struct mldsa_params mldsa_params;
struct mldsa_params {
    size_t k, l;
    size_t lambda;      /* collision strength */
    size_t gamma1_bits; /* log2 of coeff range for the signature nonce y */
    uint32_t gamma2;    /* range for rounding w in the signature */
    uint32_t gamma2_helper; /* auxiliary constant for reducing mod gamma2 */
    size_t commit_bitlen;   /* #bits in (q-1) / (2*gamma2) - 1 */
    size_t omega;       /* max number of 1 bits in the signature hint */
    size_t tau;         /* max number of nonzero entries in the challenge */
    size_t eta;         /* coefficient range in the private key */
    size_t priv_bitlen; /* #bits in 2*eta, i.e. bits to store a priv key elt */
    const ssh_hashalg *commitment_hash;
};

extern const mldsa_params mldsa_params_44;
extern const mldsa_params mldsa_params_65;
extern const mldsa_params mldsa_params_87;

#define MLDSA_MAX_PUBKEY_LEN 2592
#define MLDSA_MAX_PRIVKEY_LEN 4896
#define MLDSA_MAX_SIG_LEN 4627

uint32_t mldsa_export_integer(uint32_t value);

/* Tricky internal helper functions exposed for unit testing */
bool mldsa_hint_encode(const mldsa_params *params, const uint8_t *h,
                       uint8_t *encoded);
bool mldsa_hint_decode(const mldsa_params *params, const uint8_t *encoded,
                       uint8_t *h);
void mldsa_gen_challenge_internal(
    const mldsa_params *params,
    void (*rand)(void *ctx, void *output, size_t outlen), void *rand_ctx,
    uint32_t *v);
bool mldsa_sig_decodes_ok(const mldsa_params *params, ptrlen str);

/* Internal keygen API, given an input random seed. Infallible:
 * writes a key pair to pk and sk, come what may. */
void mldsa_keygen_internal(const mldsa_params *params, ptrlen seed,
                           BinarySink *pk, BinarySink *sk);

/*
 * Signature API that makes the retries explicit, for testsc. Also has
 * the 'message representative' hash mu precomputed, because this is
 * the innermost signature API.
 *
 * 'index' in the attempt() function goes up in 1s, although the index
 * as described in the spec goes up in multiples of l. That keeps life
 * simple for users of this API.
 *
 * The return value of attempt() is 0 for a failed attempt; 1 for a
 * successful attempt; and 2 if the index has overflowed the 16-bit
 * field used to encode it in subsidiary hash inputs, in which case a
 * signature cannot be generated at all with this random seed, and the
 * only thing to do is to make a fresh seed and try again. Index
 * overflow failures aren't required to be constant-time.
 *
 * The setup function can return NULL if the input was misformatted.
 */
typedef struct mldsa_sign_context mldsa_sign_context;
mldsa_sign_context *mldsa_sign_setup(
    const mldsa_params *params, ptrlen sk, ptrlen mu, ptrlen seed);
unsigned mldsa_sign_attempt(mldsa_sign_context *ctx, unsigned index);
void mldsa_sign_signature(mldsa_sign_context *ctx, BinarySink *bs);
void mldsa_sign_cleanup(mldsa_sign_context *ctx);

/* Wrapper around the above, which loops until it generates a single
 * signature. Writes the encoded signature into 'out' if successful.
 * Return values are the same as attempt(): 1 for success and 2 for
 * index overflow. Return value 0 means the input was malformed. */
unsigned mldsa_sign_internal_mu(const mldsa_params *params, ptrlen sk,
                                ptrlen mu, ptrlen seed, BinarySink *bs);

/* Next layer, which makes mu by hashing a formatted message with the
 * public key. In deference to the needs of the outer layer, the message
 * is provided in the form of multiple ptrlens. */
unsigned mldsa_sign_internal_msg(const mldsa_params *params, ptrlen sk,
                                 ptrlen *messageparts, size_t nmessageparts,
                                 ptrlen seed, BinarySink *bs);
/* Outer layer, which makes the formatted message by prefixing the
 * original message with a header and optional context.
 *
 * (This is the standard ML-DSA.Sign, which accepts the message not
 * pre-hashed. If we needed HashML-DSA as well, that would be a
 * separate routine again.) */
unsigned mldsa_sign_external_with_seed(const mldsa_params *params, ptrlen sk,
                                       ptrlen message, ptrlen context,
                                       ptrlen seed, BinarySink *bs);

/* Innermost verification function, with the 'message representative'
 * hash mu precomputed */
unsigned mldsa_verify_internal_mu(const mldsa_params *params, ptrlen pkstr,
                                  ptrlen mu, ptrlen sigstr);
/* Next layer which makes mu by hashing, as above. */
unsigned mldsa_verify_internal_msg(const mldsa_params *params, ptrlen pkstr,
                                   ptrlen *messageparts, size_t nmessageparts,
                                   ptrlen sigstr);
/* Outer layer, adding the header and context */
unsigned mldsa_verify_external(const mldsa_params *params, ptrlen pkstr,
                               ptrlen message, ptrlen context, ptrlen sigstr);

#endif /* PUTTY_CRYPTO_MLDSA_H */
