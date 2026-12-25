#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ctsort.h"

/* Expect 'swap' is either 0 or 1 */
static inline void condswap(unsigned swap, void *av, void *bv, size_t size)
{
    uint8_t mask = -swap;              /* 00 or FF */

    uint8_t *a = (uint8_t *)av, *b = (uint8_t *)bv;
    while (size-- > 0) {
        uint8_t ac = *a, bc = *b;
        uint8_t diff = (ac ^ bc) & mask;
        *a++ = ac ^ diff;
        *b++ = bc ^ diff;
    }
}

#define ELEMENT(i) ((char *)base + (i) * size)
#define MISORDERED(i, j) misordered(ELEMENT(i), ELEMENT(j), misordered_ctx)
#define CONDSWAP(cond, i, j) condswap(cond, ELEMENT(i), ELEMENT(j), size)
#define SWAP_IF_MISORDERED(i, j) CONDSWAP(MISORDERED(i, j), i, j)

void ctsort(void *base, size_t nmemb, size_t size,
            unsigned misordered(const void *a, const void *b, void *ctx),
            void *misordered_ctx)
{
    /*
     * Source: "Shellsort and Sorting Networks", Vaughan R. Pratt,
     * https://apps.dtic.mil/sti/tr/pdf/AD0740110.pdf
     *
     * This is an implementation of shellsort, which runs a pass for
     * every step size of the form 2^a 3^b less than or equal to n, in
     * an order such that for each step size s, the passes for 2s and
     * 3s have run before s itself. The payoff for this is that each
     * actual pass only needs to correct local misorderings in the
     * form of a single swapped pair, so it isn't necessary to do a
     * full insertion-sort style pass with nested loops.
     *
     * (To prove this, it's enough to observe that if a list is both
     * 2-sorted and 3-sorted, i.e. all pairs of elements separated by
     * distance 2 or 3 are correctly ordered, then the only
     * misordering possible is for two adjacent elements to be
     * swapped, but both correctly ordered with respect to their
     * neighbours. Any two elements at distance more than 1 can be
     * reached by a series of jumps of size 2 with an optional 3 and
     * hence are correctly ordered. And if the elements at indices
     * i,i+1 are swapped, then the larger element at i must be
     * correctly ordered wrt the one at i+2, and similarly the one at
     * i+1 is correctly ordered wrt i-1, and so after you swap them,
     * the pairs i-1,i and i+1,i+2 remain correct. So in each pass of
     * this sort, we apply this reasoning to each subsequence with
     * step s, appealing inductively to the invariant that we've
     * already 2- and 3-sorted that subsequence in the prior passes
     * with 2s and 3s.)
     *
     * The sort runs in time O(n log^2 n), which is not asymptotically
     * optimal. There are sorting networks that run in O(n log n), in
     * particular "Zig-zag Sort", https://arxiv.org/abs/1403.2777
     * which claims a better constant factor than the previous
     * contender, the AKS sorting network (unrelated to the famous
     * primality testing algorithm also called AKS). However, section
     * 5 of that paper puts some numbers to that claim, and says that
     * you can get Zig-zag Sort down to (2700n log n) compare+swaps.
     * That _is_ considerably better than AKS, but on small sizes,
     * still quite bad compared to this sort.
     *
     * As of 2026-12, I'm expecting to use this sort on arrays of only
     * about a few thousand entries. On an array of length 2048, this
     * sort takes 77073 compare+swaps. By the Zig-zag Sort paper's
     * calculation their sort would take more like 42 million. So the
     * crossover point where ZZS becomes a better choice is far beyond
     * arrays of this size!
     *
     * We finish the sort with a final check pass where we ensure the
     * array is in order, and fail an assertion if not. So wrongly
     * ordered output should never be able to escape from this
     * function: if it is misimplemented then I expect a crash rather
     * than silent misbehaviour.
     */

    /* Find the largest power of 2 that is at most n. We'll loop over
     * them again backwards, so there's no need to do anything more
     * clever than the totally obvious thing. */
    size_t max_power_2 = 1;
    while (2*max_power_2 <= nmemb)
        max_power_2 *= 2;

    /* Iterate over those powers of 2 downwards. */
    for (size_t i = max_power_2; i != 0; i /= 2) {
        /* Now iterate over 2^i, 2^{i-1}3, 2^{i-2}3^2, ... until we
         * either run out of factors of 2 to divide off or get bigger
         * than n */
        for (size_t j = i; j < nmemb; j = 3*(j/2)) {
            /* Shellsort pass */
            for (size_t k = 0; k < nmemb-j; k++)
                SWAP_IF_MISORDERED(k, k+j);

            if (j & 1)
                break;                 /* can't divide by 2 again */
        }
    }

    /* Now check it worked, on pain of assertion failure */
    for (size_t i = 0; i+1 < nmemb; i++)
        assert(!MISORDERED(i, i+1));
}

#ifdef TESTMODE

#include <stdlib.h>

static unsigned misordered(const void *ap, const void *bp, void *ctx)
{
    uint32_t a = *(const uint32_t *)ap;
    uint32_t b = *(const uint32_t *)bp;
    uint32_t diff = b - a;
    uint32_t shifted = diff >> 31;
    return shifted;
}

static void printarray(const uint32_t *array, size_t n)
{
    printf("[");
    const char *sep = "";
    for (size_t i = 0; i < n; i++) {
        printf("%s%"PRIu32, sep, array[i]);
        sep = ", ";
    }
    printf("]");
}

static void testsort(uint32_t *array, size_t n)
{
    printarray(array, n);
    printf(" -> ");
    ctsort(array, n, sizeof(*array), misordered, NULL);
    printarray(array, n);
    printf("\n");
}

#define SIZE 32

int main(void)
{
    uint32_t array[SIZE];

    for (size_t i = 0; i < SIZE; i++)
        array[i] = SIZE-1 - i;
    testsort(array, SIZE);

    for (size_t i = 0; i < SIZE; i++)
        array[i] = i;
    testsort(array, SIZE);

    for (size_t try = 0; try < 100; try++) {
        for (size_t i = 0; i < SIZE; i++)
            array[i] = rand() / 2;
        testsort(array, SIZE);
    }
}
#endif
