/*
 * Constant-time sort. API is similar to qsort_r, except that the
 * "compare" function is replaced with one that simply returns 0 or 1
 * in an unsigned, 1 if the two elements should be swapped. We promise
 * to always call the function with a pointing at a lower array index
 * than b, so it should return 1 if *a > *b.
 */

void ctsort(void *base, size_t nmemb, size_t size,
            unsigned misordered(const void *a, const void *b, void *ctx),
            void *misordered_ctx);
