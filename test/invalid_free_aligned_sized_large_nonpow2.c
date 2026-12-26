#include "../include/h_malloc.h"

int main(void) {
    void *p = aligned_alloc(8192, 100);
    // alignment 3 is not a power of two
    free_aligned_sized(p, 3, 100);
    return 0;
}
