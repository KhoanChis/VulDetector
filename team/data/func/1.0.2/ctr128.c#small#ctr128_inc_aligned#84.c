static void ctr128_inc_aligned(unsigned char *counter)
{
    size_t *data, c, n;
    const union {
        long one;
        char little;
    } is_endian = {
        1
    };

    if (is_endian.little) {
        ctr128_inc(counter);
        return;
    }

    data = (size_t *)counter;
    n = 16 / sizeof(size_t);
    do {
        --n;
        c = data[n];
        ++c;
        data[n] = c;
        if (c)
            return;
    } while (n);
}
