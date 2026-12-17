static int rle_compress_block(COMP_CTX *ctx, unsigned char *out,
                              unsigned int olen, unsigned char *in,
                              unsigned int ilen)
{
    /* int i; */

    if (ilen == 0 || olen < (ilen - 1)) {
        /* ZZZZZZZZZZZZZZZZZZZZZZ */
        return (-1);
    }

    *(out++) = 0;
    memcpy(out, in, ilen);
    return (ilen + 1);
}
