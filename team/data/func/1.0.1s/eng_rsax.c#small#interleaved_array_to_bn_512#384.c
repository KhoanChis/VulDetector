static int interleaved_array_to_bn_512(BIGNUM *b, UINT64 *array)
{
    unsigned char tmp[64];
    int n = 8;
    int i;
    while (n-- > 0) {
        for (i = 7; i >= 0; i--) {
            tmp[63 - (n * 8 + i)] = (unsigned char)(array[n] >> (8 * i));
    }}
    BN_bin2bn(tmp, 64, b);
    return 0;
}
