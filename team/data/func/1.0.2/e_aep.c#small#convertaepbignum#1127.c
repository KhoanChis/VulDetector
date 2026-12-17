static AEP_RV ConvertAEPBigNum(void *ArbBigNum, AEP_U32 BigNumSize,
                               unsigned char *AEP_BigNum)
{
    BIGNUM *bn;
#  ifndef SIXTY_FOUR_BIT_LONG
    int i;
#  endif

    bn = (BIGNUM *)ArbBigNum;

    /*
     * Expand the result bn so that it can hold our big num. Size is in bits
     */
    bn_expand(bn, (int)(BigNumSize << 3));

#  ifdef SIXTY_FOUR_BIT_LONG
    bn->top = BigNumSize >> 3;

    if ((BigNumSize & 7) != 0)
        bn->top++;

    memset(bn->d, 0, bn->top << 3);

    memcpy(bn->d, AEP_BigNum, BigNumSize);
#  else
    bn->top = BigNumSize >> 2;

    for (i = 0; i < bn->top; i++) {
        bn->d[i] = (AEP_U32)
            ((unsigned)AEP_BigNum[3] << 8 | AEP_BigNum[2]) << 16 |
            ((unsigned)AEP_BigNum[1] << 8 | AEP_BigNum[0]);
        AEP_BigNum += 4;
    }
#  endif

    return AEP_R_OK;
}
