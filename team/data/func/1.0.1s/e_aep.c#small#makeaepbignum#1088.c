static AEP_RV MakeAEPBigNum(AEP_VOID_PTR ArbBigNum, AEP_U32 BigNumSize,
                            unsigned char *AEP_BigNum)
{
    BIGNUM *bn;

#  ifndef SIXTY_FOUR_BIT_LONG
    unsigned char *buf;
    int i;
#  endif

    /*
     * Cast the ArbBigNum pointer to our BIGNUM struct
     */
    bn = (BIGNUM *)ArbBigNum;

#  ifdef SIXTY_FOUR_BIT_LONG
    memcpy(AEP_BigNum, bn->d, BigNumSize);
#  else
    /*
     * Must copy data into a (monotone) least significant byte first format
     * performing endian conversion if necessary
     */
    for (i = 0; i < bn->top; i++) {
        buf = (unsigned char *)&bn->d[i];

        *((AEP_U32 *)AEP_BigNum) = (AEP_U32)
            ((unsigned)buf[1] << 8 | buf[0]) |
            ((unsigned)buf[3] << 8 | buf[2]) << 16;

        AEP_BigNum += 4;
    }
#  endif

    return AEP_R_OK;
}
