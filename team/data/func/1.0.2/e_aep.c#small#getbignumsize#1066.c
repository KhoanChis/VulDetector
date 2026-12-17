static AEP_RV GetBigNumSize(AEP_VOID_PTR ArbBigNum, AEP_U32 *BigNumSize)
{
    BIGNUM *bn;

    /*
     * Cast the ArbBigNum pointer to our BIGNUM struct
     */
    bn = (BIGNUM *)ArbBigNum;

#  ifdef SIXTY_FOUR_BIT_LONG
    *BigNumSize = bn->top << 3;
#  else
    /*
     * Size of the bignum in bytes is equal to the bn->top (no of 32 bit
     * words) multiplies by 4
     */
    *BigNumSize = bn->top << 2;
#  endif

    return AEP_R_OK;
}
