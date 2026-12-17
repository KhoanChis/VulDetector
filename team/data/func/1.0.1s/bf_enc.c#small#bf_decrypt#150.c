void BF_decrypt(BF_LONG *data, const BF_KEY *key)
{
# ifndef BF_PTR2
    register BF_LONG l, r;
    register const BF_LONG *p, *s;

    p = key->P;
    s = &(key->S[0]);
    l = data[0];
    r = data[1];

    l ^= p[BF_ROUNDS + 1];
#  if BF_ROUNDS == 20
    BF_ENC(r, l, s, p[20]);
    BF_ENC(l, r, s, p[19]);
    BF_ENC(r, l, s, p[18]);
    BF_ENC(l, r, s, p[17]);
#  endif
    BF_ENC(r, l, s, p[16]);
    BF_ENC(l, r, s, p[15]);
    BF_ENC(r, l, s, p[14]);
    BF_ENC(l, r, s, p[13]);
    BF_ENC(r, l, s, p[12]);
    BF_ENC(l, r, s, p[11]);
    BF_ENC(r, l, s, p[10]);
    BF_ENC(l, r, s, p[9]);
    BF_ENC(r, l, s, p[8]);
    BF_ENC(l, r, s, p[7]);
    BF_ENC(r, l, s, p[6]);
    BF_ENC(l, r, s, p[5]);
    BF_ENC(r, l, s, p[4]);
    BF_ENC(l, r, s, p[3]);
    BF_ENC(r, l, s, p[2]);
    BF_ENC(l, r, s, p[1]);
    r ^= p[0];

    data[1] = l & 0xffffffffL;
    data[0] = r & 0xffffffffL;
# else
    register BF_LONG l, r, t, *k;

    l = data[0];
    r = data[1];
    k = (BF_LONG *)key;

    l ^= k[BF_ROUNDS + 1];
#  if BF_ROUNDS == 20
    BF_ENC(r, l, k, 20);
    BF_ENC(l, r, k, 19);
    BF_ENC(r, l, k, 18);
    BF_ENC(l, r, k, 17);
#  endif
    BF_ENC(r, l, k, 16);
    BF_ENC(l, r, k, 15);
    BF_ENC(r, l, k, 14);
    BF_ENC(l, r, k, 13);
    BF_ENC(r, l, k, 12);
    BF_ENC(l, r, k, 11);
    BF_ENC(r, l, k, 10);
    BF_ENC(l, r, k, 9);
    BF_ENC(r, l, k, 8);
    BF_ENC(l, r, k, 7);
    BF_ENC(r, l, k, 6);
    BF_ENC(l, r, k, 5);
    BF_ENC(r, l, k, 4);
    BF_ENC(l, r, k, 3);
    BF_ENC(r, l, k, 2);
    BF_ENC(l, r, k, 1);
    r ^= k[0];

    data[1] = l & 0xffffffffL;
    data[0] = r & 0xffffffffL;
# endif
}
