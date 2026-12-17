int des()
{
    des_key_schedule ks;
    des_cblock iv, key;
    int num;
    static char *keystr = "01234567";
    static char *in1 = "0123456789ABCEDFdata 12345";
    static char *in2 = "9876543210abcdefdata 12345";
    unsigned char out[100];
    int i;

    des_set_key((des_cblock *)keystr, ks);

    num = 0;
    memset(iv, 0, 8);
    des_cfb64_encrypt(in1, out, 26, ks, (des_cblock *)iv, &num, 1);
    for (i = 0; i < 26; i++)
        fprintf(stderr, "%02X ", out[i]);
    fprintf(stderr, "\n");

    num = 0;
    memset(iv, 0, 8);
    des_cfb64_encrypt(in2, out, 26, ks, (des_cblock *)iv, &num, 1);
    for (i = 0; i < 26; i++)
        fprintf(stderr, "%02X ", out[i]);
    fprintf(stderr, "\n");
}
