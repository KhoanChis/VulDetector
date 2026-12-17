int rc4()
{
    static char *keystr = "0123456789abcdef";
    RC4_KEY key;
    unsigned char in[100], out[100];
    int i;

    RC4_set_key(&key, 16, keystr);
    in[0] = '\0';
    strcpy(in, "0123456789ABCEDFdata 12345");
    RC4(key, 26, in, out);

    for (i = 0; i < 26; i++)
        fprintf(stderr, "%02X ", out[i]);
    fprintf(stderr, "\n");

    RC4_set_key(&key, 16, keystr);
    in[0] = '\0';
    strcpy(in, "9876543210abcdefdata 12345");
    RC4(key, 26, in, out);

    for (i = 0; i < 26; i++)
        fprintf(stderr, "%02X ", out[i]);
    fprintf(stderr, "\n");
}
