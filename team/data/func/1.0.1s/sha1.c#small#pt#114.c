void pt(unsigned char *md)
{
    int i;

    for (i = 0; i < SHA_DIGEST_LENGTH; i++)
        printf("%02x", md[i]);
    printf("\n");
}
