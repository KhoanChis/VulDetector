static const SSL_METHOD *dtls1_get_client_method(int ver)
{
    if (ver == DTLS1_VERSION || ver == DTLS1_BAD_VER)
        return (DTLSv1_client_method());
    else if (ver == DTLS1_2_VERSION)
        return (DTLSv1_2_client_method());
    else
        return (NULL);
}
