static int Rand(n)
{
    unsigned char x[2];
    RAND_pseudo_bytes(x, 2);
    return (x[0] + 2 * x[1]);
}
