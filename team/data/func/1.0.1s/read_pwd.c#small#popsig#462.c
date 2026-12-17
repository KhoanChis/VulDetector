static void popsig(void)
{
    int i;

    for (i = 1; i < NX509_SIG; i++) {
# ifdef SIGUSR1
        if (i == SIGUSR1)
            continue;
# endif
# ifdef SIGUSR2
        if (i == SIGUSR2)
            continue;
# endif
# ifdef SIGACTION
        sigaction(i, &savsig[i], NULL);
# else
        signal(i, savsig[i]);
# endif
    }
}
