static void pushsig(void)
{
    int i;
# ifdef SIGACTION
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = recsig;
# endif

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
        sigaction(i, &sa, &savsig[i]);
# else
        savsig[i] = signal(i, recsig);
# endif
    }

# ifdef SIGWINCH
    signal(SIGWINCH, SIG_DFL);
# endif
}
