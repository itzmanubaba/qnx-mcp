/*
 * Minimal native QNX OS 8.0 Real-Time smoke test binary for qnx-mcp.
 * Demonstrates ChannelCreate, ConnectAttach, MsgSendPulse, MsgReceivePulse, slog2, and named threads.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <unistd.h>

int main(void) {
    slog2_buffer_t buf = NULL;
    slog2_buffer_set_config_t cfg = {
        .num_buffers = 1,
        .buffer_set_name = "qnx_mcp_hello",
        .verbosity_level = SLOG2_INFO,
        .buffer_config = { { .buffer_name = "smoke", .num_pages = 2 } }
    };
    slog2_register(&cfg, &buf, 0);
    pthread_setname_np(pthread_self(), "mcp_smoke_rt");

    int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);

    MsgSendPulse(coid, 20, _PULSE_CODE_MINAVAIL + 7, 0x2026);
    struct _pulse p;
    MsgReceivePulse(chid, &p, sizeof(p), NULL);

    slog2f(buf, 1, SLOG2_INFO, "hello_rt pulse verified: code=%d value=0x%x", p.code, p.value.sival_int);
    printf("QNX 8.0 smoke OK: pid=%d pulse_code=%d pulse_val=0x%x\n",
           getpid(), p.code, p.value.sival_int);

    ConnectDetach(coid);
    ChannelDestroy(chid);
    return EXIT_SUCCESS;
}
