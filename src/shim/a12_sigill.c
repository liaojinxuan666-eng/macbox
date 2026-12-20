#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__APPLE__) && defined(__aarch64__)
#include <sys/ucontext.h>

static struct sigaction g_prev_sigill;

static double emulate_frint_bound(double val, bool is_64bit, bool toward_zero) {
    if (isnan(val) || isinf(val)) {
        return is_64bit ? -9223372036854775808.0 : -2147483648.0;
    }
    double r = toward_zero ? trunc(val) : rint(val);
    if (is_64bit) {
        if (r < -9223372036854775808.0 || r >= 9223372036854775808.0) {
            return -9223372036854775808.0;
        }
    } else {
        if (r < -2147483648.0 || r >= 2147483648.0) {
            return -2147483648.0;
        }
    }
    return r;
}

static void a12_sigill_handler(int sig, siginfo_t *info, void *uctx_raw) {
    (void)info;
    ucontext_t *uctx = (ucontext_t *)uctx_raw;
    if (!uctx || !uctx->uc_mcontext) {
        goto fallback;
    }

    uint64_t pc = uctx->uc_mcontext->__ss.__pc;
    if (pc == 0 || (pc & 3u) != 0) {
        goto fallback;
    }

    uint32_t insn = *(const uint32_t *)(uintptr_t)pc;

    /* 1. ARMv8.5-A SB (Speculation Barrier): 0xD50330FF -> safe NOP on A12 */
    if (insn == 0xD50330FFu) {
        uctx->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }

    /* 2. ARMv8.5-A BTI hints: 0xD503241F | (targets << 6) -> safe NOP on A12 */
    if ((insn & 0xFFFFFF3Fu) == 0xD503241Fu) {
        uctx->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }

    /*
     * 3. ARMv8.5-A FRINT32Z / FRINT32X / FRINT64Z / FRINT64X
     *    Encoding: 0001_1110 [ftype:23:22] 1 0100 [opc:16:15] 10000 [Rn:9:5] [Rd:4:0]
     *    opc: 00=FRINT32Z, 01=FRINT32X, 10=FRINT64Z, 11=FRINT64X
     */
    if ((insn & 0xFF3E7C00u) == 0x1E284000u) {
        uint32_t ftype = (insn >> 22) & 0x3u;
        uint32_t opc   = (insn >> 15) & 0x3u;
        uint32_t rn    = (insn >> 5)  & 0x1fu;
        uint32_t rd    = insn & 0x1fu;

        if (ftype == 0u || ftype == 1u) {
            bool is_64bit = (opc >= 2u);
            bool toward_zero = ((opc & 1u) == 0u);

            if (ftype == 0u) {
                float in_f = 0.0f;
                memcpy(&in_f, &uctx->uc_mcontext->__ns.__v[rn], sizeof(in_f));
                float out_f = (float)emulate_frint_bound((double)in_f, is_64bit, toward_zero);
                memset(&uctx->uc_mcontext->__ns.__v[rd], 0, sizeof(uctx->uc_mcontext->__ns.__v[rd]));
                memcpy(&uctx->uc_mcontext->__ns.__v[rd], &out_f, sizeof(out_f));
            } else {
                double in_d = 0.0;
                memcpy(&in_d, &uctx->uc_mcontext->__ns.__v[rn], sizeof(in_d));
                double out_d = emulate_frint_bound(in_d, is_64bit, toward_zero);
                memset(&uctx->uc_mcontext->__ns.__v[rd], 0, sizeof(uctx->uc_mcontext->__ns.__v[rd]));
                memcpy(&uctx->uc_mcontext->__ns.__v[rd], &out_d, sizeof(out_d));
            }
            uctx->uc_mcontext->__ss.__pc = pc + 4;
            return;
        }
    }

fallback:
    /* Restore default handler and re-raise so crash reports show exact PC */
    sigaction(sig, &g_prev_sigill, NULL);
    raise(sig);
}

void macbox_a12_sigill_install(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = a12_sigill_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &g_prev_sigill);
}

#else

void macbox_a12_sigill_install(void) {
    /* No-op on non-Apple-ARM64 build hosts */
}

#endif
