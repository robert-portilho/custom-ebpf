// +build ignore
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Fallback definition for the tracepoint context when kernel headers
 * are not available in the build environment. This matches the layout
 * used by tracepoints: an id/syscall number and an args[] array. */
struct trace_event_raw_sys_enter {
    unsigned long long pad;
    long id;
    unsigned long args[6];
};

/* Estrutura do evento para exportar ao user-space */
struct write_event {
    char message[256];
};

/* Ring buffer para comunicação com user-space */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_write")
int handle_write(struct trace_event_raw_sys_enter *ctx) {
    char comm[16];
    unsigned long fd = ctx->args[0];
    unsigned long buf = ctx->args[1];
    unsigned long count = ctx->args[2];
    char msg[256];

    // Filtra apenas pelo processo 'server'
    bpf_get_current_comm(&comm, sizeof(comm));
    if (!(comm[0] == 's' && comm[1] == 'e' && comm[2] == 'r' && comm[3] == 'v' && 
          comm[4] == 'e' && comm[5] == 'r')) {
        return 0;
    }

    // Filtra apenas stdout (fd=1) ou stderr (fd=2) para evitar captures de sockets
    if (fd != 1 && fd != 2) {
        return 0;
    }

    if (count == 0) return 0;

    unsigned int toread = count < sizeof(msg)-1 ? count : sizeof(msg)-1;
    if (bpf_probe_read_user_str(msg, toread+1, (const void *)buf) > 0) {
        // Aloca espaço no ring buffer e envia para user-space
        struct write_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (!e) return 0;
        
        bpf_probe_read_user_str(e->message, sizeof(e->message), (const void *)buf);
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
