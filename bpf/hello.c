// +build ignore
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/string.h>

struct execve_args {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long int __unused;
    const char *filename;
    const char *const *argv;
};

SEC("tracepoint/syscalls/sys_enter_execve")
int hello_exec(struct execve_args *ctx) {
    char comm[16];
    char arg1[32];
    const char *argp;

    // Filtro 1: Pega o nome do processo atual
    bpf_get_current_comm(&comm, sizeof(comm));

    // Só prosseguimos se o comando for o 'true' (que o Go chama)
    // No Linux, o comando 'true' costuma aparecer como "true"
    //bpf_printk("Robert -> Comando executado: %s\n", comm);
    if (comm[0] == 's' && comm[1] == 'e' && comm[2] == 'r' && comm[3] == 'v' && comm[4] == 'e' && comm[5] == 'r') {

        // Filtro 2: Lê primeiro o ponteiro `argv` (está no contexto do tracepoint)
        // e só então lê `argv[1]` da memória do usuário.
        const char *const *argv = NULL;
        if (bpf_probe_read_kernel(&argv, sizeof(argv), &ctx->argv) == 0 && argv) {
            if (bpf_probe_read_user(&argp, sizeof(argp), &argv[1]) == 0 && argp) {
                bpf_probe_read_user_str(&arg1, sizeof(arg1), argp);
                bpf_printk("Parametro HTTP capturado: %s\n", arg1);
            }
        }
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";