// step2_tp_usr.c — openat2 tracepoint용 유저 로더
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

static int libbpf_print_cb(enum libbpf_print_level level,
                           const char *format, va_list args)
{
    return vfprintf(stderr, format, args);
}

int main(void)
{
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link;

    libbpf_set_print(libbpf_print_cb);

    obj = bpf_object__open_file("openat2_tp.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object file\n");
        return 1;
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }

    prog = bpf_object__find_program_by_name(obj, "tp_openat2");
    if (!prog) {
        fprintf(stderr, "Failed to find BPF program 'tp_openat2'\n");
        return 1;
    }

    link = bpf_program__attach_tracepoint(prog, "syscalls", "sys_enter_openat2");
    if (!link) {
        fprintf(stderr, "Failed to attach tracepoint\n");
        return 1;
    }

    printf("Tracepoint attached: syscalls:sys_enter_openat2\n");
    printf("Check trace_pipe.\n");

    while (1) {
        sleep(1);
    }
    return 0;
}
