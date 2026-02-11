// step1_tp_usr.c — execve tracepoint용 유저 로더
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

    // 1) BPF 오브젝트 열기
    obj = bpf_object__open_file("execve_tp.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object file\n");
        return 1;
    }

    // 2) 로드 (verifier 통과)
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }

    // 3) 프로그램 찾기 — 위에서 함수 이름 tp_execve
    prog = bpf_object__find_program_by_name(obj, "tp_execve");
    if (!prog) {
        fprintf(stderr, "Failed to find BPF program 'tp_execve'\n");
        return 1;
    }

    // 4) tracepoint attach
    link = bpf_program__attach_tracepoint(prog, "syscalls", "sys_enter_execve");
    if (!link) {
        fprintf(stderr, "Failed to attach tracepoint\n");
        return 1;
    }

    printf("Tracepoint attached: syscalls:sys_enter_execve\n");
    printf("Check trace_pipe.\n");

    // 5) 살아 있게 유지
    while (1) {
        sleep(1);
    }
    return 0;
}
