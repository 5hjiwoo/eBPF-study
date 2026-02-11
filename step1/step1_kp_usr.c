// step1_kp_usr.c — execve kprobe용 유저 로더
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

    // 1) 실행할 BPF 오브젝트
    obj = bpf_object__open_file("execve_kp.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object file\n");
        return 1;
    }

    // 2) 로드
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }

    // 3) 프로그램 이름 kp_execve 찾기
    prog = bpf_object__find_program_by_name(obj, "kp_execve");
    if (!prog) {
        fprintf(stderr, "Failed to find BPF program 'kp_execve'\n");
        return 1;
    }

    // 4) kprobe attach
    //    false = 함수 진입 지점(enter), "__arm64_sys_execve"는 커널 함수 이름
    link = bpf_program__attach_kprobe(prog, false, "__arm64_sys_execve");
    if (!link) {
        fprintf(stderr, "Failed to attach kprobe\n");
        return 1;
    }

    printf("kprobe attached: __arm64_sys_execve\n");
    printf("Check trace_pipe.\n");

    while (1) {
        sleep(1);
    }
    return 0;
}
