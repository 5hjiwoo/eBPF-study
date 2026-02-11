// step4_kp_usr.c — 특정 System Call만 감지하는 KProbe 유저 로더
// 사용 예:
//   sudo ./step4_kp_usr __arm64_sys_execve
//   sudo ./step4_kp_usr __arm64_sys_openat2

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

static int libbpf_print_cb(enum libbpf_print_level level,
                           const char *format, va_list args)
{
    return vfprintf(stderr, format, args);
}

int main(int argc, char **argv)
{
    const char *func_name;
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link;

    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s <kernel_function_name>\n"
            "  e.g. %s __arm64_sys_execve\n"
            "       %s __arm64_sys_openat2\n",
            argv[0], argv[0], argv[0]);
        return 1;
    }

    func_name = argv[1];  // 붙이고 싶은 syscall 함수 이름

    libbpf_set_print(libbpf_print_cb);

    // 1) BPF 오브젝트 열기 (앞에서 빌드할 파일 이름)
    obj = bpf_object__open_file("syscall_kp.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object file\n");
        return 1;
    }

    // 2) BPF 오브젝트 로드
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }

    // 3) BPF 프로그램 찾기 — 위에서 함수 이름을 kp_syscall로 했음
    prog = bpf_object__find_program_by_name(obj, "kp_syscall");
    if (!prog) {
        fprintf(stderr, "Failed to find BPF program 'kp_syscall'\n");
        return 1;
    }

    // 4) KProbe attach
    //    false = 함수 진입 지점(enter)
    link = bpf_program__attach_kprobe(prog, false, func_name);
    if (!link) {
        fprintf(stderr, "Failed to attach kprobe to %s\n", func_name);
        return 1;
    }

    printf("[+] KProbe attached to function: %s\n", func_name);
    printf("[+] Check trace_pipe in another terminal.\n");

    // 5) 프로그램 계속 살아 있게 유지
    while (1) {
        sleep(1);
    }

    // 실제로 여기 도달하진 않겠지만, 형식상
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}
