// syscall_kp.bpf.c — KProbe로 "특정한 system call"만 감지 (함수 이름은 유저 프로그램에서 지정)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// 이 프로그램은 "어떤 syscall 함수에 붙을지" 모르는 상태로 작성됨.
// 실제로 어디에 붙을지는 user space에서 bpf_program__attach_kprobe() 호출할 때 결정.
SEC("kprobe")
int kp_syscall(struct pt_regs *ctx)
{
    char comm[16];
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    bpf_get_current_comm(&comm, sizeof(comm));

    // 여기서는 단순히 "어떤 프로세스가 이 kprobe 지점(syscall 함수)에 들어왔는지"만 출력
    bpf_printk("KPROBE syscall hit: pid=%d comm=%s\n", pid, comm);
    return 0;
}
