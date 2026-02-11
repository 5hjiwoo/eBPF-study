// execve_kp.bpf.c — kprobe로 execve 감지

typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;

typedef int                __s32;
typedef long long          __s64;

typedef __u16              __be16;
typedef __u32              __be32;
typedef __u32              __wsum;

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// pt_regs는 여기서 필드 안 쓰니까 forward decl만
struct pt_regs;

char LICENSE[] SEC("license") = "GPL";

// ⚠ ARM64 기준 execve 핸들러 이름: __arm64_sys_execve
// (다르면 /proc/kallsyms | grep execve 해서 이름 바꿔도 됨)
SEC("kprobe/__arm64_sys_execve")
int kp_execve(struct pt_regs *ctx)
{
    char comm[16];
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    bpf_get_current_comm(&comm, sizeof(comm));
    bpf_printk("KPROBE execve: pid=%d comm=%s\n", pid, comm);
    return 0;
}
