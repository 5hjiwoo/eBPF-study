// openat2_tp.bpf.c — tracepoint로 openat2 감지

typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;

typedef int                __s32;
typedef long long          __s64;

typedef __u16              __be16;
typedef __u32              __be32;
typedef __u32              __wsum;

#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// sys_enter_openat2 tracepoint 훅
SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2(void *ctx)
{
    char comm[16];
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    bpf_get_current_comm(&comm, sizeof(comm));
    bpf_printk("TP openat2: pid=%d comm=%s\n", pid, comm);
    return 0;
}
