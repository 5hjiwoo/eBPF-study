// hello.bpf.c — tracepoint로 execve 감지 (심플 버전)

typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_execve(void *ctx)
{
    bpf_printk("TP execve: Hello from tracepoint!\n");
    return 0;
}
