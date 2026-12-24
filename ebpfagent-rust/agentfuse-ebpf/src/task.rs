#![no_std]
#![no_main]
use aya_ebpf::{
    macros::{cgroup_skb, map},
    maps::{Array, PerCpuArray},
    programs::SkBuffContext,
};
#[map]
static BLOCK: Array<u32> = Array::with_max_entries(1, 0);
// 每 CPU 独立累积：允许字节、允许包数、丢弃字节、丢弃包数。
// skb 长度包含协议开销及重传，与 Token 用量和远端接收量分别统计。
#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);
#[cgroup_skb(egress)]
pub fn task_egress(ctx: SkBuffContext) -> i32 {
    // 读不到开关时按阻断处理，避免映射异常导致意外放行。
    let blocked = BLOCK.get(0).copied().unwrap_or(1) != 0;
    let index = if blocked { 2 } else { 0 };
    // 统计槽缺失只影响计数，包的去留仍由 blocked 决定。
    if let Some(p) = COUNTERS.get_ptr_mut(index) {
        unsafe {
            *p = (*p).wrapping_add(ctx.len() as u64);
        }
    }
    if let Some(p) = COUNTERS.get_ptr_mut(index + 1) {
        unsafe {
            *p = (*p).wrapping_add(1);
        }
    }
    if blocked {
        0
    } else {
        1
    }
}
#[used]
#[no_mangle]
#[link_section = "license"]
static LICENSE: [u8; 4] = *b"GPL\0";
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
