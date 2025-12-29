#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "e1000_dev.h"

#define TX_RING_SIZE 16
static struct tx_desc tx_ring[TX_RING_SIZE] __attribute__((aligned(16)));
static char *tx_bufs[TX_RING_SIZE];

#define RX_RING_SIZE 16
static struct rx_desc rx_ring[RX_RING_SIZE] __attribute__((aligned(16)));
static char *rx_bufs[RX_RING_SIZE];

// remember where the e1000's registers live.
static volatile uint32 *regs;

struct spinlock e1000_lock;

// called by pci_init().
// xregs is the memory address at which the
// e1000's registers are mapped.
void
e1000_init(uint32 *xregs)
{
  int i;

  initlock(&e1000_lock, "e1000");

  regs = xregs;

  // Reset the device
  regs[E1000_IMS] = 0; // disable interrupts
  regs[E1000_CTL] |= E1000_CTL_RST;
  regs[E1000_IMS] = 0; // redisable interrupts
  __sync_synchronize();

  // [E1000 14.5] Transmit initialization
  memset(tx_ring, 0, sizeof(tx_ring));
  for (i = 0; i < TX_RING_SIZE; i++) {
    tx_ring[i].status = E1000_TXD_STAT_DD;
    tx_bufs[i] = 0;
  }
  regs[E1000_TDBAL] = (uint64) tx_ring;
  if(sizeof(tx_ring) % 128 != 0)
    panic("e1000");
  regs[E1000_TDLEN] = sizeof(tx_ring);
  regs[E1000_TDH] = regs[E1000_TDT] = 0;
  
  // [E1000 14.4] Receive initialization
  memset(rx_ring, 0, sizeof(rx_ring));
  for (i = 0; i < RX_RING_SIZE; i++) {
    rx_bufs[i] = kalloc();
    if (!rx_bufs[i])
      panic("e1000");
    rx_ring[i].addr = (uint64) rx_bufs[i];
    rx_ring[i].length = 2048; // 缓冲区大小
  }
  regs[E1000_RDBAL] = (uint64) rx_ring;
  if(sizeof(rx_ring) % 128 != 0)
    panic("e1000");
  regs[E1000_RDH] = 0;
  regs[E1000_RDT] = RX_RING_SIZE - 1;
  regs[E1000_RDLEN] = sizeof(rx_ring);

  // filter by qemu's MAC address, 52:54:00:12:34:56
  regs[E1000_RA] = 0x12005452;
  regs[E1000_RA+1] = 0x5634 | (1<<31);
  // multicast table
  for (int i = 0; i < 4096/32; i++)
    regs[E1000_MTA + i] = 0;

  // transmitter control bits.
  regs[E1000_TCTL] = E1000_TCTL_EN |  // enable
    E1000_TCTL_PSP |                  // pad short packets
    (0x10 << E1000_TCTL_CT_SHIFT) |   // collision stuff
    (0x40 << E1000_TCTL_COLD_SHIFT);
  regs[E1000_TIPG] = 10 | (8<<10) | (6<<20); // inter-pkt gap

  // receiver control bits.
  regs[E1000_RCTL] = E1000_RCTL_EN | // enable receiver
    E1000_RCTL_BAM |                 // enable broadcast
    E1000_RCTL_SZ_2048 |             // 2048-byte rx buffers
    E1000_RCTL_SECRC;                // strip CRC
  
  // ask e1000 for receive interrupts.
  regs[E1000_RDTR] = 0; // interrupt after every received packet (no timer)
  regs[E1000_RADV] = 0; // interrupt after every packet (no timer)
  regs[E1000_IMS] = (1 << 7); // RXDW -- Receiver Descriptor Write Back
}

int
e1000_transmit(char *buf, int len)
{
  //
  // Your code here.
  //
  // buf contains an ethernet frame; program it into
  // the TX descriptor ring so that the e1000 sends it. Stash
  // a pointer so that it can be freed after send completes.
  //
  acquire(&e1000_lock);
  
  // 第一步：清理所有已完成的发送缓冲区
  // TDH是硬件维护的，指向下一个要发送的描述符
  // TDT是软件维护的，指向下一个要填充的描述符
  // 我们需要检查从TDH到TDT之间的所有描述符，释放那些DD标志位被设置的缓冲区
  int tdh = regs[E1000_TDH];
  int tdt = regs[E1000_TDT];
  
  // 清理已完成的发送缓冲区
  while(tdh != tdt) {
    if((tx_ring[tdh].status & E1000_TXD_STAT_DD) != 0) {
      if(tx_bufs[tdh]) {
        kfree(tx_bufs[tdh]);
        tx_bufs[tdh] = 0;
      }
      tx_ring[tdh].status = 0;
      tdh = (tdh + 1) % TX_RING_SIZE;
      regs[E1000_TDH] = tdh;
    } else {
      break;
    }
  }
  
  // 第二步：获取下一个描述符位置（Tail指针）
  int idx = regs[E1000_TDT];
  
  // 第三步：检查发送环是否溢出
  // 如果描述符的 DD 标志位为0，说明网卡还在处理这个描述符，发送环已满
  if((tx_ring[idx].status & E1000_TXD_STAT_DD) == 0) {
    release(&e1000_lock);
    return -1;
  }
  
  // 第四步：释放之前该描述符对应的缓冲区（如果有）
  if(tx_bufs[idx]) {
    kfree(tx_bufs[idx]);
    tx_bufs[idx] = 0;
  }
  
  // 第五步：填充描述符
  tx_ring[idx].addr = (uint64) buf;
  tx_ring[idx].length = len;
  tx_ring[idx].cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_RS; // End of Packet, Report Status
  tx_ring[idx].status = 0; // 清除状态位，等待网卡设置
  
  // 第六步：保存缓冲区指针，用于之后释放
  tx_bufs[idx] = buf;
  
  // 第七步：更新 E1000_TDT 寄存器（加1取模）
  regs[E1000_TDT] = (idx + 1) % TX_RING_SIZE;
  
  release(&e1000_lock);
  return 0;
}

static void
e1000_recv(void)
{
  //
  // Your code here.
  //
  // Check for packets that have arrived from the e1000
  // Create and deliver a buf for each packet (using net_rx()).
  //
  acquire(&e1000_lock);
  
  // 第一步：获取下一个要处理的描述符位置
  // RDT 指向最后一个已处理的描述符，所以下一个是 (RDT + 1) % RX_RING_SIZE
  int idx = (regs[E1000_RDT] + 1) % RX_RING_SIZE;
  
  // 循环处理所有待处理的描述符
  while((rx_ring[idx].status & E1000_RXD_STAT_DD) != 0) {
    // 第二步：检查是否有新数据包（DD标志位已检查）
    
    // 第四步：调用 net_rx() 传递数据包
    char *buf = (char *)rx_ring[idx].addr;
    int len = rx_ring[idx].length;
    
    // 第五步：分配新缓冲区替换接收环中的缓冲区（在调用 net_rx 之前）
    // 因为 net_rx 会释放缓冲区，所以我们需要先分配新缓冲区
    char *new_buf = kalloc();
    if(!new_buf) {
      // 如果分配失败，跳过这个包（保持接收环缓冲区不变）
      // 注意：这会导致数据包丢失，但避免了内存泄漏
      rx_ring[idx].status = 0;
      idx = (idx + 1) % RX_RING_SIZE;
      continue;
    }
    
    // 更新描述符，使其指向新缓冲区（用于下次接收）
    rx_ring[idx].addr = (uint64) new_buf;
    rx_ring[idx].length = 2048; // 缓冲区大小
    rx_ring[idx].status = 0; // 清除状态位
    rx_bufs[idx] = new_buf; // 更新缓冲区指针数组
    
    // 释放锁，因为 net_rx 可能会调用其他函数
    release(&e1000_lock);
    
    // 调用 net_rx 传递数据包（net_rx 会负责释放 buf）
    net_rx(buf, len);
    
    acquire(&e1000_lock);
    
    // 第六步：更新 E1000_RDT 寄存器
    regs[E1000_RDT] = idx;
    
    // 移动到下一个描述符
    idx = (idx + 1) % RX_RING_SIZE;
  }
  
  release(&e1000_lock);
}

void
e1000_intr(void)
{
  // tell the e1000 we've seen this interrupt;
  // without this the e1000 won't raise any
  // further interrupts.
  regs[E1000_ICR] = 0xffffffff;

  e1000_recv();
}
