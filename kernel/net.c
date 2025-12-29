#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "net.h"

// xv6's ethernet and IP addresses
static uint8 local_mac[ETHADDR_LEN] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
static uint32 local_ip = MAKE_IP_ADDR(10, 0, 2, 15);

// qemu host's ethernet address.
static uint8 host_mac[ETHADDR_LEN] = { 0x52, 0x55, 0x0a, 0x00, 0x02, 0x02 };

static struct spinlock netlock;

// UDP 数据包队列结构
#define PKT_QUEUE_SIZE 16
struct pkt_queue {
  char *bufs[PKT_QUEUE_SIZE];  // 数据包缓冲区数组
  int lens[PKT_QUEUE_SIZE];   // 数据包长度数组
  uint32 srcs[PKT_QUEUE_SIZE]; // 源IP地址数组
  uint16 sports[PKT_QUEUE_SIZE]; // 源端口数组
  int head;                    // 队列头
  int tail;                    // 队列尾
  int count;                   // 队列中数据包数量
};

// 端口绑定结构
#define MAX_PORTS 64
struct port_binding {
  short port;                  // 端口号
  struct proc *proc;           // 绑定的进程
  struct pkt_queue queue;     // 数据包队列
  struct spinlock lock;        // 保护队列的锁
};

static struct port_binding bindings[MAX_PORTS];
static int num_bindings = 0;

void
netinit(void)
{
  initlock(&netlock, "netlock");
  
  // 初始化端口绑定数组
  for(int i = 0; i < MAX_PORTS; i++) {
    bindings[i].port = 0;
    bindings[i].proc = 0;
    bindings[i].queue.head = 0;
    bindings[i].queue.tail = 0;
    bindings[i].queue.count = 0;
    initlock(&bindings[i].lock, "port_binding");
  }
  num_bindings = 0;
}


//
// bind(int port)
// prepare to receive UDP packets address to the port,
// i.e. allocate any queues &c needed.
//
uint64
sys_bind(void)
{
  //
  // Your code here.
  //
  int port;
  struct proc *p = myproc();
  
  argint(0, &port);
  
  acquire(&netlock);
  
  // 检查是否已经绑定
  for(int i = 0; i < num_bindings; i++) {
    if(bindings[i].port == port) {
      release(&netlock);
      return -1; // 端口已被绑定
    }
  }
  
  // 检查是否有空闲位置
  if(num_bindings >= MAX_PORTS) {
    release(&netlock);
    return -1; // 没有空闲位置
  }
  
  // 创建新的绑定
  int idx = num_bindings++;
  bindings[idx].port = port;
  bindings[idx].proc = p;
  bindings[idx].queue.head = 0;
  bindings[idx].queue.tail = 0;
  bindings[idx].queue.count = 0;
  
  release(&netlock);
  return 0;
}

//
// 清理进程的所有绑定和队列中的数据包
// 在进程退出时调用
//
void
netcleanup(struct proc *p)
{
  acquire(&netlock);
  
  // 遍历所有绑定，清理属于该进程的绑定
  for(int i = 0; i < num_bindings; i++) {
    if(bindings[i].proc == p) {
      acquire(&bindings[i].lock);
      
      // 释放队列中所有数据包
      while(bindings[i].queue.count > 0) {
        int idx = bindings[i].queue.head;
        char *buf = bindings[i].queue.bufs[idx];
        if(buf) {
          kfree(buf);
          bindings[i].queue.bufs[idx] = 0;
        }
        bindings[i].queue.head = (bindings[i].queue.head + 1) % PKT_QUEUE_SIZE;
        bindings[i].queue.count--;
      }
      
      release(&bindings[i].lock);
      
      // 移除绑定（将后面的绑定前移）
      for(int j = i; j < num_bindings - 1; j++) {
        bindings[j] = bindings[j + 1];
      }
      // 重置最后一个绑定
      bindings[num_bindings - 1].port = 0;
      bindings[num_bindings - 1].proc = 0;
      bindings[num_bindings - 1].queue.head = 0;
      bindings[num_bindings - 1].queue.tail = 0;
      bindings[num_bindings - 1].queue.count = 0;
      num_bindings--;
      i--; // 重新检查当前位置
    }
  }
  
  release(&netlock);
}

//
// unbind(int port)
// release any resources previously created by bind(port);
// from now on UDP packets addressed to port should be dropped.
//
uint64
sys_unbind(void)
{
  //
  // Optional: Your code here.
  //

  return 0;
}

//
// recv(int dport, int *src, short *sport, char *buf, int maxlen)
// if there's a received UDP packet already queued that was
// addressed to dport, then return it.
// otherwise wait for such a packet.
//
// sets *src to the IP source address.
// sets *sport to the UDP source port.
// copies up to maxlen bytes of UDP payload to buf.
// returns the number of bytes copied,
// and -1 if there was an error.
//
// dport, *src, and *sport are host byte order.
// bind(dport) must previously have been called.
//
uint64
sys_recv(void)
{
  //
  // Your code here.
  //
  int dport;
  uint64 src_addr, sport_addr, buf_addr;
  int maxlen;
  struct proc *p = myproc();
  
  argint(0, &dport);
  argaddr(1, &src_addr);
  argaddr(2, &sport_addr);
  argaddr(3, &buf_addr);
  argint(4, &maxlen);
  
  acquire(&netlock);
  
  // 查找对应的端口绑定
  struct port_binding *binding = 0;
  for(int i = 0; i < num_bindings; i++) {
    if(bindings[i].port == dport && bindings[i].proc == p) {
      binding = &bindings[i];
      break;
    }
  }
  
  if(!binding) {
    release(&netlock);
    return -1; // 端口未绑定或不是当前进程绑定的
  }
  
  acquire(&binding->lock);
  release(&netlock);
  
  // 如果队列为空，等待数据包
  while(binding->queue.count == 0) {
    if(killed(p)) {
      release(&binding->lock);
      return -1;
    }
    sleep(&binding->queue, &binding->lock);
  }
  
  // 从队列中取出一个数据包
  int idx = binding->queue.head;
  char *buf = binding->queue.bufs[idx];
  uint32 src_ip = binding->queue.srcs[idx];
  uint16 sport = binding->queue.sports[idx];
  
  // 更新队列
  binding->queue.head = (binding->queue.head + 1) % PKT_QUEUE_SIZE;
  binding->queue.count--;
  
  release(&binding->lock);
  
  // 解析 UDP 包，提取 payload
  struct eth *eth = (struct eth *) buf;
  struct ip *ip = (struct ip *)(eth + 1);
  struct udp *udp = (struct udp *)(ip + 1);
  char *payload = (char *)(udp + 1);
  
  // 计算 UDP payload 长度
  int udp_len = ntohs(udp->ulen) - sizeof(struct udp);
  int payload_len = udp_len;
  if(payload_len > maxlen) {
    payload_len = maxlen;
  }
  
  // 将 payload 拷贝到用户空间
  int copied = 0;
  if(copyout(p->pagetable, buf_addr, payload, payload_len) < 0) {
    kfree(buf);
    return -1;
  }
  copied = payload_len;
  
  // 将源IP地址拷贝到用户空间（主机字节序）
  if(copyout(p->pagetable, src_addr, (char *)&src_ip, sizeof(src_ip)) < 0) {
    kfree(buf);
    return -1;
  }
  
  // 将源端口拷贝到用户空间（主机字节序）
  if(copyout(p->pagetable, sport_addr, (char *)&sport, sizeof(sport)) < 0) {
    kfree(buf);
    return -1;
  }
  
  // 释放数据包缓冲区
  kfree(buf);
  
  return copied;
}

// This code is lifted from FreeBSD's ping.c, and is copyright by the Regents
// of the University of California.
static unsigned short
in_cksum(const unsigned char *addr, int len)
{
  int nleft = len;
  const unsigned short *w = (const unsigned short *)addr;
  unsigned int sum = 0;
  unsigned short answer = 0;

  /*
   * Our algorithm is simple, using a 32 bit accumulator (sum), we add
   * sequential 16 bit words to it, and at the end, fold back all the
   * carry bits from the top 16 bits into the lower 16 bits.
   */
  while (nleft > 1)  {
    sum += *w++;
    nleft -= 2;
  }

  /* mop up an odd byte, if necessary */
  if (nleft == 1) {
    *(unsigned char *)(&answer) = *(const unsigned char *)w;
    sum += answer;
  }

  /* add back carry outs from top 16 bits to low 16 bits */
  sum = (sum & 0xffff) + (sum >> 16);
  sum += (sum >> 16);
  /* guaranteed now that the lower 16 bits of sum are correct */

  answer = ~sum; /* truncate to 16 bits */
  return answer;
}

//
// send(int sport, int dst, int dport, char *buf, int len)
//
uint64
sys_send(void)
{
  struct proc *p = myproc();
  int sport;
  int dst;
  int dport;
  uint64 bufaddr;
  int len;

  argint(0, &sport);
  argint(1, &dst);
  argint(2, &dport);
  argaddr(3, &bufaddr);
  argint(4, &len);

  int total = len + sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp);
  if(total > PGSIZE)
    return -1;

  char *buf = kalloc();
  if(buf == 0){
    printf("sys_send: kalloc failed\n");
    return -1;
  }
  memset(buf, 0, PGSIZE);

  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, host_mac, ETHADDR_LEN);
  memmove(eth->shost, local_mac, ETHADDR_LEN);
  eth->type = htons(ETHTYPE_IP);

  struct ip *ip = (struct ip *)(eth + 1);
  ip->ip_vhl = 0x45; // version 4, header length 4*5
  ip->ip_tos = 0;
  ip->ip_len = htons(sizeof(struct ip) + sizeof(struct udp) + len);
  ip->ip_id = 0;
  ip->ip_off = 0;
  ip->ip_ttl = 100;
  ip->ip_p = IPPROTO_UDP;
  ip->ip_src = htonl(local_ip);
  ip->ip_dst = htonl(dst);
  ip->ip_sum = in_cksum((unsigned char *)ip, sizeof(*ip));

  struct udp *udp = (struct udp *)(ip + 1);
  udp->sport = htons(sport);
  udp->dport = htons(dport);
  udp->ulen = htons(len + sizeof(struct udp));

  char *payload = (char *)(udp + 1);
  if(copyin(p->pagetable, payload, bufaddr, len) < 0){
    kfree(buf);
    printf("send: copyin failed\n");
    return -1;
  }

  if(e1000_transmit(buf, total) < 0){
    // 发送失败，释放缓冲区
    kfree(buf);
    return -1;
  }

  return 0;
}

void
ip_rx(char *buf, int len)
{
  // don't delete this printf; make grade depends on it.
  static int seen_ip = 0;
  if(seen_ip == 0)
    printf("ip_rx: received an IP packet\n");
  seen_ip = 1;

  //
  // Your code here.
  //
  struct eth *eth = (struct eth *) buf;
  struct ip *ip = (struct ip *)(eth + 1);
  
  // 检查是否是 UDP 包
  if(ip->ip_p != IPPROTO_UDP) {
    kfree(buf);
    return;
  }
  
  // 检查目标 IP 地址是否是本机
  if(ntohl(ip->ip_dst) != local_ip) {
    kfree(buf);
    return;
  }
  
  // 检查数据包长度
  if(len < sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp)) {
    kfree(buf);
    return;
  }
  
  struct udp *udp = (struct udp *)(ip + 1);
  uint16 dport = ntohs(udp->dport); // 目标端口（网络字节序转主机字节序）
  
  acquire(&netlock);
  
  // 查找对应的端口绑定
  struct port_binding *binding = 0;
  for(int i = 0; i < num_bindings; i++) {
    if(bindings[i].port == dport) {
      binding = &bindings[i];
      break;
    }
  }
  
  if(!binding) {
    // 没有进程绑定此端口，丢弃数据包
    release(&netlock);
    kfree(buf);
    return;
  }
  
  acquire(&binding->lock);
  release(&netlock);
  
  // 检查队列是否已满
  if(binding->queue.count >= PKT_QUEUE_SIZE) {
    // 队列已满，丢弃数据包
    release(&binding->lock);
    kfree(buf);
    return;
  }
  
  // 将数据包加入队列
  int idx = binding->queue.tail;
  binding->queue.bufs[idx] = buf;
  binding->queue.lens[idx] = len;
  binding->queue.srcs[idx] = ntohl(ip->ip_src); // 源IP地址（网络字节序转主机字节序）
  binding->queue.sports[idx] = ntohs(udp->sport); // 源端口（网络字节序转主机字节序）
  binding->queue.tail = (binding->queue.tail + 1) % PKT_QUEUE_SIZE;
  binding->queue.count++;
  
  // 唤醒等待该队列的进程
  wakeup(&binding->queue);
  
  release(&binding->lock);
}

//
// send an ARP reply packet to tell qemu to map
// xv6's ip address to its ethernet address.
// this is the bare minimum needed to persuade
// qemu to send IP packets to xv6; the real ARP
// protocol is more complex.
//
void
arp_rx(char *inbuf)
{
  static int seen_arp = 0;

  if(seen_arp){
    kfree(inbuf);
    return;
  }
  printf("arp_rx: received an ARP packet\n");
  seen_arp = 1;

  struct eth *ineth = (struct eth *) inbuf;
  struct arp *inarp = (struct arp *) (ineth + 1);

  char *buf = kalloc();
  if(buf == 0)
    panic("send_arp_reply");
  
  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, ineth->shost, ETHADDR_LEN); // ethernet destination = query source
  memmove(eth->shost, local_mac, ETHADDR_LEN); // ethernet source = xv6's ethernet address
  eth->type = htons(ETHTYPE_ARP);

  struct arp *arp = (struct arp *)(eth + 1);
  arp->hrd = htons(ARP_HRD_ETHER);
  arp->pro = htons(ETHTYPE_IP);
  arp->hln = ETHADDR_LEN;
  arp->pln = sizeof(uint32);
  arp->op = htons(ARP_OP_REPLY);

  memmove(arp->sha, local_mac, ETHADDR_LEN);
  arp->sip = htonl(local_ip);
  memmove(arp->tha, ineth->shost, ETHADDR_LEN);
  arp->tip = inarp->sip;

  if(e1000_transmit(buf, sizeof(*eth) + sizeof(*arp)) < 0){
    // 发送失败，释放缓冲区
    kfree(buf);
  }

  kfree(inbuf);
}

void
net_rx(char *buf, int len)
{
  struct eth *eth = (struct eth *) buf;

  if(len >= sizeof(struct eth) + sizeof(struct arp) &&
     ntohs(eth->type) == ETHTYPE_ARP){
    arp_rx(buf);
  } else if(len >= sizeof(struct eth) + sizeof(struct ip) &&
     ntohs(eth->type) == ETHTYPE_IP){
    ip_rx(buf, len);
  } else {
    kfree(buf);
  }
}
