// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "pulsar/abi/network.h"

#include "vmlinux.h"

#include "bpf/bpf_core_read.h"
#include "bpf/bpf_endian.h"

#include "pulsar/buffer.bpf.h"
#include "pulsar/common.bpf.h"
#include "pulsar/interest_tracking.bpf.h"
#include "pulsar/network.bpf.h"
#include "pulsar/ring.bpf.h"

char LICENSE[] SEC("license") = "GPL v2";

#define IPV4_ADDR_LEN 4
#define IPV6_ADDR_LEN 16

// `ihl` of an IPv4 header and `doff` of a TCP header count 32-bit words.
#define HEADER_WORD_LEN 4

#define MAX_SOCKET_OWNERS 16384

GLOBAL_INTEREST_MAP_DECLARATION;

PULSAR_SCRATCH_TYPE(pulsar_network_message);

// The process each socket belongs to, keyed by the address of its struct
// sock (#418). Packets and TCP state changes are handled in whatever task
// the kernel happens to run, often one unrelated to the socket, so their
// records take the subject from here.
//
// The owner is written in its own syscalls: create, bind, listen, connect,
// accept, send and receive. The last process to use a socket owns it, and a
// connection the kernel accepts takes the owner of its listener. A socket
// nobody used since the probe was attached has no owner, and its records are
// unattributed. LRU: an entry whose socket was freed unseen goes eventually.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u64);
  __type(value, struct pulsar_subject);
  __uint(max_entries, MAX_SOCKET_OWNERS);
} m_sock_owner SEC(".maps");

static __always_inline struct task_struct *current_task(void) {
  return (struct task_struct *)bpf_get_current_task();
}

// The m_sock_owner key of @sk: its address, as a number. LSM and cgroup_skb
// programs get sockets as typed pointers, and before 5.12 the verifier
// doesn't let a helper read a pointer from the stack as a key. What
// bpf_probe_read_kernel copies is a number to the verifier, so the pointer
// goes through it.
static __always_inline __u64 sock_key(const void *sk) {
  __u64 key = 0;
  bpf_probe_read_kernel(&key, sizeof(key), &sk);
  return key;
}

static __always_inline bool subject_equal(const struct pulsar_subject *a,
                                          const struct pulsar_subject *b) {
  return a->tgid == b->tgid && a->ppid == b->ppid &&
         a->start_time == b->start_time && a->uid == b->uid &&
         a->gid == b->gid && a->exec_id == b->exec_id &&
         a->cgroup_id == b->cgroup_id;
}

// Makes the current process the owner of @sk. It runs on every send and
// receive, so the map is written only when the owner changed.
static __always_inline void own(struct sock *sk) {
  if (!sk)
    return;
  __u64 key = sock_key(sk);
  struct pulsar_subject subject = {};
  pulsar_subject_fill(&subject, current_task());
  struct pulsar_subject *owner = bpf_map_lookup_elem(&m_sock_owner, &key);
  if (owner && subject_equal(owner, &subject))
    return;
  bpf_map_update_elem(&m_sock_owner, &key, &subject, BPF_ANY);
}

static __always_inline struct pulsar_subject *owner_of(const void *sk) {
  __u64 key = sock_key(sk);
  return bpf_map_lookup_elem(&m_sock_owner, &key);
}

// Whether records about @owner are wanted. Unattributed records always are.
static __always_inline bool owner_interesting(struct pulsar_subject *owner) {
  return !owner || tracker_is_interesting(&GLOBAL_INTEREST_MAP, owner->tgid,
                                          __func__, false, true);
}

static __always_inline bool is_inet(struct sock *sk) {
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
  return family == AF_INET || family == AF_INET6;
}

static __always_inline __u32 sock_protocol(struct sock *sk) {
  return BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
}

// Fills @addr from a sockaddr the kernel copied from the caller. False for a
// family other than IPv4 and IPv6, or a failed read.
static __always_inline bool address_from_sockaddr(struct pulsar_address *addr,
                                                  struct sockaddr *sa) {
  __u16 family = 0;
  if (bpf_core_read(&family, sizeof(family), &sa->sa_family))
    return false;
  addr->family = family;
  switch (family) {
  case AF_INET: {
    struct sockaddr_in *in = (struct sockaddr_in *)sa;
    return !bpf_core_read(&addr->port, sizeof(addr->port), &in->sin_port) &&
           !bpf_core_read(addr->addr, IPV4_ADDR_LEN, &in->sin_addr);
  }
  case AF_INET6: {
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)sa;
    return !bpf_core_read(&addr->port, sizeof(addr->port), &in6->sin6_port) &&
           !bpf_core_read(&addr->scope_id, sizeof(addr->scope_id),
                          &in6->sin6_scope_id) &&
           !bpf_core_read(addr->addr, IPV6_ADDR_LEN, &in6->sin6_addr);
  }
  default:
    return false;
  }
}

// Fills @addr with the local address of @sk.
static __always_inline bool local_address(struct pulsar_address *addr,
                                          struct sock *sk) {
  struct sock_common *common = &sk->__sk_common;
  __u16 family = BPF_CORE_READ(common, skc_family);
  addr->family = family;
  // Not skc_num: a closing connection gives its port back, which zeroes
  // skc_num before inet_sock_set_state reports TCP_CLOSE.
  addr->port = BPF_CORE_READ((struct inet_sock *)sk, inet_sport);
  switch (family) {
  case AF_INET:
    return !bpf_core_read(addr->addr, IPV4_ADDR_LEN, &common->skc_rcv_saddr);
  case AF_INET6:
    return !bpf_core_read(addr->addr, IPV6_ADDR_LEN,
                          &common->skc_v6_rcv_saddr);
  default:
    return false;
  }
}

// Fills @addr with the address @sk is connected to.
static __always_inline bool remote_address(struct pulsar_address *addr,
                                           struct sock *sk) {
  struct sock_common *common = &sk->__sk_common;
  __u16 family = BPF_CORE_READ(common, skc_family);
  addr->family = family;
  addr->port = BPF_CORE_READ(common, skc_dport);
  switch (family) {
  case AF_INET:
    return !bpf_core_read(addr->addr, IPV4_ADDR_LEN, &common->skc_daddr);
  case AF_INET6:
    return !bpf_core_read(addr->addr, IPV6_ADDR_LEN, &common->skc_v6_daddr);
  default:
    return false;
  }
}

// ------------------------------ Socket owners ------------------------------

PULSAR_LSM_HOOK(socket_post_create, struct socket *, sock, int, family, int,
                type, int, protocol, int, kern);
static __always_inline void on_socket_post_create(void *ctx,
                                                  struct socket *sock,
                                                  int family, int type,
                                                  int protocol, int kern) {
  // Sockets the kernel makes for itself have no owner.
  if (kern || (family != AF_INET && family != AF_INET6))
    return;
  own(BPF_CORE_READ(sock, sk));
}

PULSAR_LSM_HOOK(socket_sendmsg, struct socket *, sock, struct msghdr *, msg,
                int, size);
static __always_inline void on_socket_sendmsg(void *ctx, struct socket *sock,
                                              struct msghdr *msg, int size) {
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (is_inet(sk))
    own(sk);
}

PULSAR_LSM_HOOK(socket_recvmsg, struct socket *, sock, struct msghdr *, msg,
                int, size, int, flags);
static __always_inline void on_socket_recvmsg(void *ctx, struct socket *sock,
                                              struct msghdr *msg, int size,
                                              int flags) {
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (is_inet(sk))
    own(sk);
}

// The kernel creates the socket of an incoming connection when the handshake
// completes, before anyone accepts it. It belongs to the owner of the
// listener until it is accepted, so data that arrives first is attributed.
PULSAR_LSM_HOOK_VOID(inet_csk_clone, struct sock *, newsk,
                     const struct request_sock *, req);
static __always_inline void on_inet_csk_clone(void *ctx, struct sock *newsk,
                                              const struct request_sock *req) {
  // `rsk_listener` in the kernel's sources.
  struct sock *listener = BPF_CORE_READ(req, __req_common.skc_listener);
  struct pulsar_subject *owner = owner_of(listener);
  if (!owner)
    return;
  __u64 key = sock_key(newsk);
  bpf_map_update_elem(&m_sock_owner, &key, owner, BPF_ANY);
}

static __always_inline void forget(struct sock *sk) {
  __u64 key = sock_key(sk);
  bpf_map_delete_elem(&m_sock_owner, &key);
}

// The file type bits of `i_mode`, and the type of sockets (linux/stat.h).
#define PULSAR_S_IFMT 00170000
#define PULSAR_S_IFSOCK 0140000

// Gives sockets that existed before the probes were attached the process
// that holds them, when userspace reads the iterator once at start. A socket
// that a syscall gave an owner since keeps it, and of processes that share a
// socket, the first one visited owns it.
SEC("iter/task_file")
int seed_socket_owners(struct bpf_iter__task_file *ctx) {
  struct task_struct *task = ctx->task;
  struct file *file = ctx->file;
  if (!task || !file)
    return 0;
  umode_t mode = BPF_CORE_READ(file, f_inode, i_mode);
  if ((mode & PULSAR_S_IFMT) != PULSAR_S_IFSOCK)
    return 0;
  // The file of a socket points to its struct socket.
  struct socket *sock = BPF_CORE_READ(file, private_data);
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!sk)
    return 0;
  __u64 key = sock_key(sk);
  struct pulsar_subject subject = {};
  pulsar_subject_fill(&subject, task);
  bpf_map_update_elem(&m_sock_owner, &key, &subject, BPF_NOEXIST);
  return 0;
}

// Written by hand: the function behind the hook is security_sk_free.
#ifdef FEATURE_LSM
SEC("lsm/sk_free_security")
int BPF_PROG(sk_free_security, struct sock *sk) {
  forget(sk);
  return 0;
}
#else
SEC("kprobe/security_sk_free")
int BPF_KPROBE(security_sk_free, struct sock *sk) {
  forget(sk);
  return 0;
}
#endif

// ------------------------- Records of the owner's calls ---------------------

PULSAR_LSM_HOOK(socket_bind, struct socket *, sock, struct sockaddr *, address,
                int, addrlen);
static __always_inline void on_socket_bind(void *ctx, struct socket *sock,
                                           struct sockaddr *address,
                                           int addrlen) {
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!is_inet(sk))
    return;
  own(sk);
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct pulsar_network_bind_record *rec =
      PULSAR_RESERVE(struct pulsar_network_bind_record, PULSAR_CLASS_CONTROL,
                     PULSAR_NETWORK_BIND, current_task());
  if (!rec)
    return;
  rec->body.proto = sock_protocol(sk);
  if (!address_from_sockaddr(&rec->body.source, address))
    rec->body.missing |= PULSAR_NETWORK_MISSING_SOURCE;
  pulsar_submit(rec);
}

PULSAR_LSM_HOOK(socket_listen, struct socket *, sock, int, backlog);
static __always_inline void on_socket_listen(void *ctx, struct socket *sock,
                                             int backlog) {
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!is_inet(sk))
    return;
  own(sk);
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct pulsar_network_listen_record *rec =
      PULSAR_RESERVE(struct pulsar_network_listen_record, PULSAR_CLASS_CONTROL,
                     PULSAR_NETWORK_LISTEN, current_task());
  if (!rec)
    return;
  if (!local_address(&rec->body.source, sk))
    rec->body.missing |= PULSAR_NETWORK_MISSING_SOURCE;
  pulsar_submit(rec);
}

PULSAR_LSM_HOOK(socket_connect, struct socket *, sock, struct sockaddr *,
                address, int, addrlen);
static __always_inline void on_socket_connect(void *ctx, struct socket *sock,
                                              struct sockaddr *address,
                                              int addrlen) {
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!is_inet(sk))
    return;
  own(sk);
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct pulsar_network_connect_record *rec =
      PULSAR_RESERVE(struct pulsar_network_connect_record, PULSAR_CLASS_CONTROL,
                     PULSAR_NETWORK_CONNECT, current_task());
  if (!rec)
    return;
  rec->body.proto = sock_protocol(sk);
  if (!address_from_sockaddr(&rec->body.destination, address))
    rec->body.missing |= PULSAR_NETWORK_MISSING_DESTINATION;
  pulsar_submit(rec);
}

// accept(2) hands the connection to its caller here, once the connection is
// established: the source is the peer, the destination this side.
PULSAR_LSM_HOOK_VOID(sock_graft, struct sock *, sk, struct socket *, parent);
static __always_inline void on_sock_graft(void *ctx, struct sock *sk,
                                          struct socket *parent) {
  if (!is_inet(sk) || sock_protocol(sk) != IPPROTO_TCP)
    return;
  own(sk);
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct pulsar_network_connection_record *rec = PULSAR_RESERVE(
      struct pulsar_network_connection_record, PULSAR_CLASS_CONTROL,
      PULSAR_NETWORK_ACCEPT, current_task());
  if (!rec)
    return;
  if (!remote_address(&rec->body.source, sk))
    rec->body.missing |= PULSAR_NETWORK_MISSING_SOURCE;
  if (!local_address(&rec->body.destination, sk))
    rec->body.missing |= PULSAR_NETWORK_MISSING_DESTINATION;
  pulsar_submit(rec);
}

// ------------------------ Records without a caller -------------------------

// A TCP connection is closed when it reaches TCP_CLOSE, often in softirq:
// the record is about the owner. A listener that stops listening isn't a
// connection.
SEC("raw_tracepoint/inet_sock_set_state")
int BPF_PROG(inet_sock_set_state, struct sock *sk, int oldstate,
             int newstate) {
  if (newstate != TCP_CLOSE || oldstate == TCP_LISTEN ||
      sock_protocol(sk) != IPPROTO_TCP)
    return 0;
  struct pulsar_subject *owner = owner_of(sk);
  if (!owner_interesting(owner))
    return 0;
  struct pulsar_network_connection_record *rec =
      PULSAR_RESERVE_SUBJECT(struct pulsar_network_connection_record,
                             PULSAR_CLASS_CONTROL, PULSAR_NETWORK_CLOSE, owner);
  if (!rec)
    return 0;
  if (!local_address(&rec->body.source, sk))
    rec->body.missing |= PULSAR_NETWORK_MISSING_SOURCE;
  if (!remote_address(&rec->body.destination, sk))
    rec->body.missing |= PULSAR_NETWORK_MISSING_DESTINATION;
  pulsar_submit(rec);
  return 0;
}

// The owner of the socket of @skb. During a handshake the packet's socket is
// a request, which has no owner: its listener's is used.
static __always_inline struct pulsar_subject *
packet_owner(struct __sk_buff *skb) {
  struct bpf_sock *sk = skb->sk;
  if (!sk)
    return NULL;
  struct pulsar_subject *owner = owner_of(sk);
  if (owner)
    return owner;
  struct bpf_sock *listener = bpf_get_listener_sock(sk);
  if (!listener)
    return NULL;
  return owner_of(listener);
}

// Fills the IP addresses and ports of a packet, and the start of its data.
// Returns false, leaving the addresses for the caller to mark missing, when
// a header is cut or invalid. A protocol without ports, or one not parsed,
// keeps port 0 and no data.
static __always_inline bool parse_packet(struct __sk_buff *skb,
                                         struct pulsar_network_message *msg,
                                         struct pulsar_address *from,
                                         struct pulsar_address *to,
                                         __u32 *headers_len) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  __u16 l3_proto = bpf_ntohs(skb->protocol);
  __u8 l4_proto;
  __u32 len;

  switch (l3_proto) {
  case ETH_P_IPV4: {
    struct iphdr *ih = data;
    if ((void *)(ih + 1) > data_end)
      return false;
    l4_proto = ih->protocol;
    from->family = AF_INET;
    to->family = AF_INET;
    __builtin_memcpy(from->addr, &ih->saddr, IPV4_ADDR_LEN);
    __builtin_memcpy(to->addr, &ih->daddr, IPV4_ADDR_LEN);
    // `ihl` comes from the wire and counts IP options too.
    len = ih->ihl * HEADER_WORD_LEN;
    if (len < sizeof(struct iphdr) || data + len > data_end)
      return false;
    break;
  }
  case ETH_P_IPV6: {
    struct ipv6hdr *ih6 = data;
    if ((void *)(ih6 + 1) > data_end)
      return false;
    l4_proto = ih6->nexthdr;
    from->family = AF_INET6;
    to->family = AF_INET6;
    __builtin_memcpy(from->addr, &ih6->saddr, IPV6_ADDR_LEN);
    __builtin_memcpy(to->addr, &ih6->daddr, IPV6_ADDR_LEN);
    len = sizeof(struct ipv6hdr);
    break;
  }
  default:
    return false;
  }
  msg->proto = l4_proto;

  switch (l4_proto) {
  case IPPROTO_ICMP:
    if (data + len + sizeof(struct icmphdr) > data_end)
      return false;
    len += sizeof(struct icmphdr);
    break;
  case IPPROTO_TCP: {
    struct tcphdr *th = data + len;
    if ((void *)(th + 1) > data_end)
      return false;
    // `doff` comes from the wire: a header claiming more than the packet
    // would make the length of the data underflow.
    __u32 tcp_len = th->doff * HEADER_WORD_LEN;
    if (tcp_len < sizeof(struct tcphdr) || data + len + tcp_len > data_end)
      return false;
    from->port = th->source;
    to->port = th->dest;
    len += tcp_len;
    break;
  }
  case IPPROTO_UDP: {
    struct udphdr *uh = data + len;
    if ((void *)(uh + 1) > data_end)
      return false;
    from->port = uh->source;
    to->port = uh->dest;
    len += sizeof(struct udphdr);
    break;
  }
  default:
    LOG_DEBUG("data of L4 protocol %d not parsed", l4_proto);
    *headers_len = 0;
    return true;
  }
  if (len > skb->len)
    return false;
  *headers_len = len;
  return true;
}

// The source of a packet record is this side and the destination the other,
// for both directions.
static __always_inline int process_skb(struct __sk_buff *skb, __u16 kind) {
  struct pulsar_subject *owner = packet_owner(skb);
  if (!owner_interesting(owner))
    return CGROUP_SKB_OK;
  struct pulsar_network_message_scratch *rec = PULSAR_SCRATCH_SUBJECT(
      struct pulsar_network_message_scratch, PULSAR_CLASS_BULK, kind, owner);
  if (!rec)
    return CGROUP_SKB_OK;
  struct pulsar_network_message *msg = &rec->body;
  bool egress = kind == PULSAR_NETWORK_SEND;
  struct pulsar_address *from = egress ? &msg->source : &msg->destination;
  struct pulsar_address *to = egress ? &msg->destination : &msg->source;
  buffer_index_init(&rec->buffer, &msg->data);

  __u32 headers_len = 0;
  if (!parse_packet(skb, msg, from, to, &headers_len)) {
    LOG_DEBUG("packet headers cut or invalid");
    msg->missing |=
        PULSAR_NETWORK_MISSING_SOURCE | PULSAR_NETWORK_MISSING_DESTINATION;
  } else if (headers_len > 0) {
    msg->data_len = skb->len - headers_len;
    buffer_append_skb_bytes(&rec->buffer, &msg->data, skb, headers_len);
  }
  PULSAR_OUTPUT(rec);
  return CGROUP_SKB_OK;
}

SEC("cgroup_skb/egress")
int skb_egress(struct __sk_buff *skb) {
  return process_skb(skb, PULSAR_NETWORK_SEND);
}

SEC("cgroup_skb/ingress")
int skb_ingress(struct __sk_buff *skb) {
  return process_skb(skb, PULSAR_NETWORK_RECEIVE);
}
