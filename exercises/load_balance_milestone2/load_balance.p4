// SPDX-License-Identifier: Apache-2.0
/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

const bit<16> TYPE_QUERY = 0x88B5; // EtherType of query packet

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<3>  ecn;
    bit<6>  ctrl;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

struct metadata {
    bit<14> ecmp_select;
}

// Query Packet
header query_t {
    bit<8>  port_id;
    bit<8>  rsv1;
    bit<16> rsv2;
    bit<64> value;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    tcp_t      tcp;
    query_t    query;
}

register<bit<64>>(256) bytes_per_port; // 以 egress_port 為索引
const bit<32> FLOWLET_TBL_SIZE = 16384;  // 16K buckets
register<bit<48>>(FLOWLET_TBL_SIZE) fl_last_ts;   // 上次看到該 flow 的時間
register<bit<16>>(FLOWLET_TBL_SIZE) fl_last_sel;  // 上一個 flowlet 選到的成員(0..count-1)

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {
    state start {
        transition parse_ethernet;
    }
    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x800: parse_ipv4;
            TYPE_QUERY : parse_query; // parse query packet
            default: accept;
        }
    }
    state parse_query {
        packet.extract(hdr.query);
        transition accept;
    }
    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            6: parse_tcp;
            default: accept;
        }
    }
    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/



control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    action drop() {
        mark_to_drop(standard_metadata);
    }

    // Query Packet
    action do_query_reply() {
        bit<64> cur;
        bytes_per_port.read(cur, (bit<32>)hdr.query.port_id);
        hdr.query.value = cur;

        // 原路回送（MAC 對調，走 ingress_port）
        bit<48> tmp = hdr.ethernet.srcAddr;
        hdr.ethernet.srcAddr = hdr.ethernet.dstAddr;
        hdr.ethernet.dstAddr = tmp;
        standard_metadata.egress_spec = standard_metadata.ingress_port;
    }
    table query_tbl {
        key = { hdr.query.isValid() : exact; }
        actions = { do_query_reply; drop; }
        size = 1;
        default_action = drop();
    }

    action set_ecmp_select(bit<16> ecmp_base, bit<32> ecmp_count) {
        /* TODO: hash on 5-tuple and save the hash result in meta.ecmp_select
           so that the ecmp_nhop table can use it to make a forwarding decision accordingly */
        
        bit<32> h;
        bit<16> sport = hdr.tcp.isValid() ? hdr.tcp.srcPort : 16w0;
        bit<16> dport = hdr.tcp.isValid() ? hdr.tcp.dstPort : 16w0;
        bit<32> seed  = 32w0;  // ← 關鍵：給有寬度的 0

        // 建議用 crc32，並加上 ingress_port 當鹽避免偏態
        hash(h, HashAlgorithm.crc32, seed,
            { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr,
            hdr.ipv4.protocol, sport, dport,
            standard_metadata.ingress_port },
            ecmp_count);

        // v1model 的 hash 回傳值已在 [0, ecmp_count-1]，加上 base 即可
        meta.ecmp_select = (bit<14>)(ecmp_base + (bit<16>)h);
    }
    action set_ecmp_select_pp(bit<16> ecmp_base, bit<32> ecmp_count) {
        bit<32> h;
        bit<32> seed = 32w0;
        // 取低位時間戳 + 封包長度 + ingress_port 做雜湊
        // （v1model 有 standard_metadata.ingress_global_timestamp）
        bit<48> ts = standard_metadata.ingress_global_timestamp;
        hash(h, HashAlgorithm.crc32, seed,
             { ts[15:0], standard_metadata.packet_length, standard_metadata.ingress_port },
             ecmp_count);
        meta.ecmp_select = (bit<14>)(ecmp_base + (bit<16>)h);
    }
    action set_ecmp_select_fl(bit<16> ecmp_base, bit<32> ecmp_count, bit<32> gap_ticks) {
        // 1 取 index：五元組 + ingress_port
        bit<32> idx;
        bit<16> sport = hdr.tcp.isValid() ? hdr.tcp.srcPort : 16w0;
        bit<16> dport = hdr.tcp.isValid() ? hdr.tcp.dstPort : 16w0;
        hash(idx, HashAlgorithm.crc32, 32w0,
            { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.ipv4.protocol,
            sport, dport, standard_metadata.ingress_port },
            FLOWLET_TBL_SIZE); // idx in [0, N-1]

        // 2 讀狀態
        bit<48> now = standard_metadata.ingress_global_timestamp;
        bit<48> last_ts;
        fl_last_ts.read(last_ts, idx);

        bit<16> sel_old;
        fl_last_sel.read(sel_old, idx);

        // 3 判斷是否為新 flowlet
        bit<1> newlet = 0;
        if (now > last_ts) {
            // 注意：gap_ticks 的單位取決於 bmv2 的 timestamp 單位（通常 ns）。
            // 建議先用實驗校準：例如 10ms ≈ 10,000,000 (ns)
            if ( (bit<32>)(now - last_ts) > gap_ticks ) {
                newlet = 1;
            }
        } else {
            // timestamp wrap 或初始狀態，視為新 flowlet
            newlet = 1;
        }

        bit<16> member;
        if (newlet == 1) {
            // 4 新 flowlet：重新選路（加入 now 低位攪拌）
            bit<32> h2;
            hash(h2, HashAlgorithm.crc32, 32w0,
                { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.ipv4.protocol,
                sport, dport, now[15:0], standard_metadata.ingress_port },
                ecmp_count); // in [0, count-1]
            member = (bit<16>)h2;
            fl_last_sel.write(idx, member);
        } else {
            member = sel_old;
        }

        // 5 更新 last_ts，設定 meta.ecmp_select
        fl_last_ts.write(idx, now);
        meta.ecmp_select = (bit<14>)(ecmp_base + member);
    }

    action set_nhop(bit<48> nhop_dmac, bit<32> nhop_ipv4, bit<9> port) {
        hdr.ethernet.dstAddr = nhop_dmac;
        hdr.ipv4.dstAddr = nhop_ipv4;
        standard_metadata.egress_spec = port;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }
    table ecmp_group {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            drop;
            set_ecmp_select;
            set_ecmp_select_pp;
            set_ecmp_select_fl;
        }
        size = 1024;
    }
    table ecmp_nhop {
        key = {
            meta.ecmp_select: exact;
        }
        actions = {
            drop;
            set_nhop;
        }
        size = 2;
    }
    apply {
        /* TODO: apply ecmp_group table and ecmp_nhop table if IPv4 header is
         * valid and TTL hasn't reached zero
         */
        // ecmp_group.apply();
        // ecmp_nhop.apply();

        if (hdr.query.isValid()) {
            // query_tbl.apply();
            do_query_reply();
            return;
        }

        // IPv4 正常封包：只有 TTL > 0 才走表
        if (hdr.ipv4.isValid() && hdr.ipv4.ttl > 0) {
            ecmp_group.apply();
            ecmp_nhop.apply();
        } else if (hdr.ipv4.isValid() && hdr.ipv4.ttl == 0) {
            drop();
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {

    action rewrite_mac(bit<48> smac) {
        hdr.ethernet.srcAddr = smac;
    }
    action drop() {
        mark_to_drop(standard_metadata);
    }
    table send_frame {
        key = {
            standard_metadata.egress_port: exact;
        }
        actions = {
            rewrite_mac;
            drop;
        }
        size = 256;
    }
    apply {
        send_frame.apply();

        // query packet : add bytes
        if (standard_metadata.egress_port != 0) {
            bit<64> cur;
            bytes_per_port.read(cur, (bit<32>)standard_metadata.egress_port);
            cur = cur + (bit<64>)standard_metadata.packet_length;
            bytes_per_port.write((bit<32>)standard_metadata.egress_port, cur);
        }
    }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
     apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.query); // query packet
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
    }
}

/*************************************************************************
***********************  S W I T C H  *******************************
*************************************************************************/

V1Switch(
MyParser(),
MyVerifyChecksum(),
MyIngress(),
MyEgress(),
MyComputeChecksum(),
MyDeparser()
) main;
