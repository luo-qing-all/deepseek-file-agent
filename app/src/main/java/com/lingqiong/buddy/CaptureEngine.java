package com.lingqiong.buddy;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;

/**
 * [v27] 抓包引擎（纯 Java 用户态转发）。
 *
 * 流程：从 TUN 读原始 IPv4 包 → 解析 TCP/UDP → 用真实 socket 转发到目标 →
 *       把响应重新封装成 IP 包写回 TUN；同时记录连接 / HTTP / 域名(SNI/DNS) 信息。
 *
 * 说明：只处理 IPv4；HTTPS 正文为密文，仅能提取 SNI 域名（正文解密见后续阶段）。
 */
public class CaptureEngine implements Runnable {

    private final ParcelFileDescriptor tun;
    private final VpnService service;
    private final FileInputStream in;
    private final FileOutputStream out;
    private volatile boolean running = true;
    private final Object writeLock = new Object();

    private final ConcurrentHashMap<String, TcpConn> tcpConns = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, UdpConn> udpConns = new ConcurrentHashMap<>();

    // [v28] HTTPS 解密（MITM）
    private volatile MitmCa mitm = null;
    private volatile boolean decryptHttps = false;
    /* [v131] MITM 握手失败的 host 黑名单：后续同 host 直连透传。
       原来失败就 close()，等于把这个 App 的网络打断（用户看到「红叉」且 App 断网）。 */
    private static final java.util.Set<String> MITM_FAILED = java.util.Collections.synchronizedSet(new java.util.HashSet<String>());
    public static void markMitmFailed(String host) {
        try { if (host != null && !host.isEmpty()) MITM_FAILED.add(host); } catch (Throwable ignore) {}
    }
    public static boolean isMitmFailed(String host) {
        try { return host != null && MITM_FAILED.contains(host); } catch (Throwable t) { return false; }
    }
    public static void clearMitmFailed() { try { MITM_FAILED.clear(); } catch (Throwable ignore) {} }

    public void setMitm(MitmCa ca, boolean decrypt) { this.mitm = ca; this.decryptHttps = decrypt; }

    public CaptureEngine(ParcelFileDescriptor tun, VpnService service) {
        this.tun = tun;
        this.service = service;
        this.in = new FileInputStream(tun.getFileDescriptor());
        this.out = new FileOutputStream(tun.getFileDescriptor());
    }

    public void stop() { running = false; }

    @Override
    public void run() {
        byte[] buf = new byte[32767];
        // [v83] 自动停止看门狗：即使一个包都没来，到点也要停（AI 指定了 duration 时）
        Thread watchdog = new Thread(new Runnable() {
            public void run() {
                while (running) {
                    try { Thread.sleep(500); } catch (Throwable ignore) { return; }
                    try { CaptureStore.tickAutoStop(); } catch (Throwable ignore) {}
                }
            }
        }, "cap-autostop");
        watchdog.setDaemon(true);
        watchdog.start();
        while (running) {
            int len;
            try {
                len = in.read(buf);
            } catch (Throwable t) {
                break;
            }
            if (len <= 0) continue;
            try {
                handleIp(buf, len);
            } catch (Throwable ignore) {}
        }
        closeAll();
    }

    private void closeAll() {
        for (TcpConn c : tcpConns.values()) {
            try { c.closed = true; if (c.sock != null) c.sock.close(); } catch (Throwable ignore) {}
        }
        for (UdpConn c : udpConns.values()) {
            try { if (c.sock != null) c.sock.close(); } catch (Throwable ignore) {}
        }
        tcpConns.clear();
        udpConns.clear();
    }

    // ============================ IP 层 ============================
    private void handleIp(byte[] p, int len) {
        if (len < 20) return;
        int vihl = p[0] & 0xff;
        if ((vihl >> 4) != 4) return;              // 仅 IPv4
        int ihl = (vihl & 0x0f) * 4;
        if (ihl < 20 || len < ihl) return;
        int proto = p[9] & 0xff;
        byte[] srcIp = new byte[]{p[12], p[13], p[14], p[15]};
        byte[] dstIp = new byte[]{p[16], p[17], p[18], p[19]};
        if (proto == 6) handleTcp(p, len, ihl, srcIp, dstIp);
        else if (proto == 17) handleUdp(p, len, ihl, srcIp, dstIp);
    }

    // ============================ TCP ============================
    private void handleTcp(byte[] p, int len, int ihl, byte[] srcIp, byte[] dstIp) {
        if (len < ihl + 20) return;
        int t = ihl;
        int srcPort = ((p[t] & 0xff) << 8) | (p[t + 1] & 0xff);
        int dstPort = ((p[t + 2] & 0xff) << 8) | (p[t + 3] & 0xff);
        long seq = readU32(p, t + 4);
        int dataOff = ((p[t + 12] & 0xff) >> 4) * 4;
        if (dataOff < 20) dataOff = 20;
        int flags = p[t + 13] & 0xff;
        int payloadOff = t + dataOff;
        int payloadLen = len - payloadOff;
        if (payloadLen < 0) payloadLen = 0;

        boolean syn = (flags & 0x02) != 0;
        boolean ack = (flags & 0x10) != 0;
        boolean fin = (flags & 0x01) != 0;
        boolean rst = (flags & 0x04) != 0;

        String key = ipStr(srcIp) + ":" + srcPort + "->" + ipStr(dstIp) + ":" + dstPort;

        if (syn && !ack) {
            if (tcpConns.containsKey(key)) return;
            if (tcpConns.size() >= 1200) { // 防御：连接过多时直接 RST，避免内存/线程爆炸
                sendTcp(dstIp, srcIp, dstPort, srcPort, 0, (seq + 1) & 0xffffffffL, 0x14, null, 0);
                return;
            }
            final TcpConn c = new TcpConn(key, srcIp, dstIp, srcPort, dstPort);
            c.clientSeq = (seq + 1) & 0xffffffffL;
            c.mySeq = (long) (Math.random() * 1000000000L) + 1;
            c.record = CaptureStore.add("TCP", ipStr(srcIp) + ":" + srcPort, ipStr(dstIp) + ":" + dstPort);
            c.http = new HttpSession(new HSink(c));   // [v83] 每条连接一个拼包状态机
            tcpConns.put(key, c);
            new Thread(new Runnable() { public void run() { connectServer(c); } }, "cap-tcp-conn").start();
            return;
        }

        final TcpConn c = tcpConns.get(key);
        if (c == null) {
            // 未知连接：回 RST，避免客户端苦等
            sendTcp(dstIp, srcIp, dstPort, srcPort, 0, (seq + 1) & 0xffffffffL, 0x14, null, 0);
            return;
        }

        if (rst) { closeTcp(c); return; }

        if (payloadLen > 0) {
            c.clientSeq = (seq + payloadLen) & 0xffffffffL;
            onClientData(c, p, payloadOff, payloadLen);
            try {
                if (c.sout != null) { c.sout.write(p, payloadOff, payloadLen); c.sout.flush(); }
            } catch (Throwable ignore) {}
            if (c.record != null) c.record.up += payloadLen;
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x10, null, 0); // ACK
        }

        if (fin) {
            c.clientSeq = (c.clientSeq + 1) & 0xffffffffL;
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x11, null, 0); // FIN|ACK
            closeTcp(c);
        }
    }

    /** [v129] 是否 TLS ClientHello（record type 0x16 + version 0x03xx）。 */
    private static boolean isTlsHello(byte[] p, int off, int len) {
        if (len < 3) return false;
        return (p[off] & 0xff) == 0x16 && (p[off + 1] & 0xff) == 0x03;
    }

    /** [v129] 明文协议：直连服务器 + 转发已缓冲字节（不做任何解密）。 */
    private void fallbackPlain(final TcpConn c, byte[] p, int off, int len) {
        try {
            Socket s = new Socket();
            s.setTcpNoDelay(true);
            try { if (service != null) service.protect(s); } catch (Throwable ignore) {}
            s.connect(new InetSocketAddress(InetAddress.getByAddress(c.dstIp), c.dstPort), 15000);
            c.sock = s;
            c.sin = s.getInputStream();
            c.sout = s.getOutputStream();
            if (len > 0) {
                c.sout.write(p, off, len);
                c.sout.flush();
                if (c.record != null) c.record.up += len;
            }
            new Thread(new Runnable() { public void run() { readServer(c); } }, "cap-tcp-read").start();
        } catch (Throwable e) {
            String err = classifyErr(e, "连接服务器");
            if (c.record != null) {
                CaptureStore.setError(c.record, err);
                CaptureStore.addLog(c.record, "✗ " + err);
            }
            closeTcp(c);
        }
    }

    private void connectServer(final TcpConn c) {
        /* [v129] 不再只认 443 端口。
           很多 App 用 8443 / 8080 / 自定义端口跑 HTTPS（微信就是 8080），
           原来这些连接根本不进解密流程，永远「未解出明文」。
           现在：先挂起，等客户端第一个包 —— 是 TLS ClientHello 才建解密通道，
           不是就立即直连透传（见 handleMitmClientData 的明文回退分支）。 */
        /* [v131] 该 host 之前解密失败过（证书固定等）→ 直接透传，不再重复失败、不再断网 */
        boolean skipMitm = false;
        try { skipMitm = isMitmFailed(c.record != null ? c.record.host : null); } catch (Throwable ignore) {}
        if (mitm != null && decryptHttps && !skipMitm) {
            c.mitmPending = true;
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x12, null, 0); // SYN|ACK
            c.mySeq = (c.mySeq + 1) & 0xffffffffL;
            return;
        }
        try {
            Socket s = new Socket();
            s.setTcpNoDelay(true);
            try { if (service != null) service.protect(s); } catch (Throwable ignore) {}  // 关键：绕过 VPN，避免死循环
            s.connect(new InetSocketAddress(InetAddress.getByAddress(c.dstIp), c.dstPort), 15000);
            c.sock = s;
            c.sin = s.getInputStream();
            c.sout = s.getOutputStream();
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x12, null, 0); // SYN|ACK
            c.mySeq = (c.mySeq + 1) & 0xffffffffL;
            new Thread(new Runnable() { public void run() { readServer(c); } }, "cap-tcp-read").start();
        } catch (Throwable e) {
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, 0, c.clientSeq, 0x14, null, 0); // RST|ACK
            String err = classifyErr(e, "连接服务器");
            if (c.record != null) {
                CaptureStore.setError(c.record, err);
                CaptureStore.addLog(c.record, "✗ " + err);
            }
            tcpConns.remove(c.key);
        }
    }

    private void readServer(final TcpConn c) {
        byte[] buf = new byte[16384];
        try {
            while (running && !c.closed) {
                int n = c.sin.read(buf);
                if (n < 0) break;
                onServerData(c, buf, 0, n);
                /* [v2.10.0] ★★ 按 MSS 分片发送。
                   原来一次读 16384 字节直接封成 IP 包写 TUN，
                   但 MTU=1500 且 DF=1（不分片）→ 内核直接丢弃超长包
                   → 网页/图片/视频的大块数据全部丢失 = 「断网」。 */
                int __off = 0;
                while (__off < n) {
                    int __chunk = Math.min(n - __off, 1400);
                    sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x18, buf, __off, __chunk); // PSH|ACK
                    c.mySeq = (c.mySeq + __chunk) & 0xffffffffL;
                    __off += __chunk;
                }
                if (c.record != null) c.record.down += n;
            }
        } catch (Throwable ignore) {}
        try {
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x11, null, 0); // FIN|ACK
            c.mySeq = (c.mySeq + 1) & 0xffffffffL;
        } catch (Throwable ignore) {}
        closeTcp(c);
    }

    private void closeTcp(TcpConn c) {
        if (c == null) return;
        c.closed = true;
        try { if (c.http != null) c.http.finish(); } catch (Throwable ignore) {}
        try { if (c.sock != null) c.sock.close(); } catch (Throwable ignore) {}
        try { if (c.mitmT != null) c.mitmT.close(); } catch (Throwable ignore) {}
        try { if (c.localSock != null) c.localSock.close(); } catch (Throwable ignore) {}
        tcpConns.remove(c.key);
    }

    // ============================ [v28] MITM 解密 ============================
    private void handleMitmClientData(TcpConn c, byte[] p, int off, int len) {
        try {
            /* [v129] 明文协议回退：MITM 只对 TLS 有效。
               如果第一个包不是 TLS ClientHello（0x16 0x03），
               说明这是明文协议（HTTP/SMTP/MySQL/Redis…），
               立即直连服务器并把已缓冲的字节转发过去，不让它卡住。 */
            if (c.mitmPending && !isTlsHello(p, off, len)) {
                c.mitmPending = false;
                fallbackPlain(c, p, off, len);
                return;
            }
            if (c.mitmPending) {
                /* [v132] ClientHello 常被 TCP 分段（典型 547 字节会拆成两段）。
                   原来只拿第一段解析 SNI，越界失败 → 用 IP 当 host →
                   证书 SAN 写成 DNS:IP，客户端验证不过 → CERTIFICATE_UNKNOWN。
                   现在累积到能解析出 SNI 为止（最多 3 段 / 16KB）。 */
                if (c.mitmBuf == null) c.mitmBuf = new java.io.ByteArrayOutputStream(8192);
                if (c.mitmBuf.size() + len <= 16384) c.mitmBuf.write(p, off, len);
                byte[] acc = c.mitmBuf.toByteArray();
                String sni = parseSni(acc, 0, acc.length);
                /* [v133] 关键修复：用 TLS record 头里的 length 判断 ClientHello 是否已收全。
                   原来只看「解析不出 SNI 就等下一段」，但客户端发完 ClientHello 就在等
                   ServerHello，不会再发数据 → 永远等不到 → 连接卡死（↑536B ↓0B）。
                   现在：record 已完整就立刻处理，解析不出 SNI 就用 IP 签证书（iPAddress SAN）。 */
                boolean helloComplete = isTlsRecordComplete(acc);
                if ((sni == null || sni.isEmpty()) && !helloComplete
                        && acc.length < 16384 && c.mitmTries < 3) {
                    c.mitmTries++;
                    try { CaptureStore.addLog(c.record, "… ClientHello 分 " + c.mitmTries + " 段，累积 "
                            + acc.length + " 字节（未收全），继续等"); } catch (Throwable ig) {}
                    return; /* 确实还没收全，等下一段 */
                }
                if (sni == null || sni.isEmpty()) {
                    sni = (c.record != null && c.record.host != null && !c.record.host.isEmpty())
                            ? c.record.host : ipStr(c.dstIp);
                    try { CaptureStore.addLog(c.record, "⚠ 未能解析 SNI（" + acc.length
                            + " 字节），改用 " + sni + " 签发证书"); } catch (Throwable ig) {}
                } else {
                    try { CaptureStore.addLog(c.record, "🔒 TLS 目标域名: " + sni
                            + "（" + acc.length + " 字节）"); } catch (Throwable ig) {}
                }
                c.mitmT = new MitmTerminator(mitm, sni, c.dstIp, c.dstPort, c.record, service, c.http);
                int port = c.mitmT.start();
                Socket ls = new Socket("127.0.0.1", port);
                ls.setTcpNoDelay(true);
                c.localSock = ls;
                c.localOut = ls.getOutputStream();
                c.mitmPending = false;
                c.mitmReady = true;
                c.mitmBuf = null;
                new Thread(new Runnable() { public void run() { readLocal(c); } }, "cap-mitm-read").start();
                /* 把累积的全部字节一次性交给 MITM（不要重复写） */
                if (acc.length > 0) { c.localOut.write(acc); c.localOut.flush(); }
                return;
            }
            if (c.localOut != null) { c.localOut.write(p, off, len); c.localOut.flush(); }
        } catch (Throwable e) {
            if (c.record != null) {
                String err = classifyErr(e, "解密转发");
                CaptureStore.setError(c.record, err);
                CaptureStore.addLog(c.record, "✗ " + err);
            }
            closeTcp(c);
        }
    }

    private void readLocal(TcpConn c) {
        byte[] buf = new byte[16384];
        try {
            InputStream in2 = c.localSock.getInputStream();
            int n;
            while (running && !c.closed && (n = in2.read(buf)) > 0) {
                /* [v2.10.0] 同样按 MSS 分片（MITM 解密路径） */
                int __off2 = 0;
                while (__off2 < n) {
                    int __chunk2 = Math.min(n - __off2, 1400);
                    sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x18, buf, __off2, __chunk2);
                    c.mySeq = (c.mySeq + __chunk2) & 0xffffffffL;
                    __off2 += __chunk2;
                }
                if (c.record != null) c.record.down += n;
            }
        } catch (Throwable ignore) {}
        try {
            sendTcp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, c.mySeq, c.clientSeq, 0x11, null, 0);
            c.mySeq = (c.mySeq + 1) & 0xffffffffL;
        } catch (Throwable ignore) {}
        closeTcp(c);
    }

    // ============================ UDP ============================
    private void handleUdp(byte[] p, int len, int ihl, byte[] srcIp, byte[] dstIp) {
        if (len < ihl + 8) return;
        int t = ihl;
        int srcPort = ((p[t] & 0xff) << 8) | (p[t + 1] & 0xff);
        int dstPort = ((p[t + 2] & 0xff) << 8) | (p[t + 3] & 0xff);
        int udpLen = ((p[t + 4] & 0xff) << 8) | (p[t + 5] & 0xff);
        int payloadOff = t + 8;
        int payloadLen = udpLen - 8;
        if (payloadLen < 0) payloadLen = 0;
        if (payloadOff + payloadLen > len) payloadLen = len - payloadOff;
        if (payloadLen < 0) payloadLen = 0;

        String key = ipStr(srcIp) + ":" + srcPort + "->" + ipStr(dstIp) + ":" + dstPort;
        UdpConn c = udpConns.get(key);
        if (c == null) {
            if (udpConns.size() >= 1200) return; // 防御：UDP 连接过多时丢弃
            c = new UdpConn(key, srcIp, dstIp, srcPort, dstPort);
            c.record = CaptureStore.add("UDP", ipStr(srcIp) + ":" + srcPort, ipStr(dstIp) + ":" + dstPort);
            if (dstPort == 53) {
                String d = parseDnsName(p, payloadOff, payloadLen);
                if (d != null && !d.isEmpty()) {
                    c.record.host = d;
                    CaptureStore.addLog(c.record, "DNS 查询: " + d);
                }
            }
            try {
                DatagramSocket ds = new DatagramSocket();
                try { if (service != null) service.protect(ds); } catch (Throwable ignore) {}  // 关键：绕过 VPN
                ds.connect(InetAddress.getByAddress(dstIp), dstPort);
                /* [v2.10.0] ★ 超时改 1 秒 + 不再因此关闭连接。
                   原来 setSoTimeout(30000)，readUdp 的 receive 超时就 break 关闭。
                   微信/抖音用 QUIC（UDP 443），30 秒就被砍 → 反复重连 → 「没网」。 */
                ds.setSoTimeout(1000);
                c.sock = ds;
            } catch (Throwable e) {
                udpConns.remove(key);
                return;
            }
            final UdpConn cc = c;
            udpConns.put(key, cc);
            new Thread(new Runnable() { public void run() { readUdp(cc); } }, "cap-udp-read").start();
        }
        try {
            c.sock.send(new DatagramPacket(p, payloadOff, payloadLen));
            if (c.record != null) c.record.up += payloadLen;
            c.lastActive = System.currentTimeMillis();
        } catch (Throwable ignore) {}
    }

    private void readUdp(final UdpConn c) {
        byte[] buf = new byte[65535];
        /* [v2.10.0] ★ UDP 大包上限：1500(MTU) - 20(IP) - 8(UDP) = 1472。
           超过会超 MTU 被丢。QUIC 包通常 ≤1200，截断影响小。 */
        final int UDP_MAX = 1472;
        while (running) {
            try {
                DatagramPacket dp = new DatagramPacket(buf, buf.length);
                c.sock.receive(dp);
                c.lastActive = System.currentTimeMillis();
                int n = dp.getLength();
                if (n > 0) {
                    if (c.record != null) c.record.down += n;
                    int __len = Math.min(n, UDP_MAX);
                    sendUdp(c.dstIp, c.srcIp, c.dstPort, c.srcPort, dp.getData(), __len);
                }
            } catch (java.net.SocketTimeoutException te) {
                /* [v2.10.0] ★ 超时不是错误：只是这一秒没数据。
                   空闲超过 5 分钟才回收，避免 QUIC 长连接被反复切断。 */
                if (System.currentTimeMillis() - c.lastActive > 300000L) break;
                continue;
            } catch (Throwable e) {
                break; // socket 关闭 / 致命错误
            }
        }
        udpConns.remove(c.key);
        try { c.sock.close(); } catch (Throwable ignore) {}
    }

    // ============================ 写 TUN ============================
    private void writeTun(byte[] pkt, int len) {
        synchronized (writeLock) {
            try { out.write(pkt, 0, len); out.flush(); } catch (Throwable ignore) {}
        }
    }

    /** [v2.10.0] 分片重载：从 payload 的 payloadOff 处取 payloadLen 字节 */
    private void sendTcp(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort,
                         long seq, long ack, int flags, byte[] payload, int payloadLen) {
        sendTcp(srcIp, dstIp, srcPort, dstPort, seq, ack, flags, payload, 0, payloadLen);
    }

    private void sendTcp(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort,
                         long seq, long ack, int flags, byte[] payload, int payloadOff, int payloadLen) {
        int tcpHdr = 20;
        int total = 20 + tcpHdr + payloadLen;
        byte[] pkt = new byte[total];
        // ---- IPv4 头 ----
        pkt[0] = (byte) 0x45;
        pkt[1] = 0;
        pkt[2] = (byte) ((total >> 8) & 0xff);
        pkt[3] = (byte) (total & 0xff);
        pkt[4] = 0; pkt[5] = 0;
        pkt[6] = (byte) 0x40; pkt[7] = 0;      // Don't Fragment
        pkt[8] = 64;                            // TTL
        pkt[9] = 6;                             // TCP
        pkt[10] = 0; pkt[11] = 0;
        System.arraycopy(srcIp, 0, pkt, 12, 4);
        System.arraycopy(dstIp, 0, pkt, 16, 4);
        int ipSum = checksum(pkt, 0, 20);
        pkt[10] = (byte) ((ipSum >> 8) & 0xff);
        pkt[11] = (byte) (ipSum & 0xff);
        // ---- TCP 头 ----
        int t = 20;
        pkt[t] = (byte) ((srcPort >> 8) & 0xff);     pkt[t + 1] = (byte) (srcPort & 0xff);
        pkt[t + 2] = (byte) ((dstPort >> 8) & 0xff); pkt[t + 3] = (byte) (dstPort & 0xff);
        writeU32(pkt, t + 4, seq);
        writeU32(pkt, t + 8, ack);
        pkt[t + 12] = (byte) ((tcpHdr / 4) << 4);
        pkt[t + 13] = (byte) flags;
        pkt[t + 14] = (byte) 0xff; pkt[t + 15] = (byte) 0xff;  // window 65535
        pkt[t + 16] = 0; pkt[t + 17] = 0;
        pkt[t + 18] = 0; pkt[t + 19] = 0;
        if (payload != null && payloadLen > 0) System.arraycopy(payload, payloadOff, pkt, t + 20, payloadLen);
        int tcpSum = tcpChecksum(srcIp, dstIp, pkt, t, tcpHdr + payloadLen);
        pkt[t + 16] = (byte) ((tcpSum >> 8) & 0xff);
        pkt[t + 17] = (byte) (tcpSum & 0xff);
        writeTun(pkt, total);
    }

    private void sendUdp(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        int udpHdr = 8;
        int total = 20 + udpHdr + payloadLen;
        byte[] pkt = new byte[total];
        pkt[0] = (byte) 0x45;
        pkt[1] = 0;
        pkt[2] = (byte) ((total >> 8) & 0xff);
        pkt[3] = (byte) (total & 0xff);
        pkt[6] = (byte) 0x40; pkt[7] = 0;
        pkt[8] = 64;
        pkt[9] = 17;                            // UDP
        System.arraycopy(srcIp, 0, pkt, 12, 4);
        System.arraycopy(dstIp, 0, pkt, 16, 4);
        int ipSum = checksum(pkt, 0, 20);
        pkt[10] = (byte) ((ipSum >> 8) & 0xff);
        pkt[11] = (byte) (ipSum & 0xff);
        int t = 20;
        pkt[t] = (byte) ((srcPort >> 8) & 0xff);     pkt[t + 1] = (byte) (srcPort & 0xff);
        pkt[t + 2] = (byte) ((dstPort >> 8) & 0xff); pkt[t + 3] = (byte) (dstPort & 0xff);
        int ulen = udpHdr + payloadLen;
        pkt[t + 4] = (byte) ((ulen >> 8) & 0xff); pkt[t + 5] = (byte) (ulen & 0xff);
        pkt[t + 6] = 0; pkt[t + 7] = 0;          // 校验和 0（IPv4 允许）
        if (payload != null && payloadLen > 0) System.arraycopy(payload, 0, pkt, t + 8, payloadLen);
        writeTun(pkt, total);
    }

    // ============================ 解析：HTTP / TLS / DNS ============================
    private void onClientData(TcpConn c, byte[] p, int off, int len) {
        if (c.mitmPending || c.mitmReady) { handleMitmClientData(c, p, off, len); return; }
        try {
            // ⚠️ TLS 密文不喂给 HTTP 解析器：它只认明文，喂进去只会污染缓冲
            if (len > 5 && (p[off] & 0xff) == 0x16 && (p[off + 1] & 0xff) == 0x03) {
                String sni = parseSni(p, off, Math.min(len, 4096));
                if (c.record != null && sni != null && !sni.isEmpty() && c.record.host.isEmpty()) {
                    c.record.host = sni;
                    CaptureStore.addLog(c.record, "🔒 TLS 目标域名: " + sni);
                }
                return;
            }
            if (c.http != null) c.http.onClient(p, off, len);
        } catch (Throwable ignore) {}
    }

    /** [v83] 拼包结果回写（请求/响应/WebSocket） */
    static class HSink implements HttpSession.Sink {
        private final TcpConn c;

        HSink(TcpConn c) { this.c = c; }

        public void onHttp(boolean isResponse, String head, byte[] body, int bodyLen) {
            if (c.record == null) return;
            /* [v133] 方向修正：参数是 isResponse，不是 isRequest。
               原来判断反了 → 请求写进 respHead、响应写进 reqHead → 一条 GET 都抓不到。 */
            try {
                if (isResponse) CaptureStore.fillResponse(c.record, head, body, bodyLen);
                else CaptureStore.fillRequest(c.record, head, body, bodyLen);
            } catch (Throwable t) {
                CaptureStore.addLog(c.record, "✗ 解析" + (isResponse ? "响应" : "请求") + "失败："
                        + String.valueOf(t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage()));
            }
        }

        public void onWs(boolean isResponse, int opcode, byte[] payload, int len) {
            if (c.record == null) return;
            /* [v133] 同上：参数是 isResponse。fillWs 仍要 isRequest，所以取反。 */
            CaptureStore.fillWs(c.record, !isResponse, opcode, payload, len);
        }

        public void onNote(String note) {
            if (c.record != null) CaptureStore.addLog(c.record, "⚠ " + note);
        }
    }

    private void onServerData(TcpConn c, byte[] p, int off, int len) {
        try {
            if (c.http != null) c.http.onServer(p, off, len);
        } catch (Throwable ignore) {}
    }

    /** 从 DNS 报文里取第一个查询域名。 */
    private static String parseDnsName(byte[] p, int off, int len) {
        try {
            if (len < 12) return "";
            int qd = ((p[off + 4] & 0xff) << 8) | (p[off + 5] & 0xff);
            if (qd < 1) return "";
            int i = off + 12;
            int end = off + len;
            StringBuilder sb = new StringBuilder();
            while (i < end) {
                int l = p[i] & 0xff;
                if (l == 0) break;
                if ((l & 0xc0) != 0) break;
                i++;
                if (i + l > end) break;
                if (sb.length() > 0) sb.append('.');
                sb.append(new String(p, i, l, StandardCharsets.US_ASCII));
                i += l;
            }
            return sb.toString();
        } catch (Throwable t) { return ""; }
    }

    /**
     * [v133] 判断 TLS record 是否已收全。
     * record 头：type(1) + version(2) + length(2)，length 是 payload 长度。
     * 收全条件：总字节数 >= 5 + length。
     * 用于避免「ClientHello 解析不出 SNI 就死等下一段」导致连接卡死。
     */
    private static boolean isTlsRecordComplete(byte[] b) {
        try {
            if (b == null || b.length < 5) return false;
            if ((b[0] & 0xff) != 0x16) return false; // 必须是 handshake record
            int recLen = ((b[3] & 0xff) << 8) | (b[4] & 0xff);
            if (recLen <= 0 || recLen > 16384) return false;
            return b.length >= 5 + recLen;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 从 TLS ClientHello 里提取 SNI。 */
    private static String parseSni(byte[] p, int off, int len) {
        try {
            int end = off + len;
            int i = off + 5;                       // 跳过 TLS record 头
            if (i + 4 > end) return "";
            if ((p[i] & 0xff) != 0x01) return "";  // 只认 ClientHello
            i += 4;                                // handshake 头
            i += 34;                               // client version(2) + random(32)
            if (i >= end) return "";
            int sidLen = p[i] & 0xff; i += 1 + sidLen;
            if (i + 2 > end) return "";
            int csLen = ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff); i += 2 + csLen;
            if (i >= end) return "";
            int compLen = p[i] & 0xff; i += 1 + compLen;
            if (i + 2 > end) return "";
            int extLen = ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff); i += 2;
            int extEnd = Math.min(i + extLen, end);
            while (i + 4 <= extEnd) {
                int type = ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
                int eLen = ((p[i + 2] & 0xff) << 8) | (p[i + 3] & 0xff);
                i += 4;
                if (type == 0x00) {                // server_name
                    int ni = i + 2;
                    if (ni + 3 > end) break;
                    int nameLen = ((p[ni + 1] & 0xff) << 8) | (p[ni + 2] & 0xff);
                    ni += 3;
                    if (ni + nameLen > end) break;
                    return new String(p, ni, nameLen, StandardCharsets.US_ASCII);
                }
                i += eLen;
            }
        } catch (Throwable t) {}
        return "";
    }

    // ============================ 工具 ============================
    private static long readU32(byte[] p, int off) {
        return ((long) (p[off] & 0xff) << 24) | ((p[off + 1] & 0xff) << 16)
                | ((p[off + 2] & 0xff) << 8) | (p[off + 3] & 0xff);
    }

    private static void writeU32(byte[] p, int off, long v) {
        p[off] = (byte) ((v >> 24) & 0xff);
        p[off + 1] = (byte) ((v >> 16) & 0xff);
        p[off + 2] = (byte) ((v >> 8) & 0xff);
        p[off + 3] = (byte) (v & 0xff);
    }

    private static String ipStr(byte[] ip) {
        return (ip[0] & 0xff) + "." + (ip[1] & 0xff) + "." + (ip[2] & 0xff) + "." + (ip[3] & 0xff);
    }

    private static int checksum(byte[] data, int off, int len) {
        long sum = 0;
        int i = off, end = off + len;
        while (i + 1 < end) {
            sum += ((data[i] & 0xff) << 8) | (data[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) sum += (data[i] & 0xff) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum) & 0xffff;
    }

    private static int tcpChecksum(byte[] srcIp, byte[] dstIp, byte[] tcp, int tcpOff, int tcpLen) {
        long sum = 0;
        sum += ((srcIp[0] & 0xff) << 8) | (srcIp[1] & 0xff);
        sum += ((srcIp[2] & 0xff) << 8) | (srcIp[3] & 0xff);
        sum += ((dstIp[0] & 0xff) << 8) | (dstIp[1] & 0xff);
        sum += ((dstIp[2] & 0xff) << 8) | (dstIp[3] & 0xff);
        sum += 6;
        sum += tcpLen;
        int i = tcpOff, end = tcpOff + tcpLen;
        while (i + 1 < end) {
            sum += ((tcp[i] & 0xff) << 8) | (tcp[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) sum += (tcp[i] & 0xff) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum) & 0xffff;
    }

    /**
     * [v83] 把异常翻译成「人能判断的结论」。
     * 旧版一律打印 "✗ 解密失败: SSLHandshakeException"，用户根本分不清
     * 「证书固定被拒」（真的抓不到明文）和「网络抖动」（重试即可）。
     */
    static String classifyErr(Throwable e, String stage) {
        if (e == null) return stage + "失败";
        String n = e.getClass().getSimpleName();
        String msg = e.getMessage() == null ? "" : e.getMessage();
        if (e instanceof java.net.SocketTimeoutException) return stage + "超时（对方无响应）";
        if (e instanceof java.net.ConnectException) return stage + "被拒绝（目标不可达）";
        if (e instanceof java.net.UnknownHostException) return "域名解析失败（DNS）";
        if (e instanceof javax.net.ssl.SSLHandshakeException
                || (msg != null && msg.contains("CERTIFICATE"))) {
            return "证书被拒 · 该 App 启用了证书固定(pinning)，此域名无法解密（已自动改为直连）";
        }
        if (e instanceof javax.net.ssl.SSLException) return "TLS 异常：" + n + "（协议不匹配/版本过低）";
        if (e instanceof java.net.SocketException) {
            return stage + "连接中断：" + (msg.isEmpty() ? n : msg);
        }
        return stage + "失败：" + n + (msg.isEmpty() ? "" : " — " + msg);
    }

    // ============================ 连接对象 ============================
    static class TcpConn {
        final String key;
        final byte[] srcIp;
        final byte[] dstIp;
        final int srcPort;
        final int dstPort;
        Socket sock;
        java.io.InputStream sin;
        java.io.OutputStream sout;
        long mySeq;
        long clientSeq;
        volatile boolean closed = false;
        CaptureStore.Entry record;
        // [v28] MITM 状态
        volatile boolean mitmPending = false;
        /** [v132] ClientHello 累积缓冲（解决 TCP 分段导致 SNI 解析失败） */
        java.io.ByteArrayOutputStream mitmBuf = null;
        int mitmTries = 0;
        volatile boolean mitmReady = false;
        MitmTerminator mitmT;
        HttpSession http;          // [v83] HTTP/WS 会话状态机（跨段拼包）
        Socket localSock;
        java.io.OutputStream localOut;

        TcpConn(String key, byte[] srcIp, byte[] dstIp, int srcPort, int dstPort) {
            this.key = key;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
        }
    }

    static class UdpConn {
        final String key;
        final byte[] srcIp;
        final byte[] dstIp;
        final int srcPort;
        final int dstPort;
        DatagramSocket sock;
        long lastActive;
        CaptureStore.Entry record;

        UdpConn(String key, byte[] srcIp, byte[] dstIp, int srcPort, int dstPort) {
            this.key = key;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
        }
    }
}
