use libc::{c_int, c_void, sockaddr, sockaddr_in, AF_INET, IPPROTO_TCP, SOCK_RAW};
use std::mem;

const BUFFER_SIZE: usize = 65535;

struct Connection {
    state: ConnectionState,
    client_ip: [u8; 4],
    client_port: u16,
    server_seq: u32, // サーバーのシーケンス番号
    client_seq: u32, // クライアントのシーケンス番号
}

enum ConnectionState {
    Listen,
    SynReceived,
    Established,
}

impl Connection {
    fn new() -> Self {
        Self {
            state: ConnectionState::Listen,
            client_ip: [0, 0, 0, 0],
            client_port: 0,
            server_seq: 1000,
            client_seq: 0,
        }
    }
}

// TCPフラグ定数
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;

struct IpHeader {
    version: u8,     // バージョン (4)
    ihl: u8,         // ヘッダー長 (5 = 20バイト)
    src_ip: [u8; 4], // 送信元IP
    dst_ip: [u8; 4], // 宛先IP
}

impl IpHeader {
    fn parse(data: &[u8]) -> Option<Self> {
        // 最低20バイト必要
        if data.len() < 20 {
            return None;
        }

        // バイト0からVersionとIHLを取り出す
        let version_ihl = data[0];
        let version = version_ihl >> 4; // 上位4ビット
        let ihl = version_ihl & 0x0F; // 下位4ビット

        Some(IpHeader {
            version,
            ihl,
            // バイト12-15が送信元IP
            src_ip: [data[12], data[13], data[14], data[15]],
            // バイト16-19が宛先IP
            dst_ip: [data[16], data[17], data[18], data[19]],
        })
    }

    // IPアドレスを文字列に変換
    fn src_ip_string(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.src_ip[0], self.src_ip[1], self.src_ip[2], self.src_ip[3]
        )
    }

    fn dst_ip_string(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.dst_ip[0], self.dst_ip[1], self.dst_ip[2], self.dst_ip[3]
        )
    }
}

#[test]
fn test_parse_ip_header() {
    let packet = [
        0x45, 0x00, 0x00, 0x4c, 0xfc, 0x08, 0x00, 0x00, 0x3f, 0x06, 0xce, 0xcf, 0x97, 0x65, 0x6d,
        0x5b, // 151.101.109.91
        0xac, 0x11, 0x00, 0x02, // 172.17.0.2
    ];

    let ip = IpHeader::parse(&packet).unwrap();

    assert_eq!(ip.version, 4); // ✓
    assert_eq!(ip.ihl, 5); // ✓
    assert_eq!(ip.src_ip, [151, 101, 109, 91]); // ✓
    assert_eq!(ip.dst_ip, [172, 17, 0, 2]); // ✓
}

struct TcpHeader {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
}

impl TcpHeader {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 20 {
            return None;
        }

        // バイト0-1: 送信元ポート（ビッグエンディアン）
        let src_port = u16::from_be_bytes([data[0], data[1]]);

        // バイト2-3: 宛先ポート
        let dst_port = u16::from_be_bytes([data[2], data[3]]);

        // バイト4-7: シーケンス番号
        let seq_num = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);

        // バイト8-11: ACK番号
        let ack_num = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

        // バイト13: フラグ
        let flags = data[13];

        Some(TcpHeader {
            src_port,
            dst_port,
            seq_num,
            ack_num,
            flags,
        })
    }

    fn is_syn(&self) -> bool {
        self.flags & TCP_SYN != 0
    }

    fn is_only_syn(&self) -> bool {
        self.flags == TCP_SYN
    }

    fn is_ack(&self) -> bool {
        self.flags & TCP_ACK != 0
    }

    fn is_syn_ack(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
    }
}

#[test]
fn test_parse_tcp_header() {
    // 実際のTCPヘッダー
    let tcp_data = [
        0x01, 0xbb, // 送信元ポート: 443
        0xaf, 0x90, // 宛先ポート: 44944
        0x82, 0x96, 0x5f, 0xb0, // Sequence
        0x0e, 0xc1, 0x72, 0x8a, // ACK
        0x80, 0x18, // Data Offset + Flags (PSH+ACK)
        0x10, 0x00, // Window
        0x55, 0x98, // Checksum
        0x00, 0x00, // Urgent
    ];

    let tcp = TcpHeader::parse(&tcp_data).unwrap();

    assert_eq!(tcp.src_port, 443);
    assert_eq!(tcp.dst_port, 44944);
    assert_eq!(tcp.is_syn(), false);
    assert_eq!(tcp.is_ack(), true);
}

#[test]
fn test_syn_detection() {
    // SYNパケット
    let syn_packet = [
        0x00, 0x50, // 送信元ポート: 80
        0x22, 0xb8, // 宛先ポート: 8888
        0x00, 0x00, 0x00, 0x00, // Seq
        0x00, 0x00, 0x00, 0x00, // ACK
        0x50, 0x02, // Flags: SYN
        0xff, 0xff, // Window
        0x00, 0x00, // Checksum
        0x00, 0x00, // Urgent
    ];

    let tcp = TcpHeader::parse(&syn_packet).unwrap();
    assert_eq!(tcp.is_syn(), true);
    assert_eq!(tcp.is_ack(), false);
}

#[test]
fn test_syn_ack_detection() {
    // SYN-ACKパケット
    let syn_ack_packet = [
        0x00, 0x50, 0x22, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x50,
        0x12, // Flags: SYN + ACK
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    ];

    let tcp = TcpHeader::parse(&syn_ack_packet).unwrap();
    assert_eq!(tcp.is_syn(), true);
    assert_eq!(tcp.is_ack(), true);
}

// Raw Socketを作成する関数
unsafe fn create_raw_socket() -> Result<c_int, String> {
    let sock = libc::socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

    if sock < 0 {
        return Err("Failed to create socket. Run with sudo!".to_string());
    }

    // IP_HDRINCLを設定
    let one: c_int = 1;
    libc::setsockopt(
        sock,
        libc::IPPROTO_IP,
        libc::IP_HDRINCL,
        &one as *const _ as *const c_void,
        mem::size_of::<c_int>() as u32,
    );

    // ★★★ loインターフェースにバインド ★★★
    /*
    let interface_name = b"lo\0";
    let ret = libc::setsockopt(
        sock,
        libc::SOL_SOCKET,
        libc::SO_BINDTODEVICE,
        interface_name.as_ptr() as *const c_void,
        interface_name.len() as u32,
    );

    if ret < 0 {
        println!("[!] Warning: Failed to bind to lo interface");
    } else {
        println!("[+] Bound to lo interface");
    }
        */

    println!("[+] Raw socket created!");
    println!("    File Descriptor: {}", sock);
    Ok(sock)
}

unsafe fn create_send_socket() -> Result<c_int, String> {
    let sock = libc::socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

    if sock < 0 {
        return Err("Failed to create send socket".to_string());
    }

    let one: c_int = 1;
    libc::setsockopt(
        sock,
        libc::IPPROTO_IP,
        libc::IP_HDRINCL,
        &one as *const _ as *const c_void,
        mem::size_of::<c_int>() as u32,
    );

    // loインターフェースにバインド（送信用）
    let interface_name = b"lo\0";
    let ret = libc::setsockopt(
        sock,
        libc::SOL_SOCKET,
        libc::SO_BINDTODEVICE,
        interface_name.as_ptr() as *const c_void,
        interface_name.len() as u32,
    );

    if ret < 0 {
        println!("[!] Warning: Failed to bind send socket to lo");
    } else {
        println!("[+] Send socket bound to lo");
    }

    Ok(sock)
}

fn calculate_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;

    // 2バイトずつ足していく
    while i < data.len() - 1 {
        let word = u16::from_be_bytes([data[i], data[i + 1]]);
        sum += word as u32;
        i += 2;
    }

    // 奇数バイトの場合、最後の1バイトを処理
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }

    // 桁上がりを折り返す
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // 1の補数
    !sum as u16
}

#[test]
fn test_checksum() {
    // シンプルなデータ
    let data = [0x00, 0x01, 0x00, 0x02];
    let checksum = calculate_checksum(&data);

    // 手計算: 0x0001 + 0x0002 = 0x0003
    // 1の補数: !0x0003 = 0xFFFC
    assert_eq!(checksum, 0xFFFC);
}

#[test]
fn test_checksum_odd_length() {
    let data = [0x00, 0x01, 0x02]; // 3バイト（奇数）
    let checksum = calculate_checksum(&data);
    assert!(checksum != 0); // 何か計算されていればOK
}

fn build_syn_ack_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
) -> Vec<u8> {
    let mut packet = Vec::new();

    // ===== 1. IPヘッダー（20バイト） =====
    let ip_start = packet.len();

    packet.push(0x45); // Version=4, IHL=5
    packet.push(0x00); // TOS
    packet.extend_from_slice(&40u16.to_be_bytes()); // Total Length = 40
    packet.extend_from_slice(&0u16.to_be_bytes()); // ID
    packet.extend_from_slice(&0u16.to_be_bytes()); // Flags
    packet.push(64); // TTL
    packet.push(6); // Protocol = TCP
    packet.extend_from_slice(&0u16.to_be_bytes()); // Checksum (後で計算)
    packet.extend_from_slice(&src_ip); // 送信元IP
    packet.extend_from_slice(&dst_ip); // 宛先IP

    // IPチェックサム計算
    let ip_checksum = calculate_checksum(&packet[ip_start..]);
    packet[ip_start + 10..ip_start + 12].copy_from_slice(&ip_checksum.to_be_bytes());

    // ===== 2. TCPヘッダー（20バイト） =====
    let tcp_start = packet.len();

    packet.extend_from_slice(&src_port.to_be_bytes()); // 送信元ポート
    packet.extend_from_slice(&dst_port.to_be_bytes()); // 宛先ポート
    packet.extend_from_slice(&seq_num.to_be_bytes()); // シーケンス番号
    packet.extend_from_slice(&ack_num.to_be_bytes()); // ACK番号
    packet.push(0x50); // Data Offset = 5
    packet.push(0x12); // Flags: SYN + ACK
    packet.extend_from_slice(&65535u16.to_be_bytes()); // Window
    packet.extend_from_slice(&0u16.to_be_bytes()); // Checksum (後で計算)
    packet.extend_from_slice(&0u16.to_be_bytes()); // Urgent

    // TCPチェックサム計算（疑似ヘッダー含む）
    let tcp_checksum = calculate_tcp_checksum(&src_ip, &dst_ip, &packet[tcp_start..]);
    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    packet
}

// TCPチェックサム（疑似ヘッダー含む）
fn calculate_tcp_checksum(src_ip: &[u8; 4], dst_ip: &[u8; 4], tcp_segment: &[u8]) -> u16 {
    let tcp_len = tcp_segment.len() as u16;

    // 疑似ヘッダー
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(src_ip); // 送信元IP
    pseudo.extend_from_slice(dst_ip); // 宛先IP
    pseudo.push(0); // ゼロ
    pseudo.push(6); // Protocol = TCP
    pseudo.extend_from_slice(&tcp_len.to_be_bytes()); // TCP長

    // 疑似ヘッダー + TCPセグメント
    pseudo.extend_from_slice(tcp_segment);

    calculate_checksum(&pseudo)
}
#[test]
fn test_build_syn_ack() {
    let packet = build_syn_ack_packet(
        [127, 0, 0, 1], // 送信元IP
        [127, 0, 0, 1], // 宛先IP
        8888,           // 送信元ポート
        12345,          // 宛先ポート
        1000,           // シーケンス番号
        2001,           // ACK番号
    );

    // パケットサイズ確認
    assert_eq!(packet.len(), 40); // IP(20) + TCP(20)

    // IPヘッダー確認
    assert_eq!(packet[0], 0x45); // Version + IHL
    assert_eq!(packet[9], 6); // Protocol = TCP

    // TCPヘッダー確認
    assert_eq!(packet[20], 0x22); // 送信元ポート上位バイト (8888 = 0x22B8)
    assert_eq!(packet[21], 0xB8); // 送信元ポート下位バイト
    assert_eq!(packet[33], 0x12); // Flags: SYN + ACK
}

unsafe fn send_packet(sock: c_int, packet: &[u8], dst_ip: [u8; 4]) -> Result<(), String> {
    // sockaddr_in構造体を作成
    let mut addr: sockaddr_in = mem::zeroed();
    addr.sin_family = AF_INET as u16;

    // IPアドレスをネットワークバイトオーダーに変換
    let ip_u32 = u32::from_be_bytes(dst_ip);
    addr.sin_addr.s_addr = ip_u32;

    // パケット送信
    let sent = libc::sendto(
        sock,
        packet.as_ptr() as *const c_void,
        packet.len(),
        0,
        &addr as *const _ as *const sockaddr,
        mem::size_of::<sockaddr_in>() as u32,
    );

    if sent < 0 {
        return Err("Failed to send packet".to_string());
    }

    println!("[->] Sent {} bytes", sent);
    Ok(())
}

fn build_data_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    data: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 20 + data.len(); // IP + TCP + data
    let mut packet = Vec::new();

    // IPヘッダー
    let ip_start = packet.len();
    packet.push(0x45);
    packet.push(0x00);
    packet.extend_from_slice(&(total_len as u16).to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.push(64);
    packet.push(6);
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&src_ip);
    packet.extend_from_slice(&dst_ip);

    let ip_checksum = calculate_checksum(&packet[ip_start..]);
    packet[ip_start + 10..ip_start + 12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCPヘッダー
    let tcp_start = packet.len();
    packet.extend_from_slice(&src_port.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(&seq_num.to_be_bytes());
    packet.extend_from_slice(&ack_num.to_be_bytes());
    packet.push(0x50);
    packet.push(0x18); // PSH + ACK
    packet.extend_from_slice(&65535u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());

    // データを追加
    packet.extend_from_slice(data);

    // TCPチェックサム計算（データ含む）
    let tcp_len = packet.len() - tcp_start;
    let tcp_checksum = calculate_tcp_checksum_with_data(
        &src_ip,
        &dst_ip,
        &packet[tcp_start..tcp_start + 20],
        data,
    );
    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    packet
}

// TCPチェックサム計算（データ付き）
fn calculate_tcp_checksum_with_data(
    src_ip: &[u8; 4],
    dst_ip: &[u8; 4],
    tcp_header: &[u8],
    data: &[u8],
) -> u16 {
    let tcp_len = (tcp_header.len() + data.len()) as u16;

    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(tcp_header);
    pseudo.extend_from_slice(data);

    calculate_checksum(&pseudo)
}

fn build_fin_ack_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
) -> Vec<u8> {
    let mut packet = Vec::new();

    // IPヘッダー
    let ip_start = packet.len();
    packet.push(0x45);
    packet.push(0x00);
    packet.extend_from_slice(&40u16.to_be_bytes()); // Total Length = 40
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.push(64);
    packet.push(6);
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&src_ip);
    packet.extend_from_slice(&dst_ip);

    let ip_checksum = calculate_checksum(&packet[ip_start..]);
    packet[ip_start + 10..ip_start + 12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCPヘッダー
    let tcp_start = packet.len();
    packet.extend_from_slice(&src_port.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(&seq_num.to_be_bytes());
    packet.extend_from_slice(&ack_num.to_be_bytes());
    packet.push(0x50);
    packet.push(0x11); // Flags: FIN + ACK
    packet.extend_from_slice(&65535u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());

    let tcp_checksum = calculate_tcp_checksum(&src_ip, &dst_ip, &packet[tcp_start..]);
    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    packet
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== TCP Command Server ===");
    println!("[*] Listening on port 8888\n");

    let mut conn = Connection::new();
    let my_server_ip = [172, 17, 0, 2];

    unsafe {
        let recv_sock = create_raw_socket()?;
        let send_sock = create_send_socket()?;
        let mut buffer = vec![0u8; BUFFER_SIZE];

        loop {
            let recv_len = libc::recv(
                recv_sock,
                buffer.as_mut_ptr() as *mut c_void,
                BUFFER_SIZE,
                0,
            );

            if recv_len < 40 {
                continue;
            }

            let ip_header = match IpHeader::parse(&buffer[..recv_len as usize]) {
                Some(ip) => ip,
                None => continue,
            };

            let ip_header_len = (ip_header.ihl * 4) as usize;
            let tcp_header = match TcpHeader::parse(&buffer[ip_header_len..recv_len as usize]) {
                Some(tcp) => tcp,
                None => continue,
            };

            if tcp_header.dst_port != 8888 {
                continue;
            }

            let tcp_header_len = 20; // 固定（オプションなし）
            let data_offset = ip_header_len + tcp_header_len;
            let data_len = recv_len as usize - data_offset;

            println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
            println!(
                "  {}:{} -> {}:{}",
                ip_header.src_ip_string(),
                tcp_header.src_port,
                ip_header.dst_ip_string(),
                tcp_header.dst_port
            );

            print!("  Flags: 0x{:02x} [", tcp_header.flags);
            if tcp_header.flags & 0x01 != 0 {
                print!("FIN ");
            }
            if tcp_header.flags & 0x02 != 0 {
                print!("SYN ");
            }
            if tcp_header.flags & 0x04 != 0 {
                print!("RST ");
            }
            if tcp_header.flags & 0x08 != 0 {
                print!("PSH ");
            }
            if tcp_header.flags & 0x10 != 0 {
                print!("ACK ");
            }
            println!("]");

            // SYNパケット
            if tcp_header.flags == 0x02 {
                println!("  [1] SYN received!");

                conn.client_ip = ip_header.src_ip;
                conn.client_port = tcp_header.src_port;
                conn.client_seq = tcp_header.seq_num + 1;
                conn.state = ConnectionState::SynReceived;

                let syn_ack = build_syn_ack_packet(
                    my_server_ip,
                    ip_header.src_ip,
                    8888,
                    tcp_header.src_port,
                    conn.server_seq,
                    conn.client_seq,
                );

                send_packet(send_sock, &syn_ack, ip_header.src_ip)?;
                conn.server_seq += 1;
                println!("  [2] SYN-ACK sent!");
            }
            // PSH+ACKパケット（データあり）
            else if tcp_header.flags & 0x08 != 0 && data_len > 0 {
                println!("  [*] Data packet received ({} bytes)", data_len);

                // データを取り出す
                let data = &buffer[data_offset..recv_len as usize];
                let command = String::from_utf8_lossy(data).trim().to_string();

                println!("  [*] Command: {:?}", command);

                // コマンドに応じて返信
                let response = match command.as_str() {
                    "toppage" => "hello world\n",
                    "about" => "This is TCP server\n",
                    "help" => "Available commands: toppage, about, help\n",
                    _ => "Unknown command\n",
                };

                println!("  [*] Sending response: {:?}", response.trim());

                // ACK番号を更新（受信したデータ長分）
                conn.client_seq = tcp_header.seq_num + data_len as u32;

                // データパケットを送信
                let data_packet = build_data_packet(
                    my_server_ip,
                    conn.client_ip,
                    8888,
                    conn.client_port,
                    conn.server_seq,
                    conn.client_seq,
                    response.as_bytes(),
                );

                send_packet(send_sock, &data_packet, conn.client_ip)?;
                conn.server_seq += response.len() as u32;
                println!("  [->] Response sent!");

                // レスポンス送信後、即座にFIN-ACKを送って接続を閉じる
                let fin_ack = build_fin_ack_packet(
                    my_server_ip,
                    conn.client_ip,
                    8888,
                    conn.client_port,
                    conn.server_seq,
                    conn.client_seq,
                );

                send_packet(send_sock, &fin_ack, conn.client_ip)?;
                println!("  [->] FIN-ACK sent - Closing connection");

                // 接続をリセット
                conn = Connection::new();
            }
            // FIN+ACKパケット（切断要求）
            else if tcp_header.flags & TCP_FIN != 0 {
                println!("  [*] FIN received - Client closing connection");

                // FINに対してACK番号を更新（FINは1バイト消費）
                conn.client_seq = tcp_header.seq_num + 1;

                // FIN+ACKを返送
                let fin_ack = build_fin_ack_packet(
                    my_server_ip,
                    conn.client_ip,
                    8888,
                    conn.client_port,
                    conn.server_seq,
                    conn.client_seq,
                );

                send_packet(send_sock, &fin_ack, conn.client_ip)?;
                conn.server_seq += 1;
                println!("  [->] FIN-ACK sent!");
                println!("  ✅ Connection closed gracefully");

                // 接続をリセット
                conn = Connection::new();
            }
            // ACKパケット（ハンドシェイク完了）
            else if tcp_header.flags == 0x10 && data_len == 0 {
                println!("  [3] ACK received!");
                conn.state = ConnectionState::Established;
                println!("  ✅ Connection Established!");
            }

            println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
        }
    }
}
