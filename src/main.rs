use libc::{c_int, c_void, AF_INET, IPPROTO_TCP, SOCK_RAW};

const BUFFER_SIZE: usize = 65535;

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
    unsafe {
        let sock = libc::socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

        if sock < 0 {
            return Err("Failed to create socket. Run with sudo!".to_string());
        }

        println!("[+] Raw socket created!");
        println!("    File Descriptor: {}", sock);
        Ok(sock)
    }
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Raw Socket: TCPパケット受信 ===");
    println!("[*] TCPパケットを待機中...\n");

    unsafe {
        // ① Raw Socketを作成
        let sock = create_raw_socket()?;

        // ② 受信バッファ（65535バイト）
        let mut buffer = vec![0u8; BUFFER_SIZE];
        let mut packet_count = 0;

        loop {
            // ③ パケットを受信（ブロッキング）
            let recv_len = libc::recv(sock, buffer.as_mut_ptr() as *mut c_void, BUFFER_SIZE, 0);

            if recv_len < 0 {
                eprintln!("[!] Error receiving packet");
                continue;
            }

            packet_count += 1;

            println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
            println!("[Packet #{}] {} bytes received", packet_count, recv_len);
            println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

            // ④ 最初の40バイトを表示（IPヘッダー20 + TCPヘッダー20）
            print!("Raw bytes: ");
            for i in 0..40.min(recv_len as usize) {
                print!("{:02x} ", buffer[i]);
                if (i + 1) % 4 == 0 {
                    print!(" "); // 4バイトごとにスペース
                }
            }
            println!("\n");
        }
    }
}
