use libc::{c_int, c_void, AF_INET, IPPROTO_TCP, SOCK_RAW};

const BUFFER_SIZE: usize = 65535;

struct IpHeader {
    version: u8,      // バージョン (4)
    ihl: u8,          // ヘッダー長 (5 = 20バイト)
    src_ip: [u8; 4],  // 送信元IP
    dst_ip: [u8; 4],  // 宛先IP
}

impl IpHeader {
    fn parse(data: &[u8]) -> Option<Self> {
        // 最低20バイト必要
        if data.len() < 20 {
            return None;
        }

        // バイト0からVersionとIHLを取り出す
        let version_ihl = data[0];
        let version = version_ihl >> 4;      // 上位4ビット
        let ihl = version_ihl & 0x0F;        // 下位4ビット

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
        0x45, 0x00, 0x00, 0x4c,
        0xfc, 0x08, 0x00, 0x00,
        0x3f, 0x06, 0xce, 0xcf,
        0x97, 0x65, 0x6d, 0x5b,  // 151.101.109.91
        0xac, 0x11, 0x00, 0x02,  // 172.17.0.2
    ];

    let ip = IpHeader::parse(&packet).unwrap();

    assert_eq!(ip.version, 4);           // ✓
    assert_eq!(ip.ihl, 5);               // ✓
    assert_eq!(ip.src_ip, [151, 101, 109, 91]);  // ✓
    assert_eq!(ip.dst_ip, [172, 17, 0, 2]);      // ✓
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
            let recv_len = libc::recv(
                sock,
                buffer.as_mut_ptr() as *mut c_void,
                BUFFER_SIZE,
                0,
            );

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
                    print!(" ");  // 4バイトごとにスペース
                }
            }
            println!("\n");
        }
    }
}