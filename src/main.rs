use libc::{c_int, c_void, AF_INET, IPPROTO_TCP, SOCK_RAW};

const BUFFER_SIZE: usize = 65535;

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