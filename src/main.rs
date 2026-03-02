use std::{collections::HashMap, io, net::Ipv4Addr};
mod tcp;

/// A conection is a quad (src_ip, src_port, dst_ip, dst_port)
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Quad {
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
}

fn main() -> io::Result<()> {
    let mut connections: HashMap<Quad, tcp::Connection> = Default::default();

    let mut nic = tun_tap::Iface::without_packet_info("tun0", tun_tap::Mode::Tun)?;
    let mut buf = [0u8; 1504];
    loop {
        let nbytes = nic.recv(&mut buf[..])?;
        // if s/whithout_packet_info/new/:
        //let flags = u16::from_be_bytes([buf[0], buf[1]]);
        //// Link level protocol
        //let eth_proto = u16::from_be_bytes([buf[2], buf[3]]);
        //if eth_proto != 0x0800 {
        //    // Ignore no IPv4 packets.
        //    continue;
        //}
        // and also include on send

        let ip_hdr_sz = p.slice().len();
        match etheparse::Ipv4HeaderSlice::from_slice(&buf[..nbytes]) {
            Ok(iph) => {
                let src = iph.source_addr();
                let dst = iph.destination_addr();
                // IP level protocol
                if iph.protocol() != 0x06 {
                    // not tcp packet
                    continue;
                }

                match etherparse::TcpHeaderSlice::from_slice(&buf[4 + iph.slice().len()..nbytes]) {
                    Ok(tcph) => {
                        use std::collections::hash_map::Entry;
                        let datai = iph.slice().len() + tcph.slice().len();
                        match connections.entry(Quad {
                            src: (src, tcph.source_port()),
                            dst: (dst, tcph.destination_port()),
                        }) {
                            Entry::Occupied(mut c) => {
                                c.on_packet(&mut nic, iph, tcph, &buf[datai..nbytes])?;
                            }
                            Entry::Vacant(mut e) => {
                                if let Some(c) = tcp::Connection::accept(
                                    &mut nic,
                                    iph,
                                    tcph,
                                    &buf[dtai..nbytes],
                                )? {
                                    e.insert(c);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Ignoring weird tcp packet {:?}", e);
                    }
                }

                eprintln!(
                    "{} -> {} {}b of protocol {:X}",
                    src,
                    dst,
                    p.payload_len(),
                    proto,
                );
            }
            Err(e) => {
                //eprintln!("Ignoring this packet {:?}", e);
            }
        }
    }
}
