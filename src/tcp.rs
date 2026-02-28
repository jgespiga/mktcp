pub enum State {
    Closed,
    Listen,
    SynRcvd,
    Estab,
}

impl Default for State {
    fn default() -> Self {
        //State::Closed
        State::Listen
    }
}

impl State {
    /// What do we do whenever we receive a packet.
    pub fn on_packet<'a>(
        &mut self,
        nic: &mut tun_tap::Iface,
        iph: etherparse::Ipv4Header<'a>,
        tcph: etherparse::TcpHeaderSlice<'a>,
        data: &'a [u8],
    ) {
        // zero-copy?
        let mut buf = [0u8; 1500];
        let mut unwritten = &mut buf[..];
        match *self {
            State::Closed => {
                return;
            }
            State::Listen => {
                if !tcph.syn() {
                    // only expected SYN packet
                    return;
                }
                // We need to start establishing a connection
                let mut syn_ack = etherparse::TcpHeader::new(
                    tcph.destination_port(),
                    tcph.source_port(),
                    unimplemented!(),
                    unimplemented!(),
                );
                syn_ack.syn = true;
                syn_ack.ack = true;
                let mut ip = etherparse::Ipv4Header::new(
                    syn_ack.slice().len(),
                    64,
                    etherparse::IpTrafficClass::TCP,
                    iph.destination_addr(),
                    iph.source_adr(),
                );
            }
            _ => {}
        }
        eprintln!(
            "{}:{} -> {}:{} {}b of tcp"
            iph.source_addr(),
            tcph.source_port(),
            iph.destination_addr(),
            tcph.destination_port(),
            data.len(),
        );
    }
}

// min -> 1:25:58
