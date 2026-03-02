use std::io;
use std::io::prelude::*;
pub enum State {
    // Listen,
    SynRcvd,
    Estab,
}

/// Representation of a connection.
pub struct Connection {
    /// Connection state
    state: State,
    send: SendSequence,
    recv: RecvSequenceSpace,
    ip: etherparse::Ipv4Header,
}

///  State of the Send Sequence Space (RFC 793 S3.2 F4)
///```
///              1         2          3          4
///         ----------|----------|----------|----------
///                SND.UNA    SND.NXT    SND.UNA
///                                     +SND.WND
///
///   1 - old sequence numbers which have been acknowledged
///   2 - sequence numbers of unacknowledged data
///   3 - sequence numbers allowed for new data transmission
///   4 - future sequence numbers which are not yet allowed
/// ```
///
///                          Send Sequence Space
///                               Figure 4.
///
struct SendSequence {
    /// send unacknowledged
    una: u32,
    ///  send next
    nxt: u32,
    /// send window
    wnd: u16,
    /// send urgent pointer
    up: bool,
    /// segment sequence number used for last window update
    wl1: u32,
    /// segment acknowledgment number used for last window update
    wl2: u32,
    /// initial send sequence number
    iss: u32,
}

/// State of the Receive Sequence Space (RFC 793 S3.2 F5)
///
/// ```
///                 1          2          3
///             ----------|----------|----------
///                    RCV.NXT    RCV.NXT
///                              +RCV.WND
///
///  1 - old sequence numbers which have been acknowledged
///  2 - sequence numbers allowed for new reception
///  3 - future sequence numbers which are not yet allowed
/// ```
///
///                   Receive Sequence Space
///                         Figure 5.
///
struct RecvSequenceSpace {
    /// receive next
    nxt: u32,
    /// receive window
    wnd: u16,
    /// receive urgent pointer
    up: bool,
    /// initial receive sequence number
    irs: u32,
}

impl Connection {
    /// What do we do when we accept a new connection.
    pub fn accept<'a>(
        nic: &mut tun_tap::Iface,
        iph: etherparse::Ipv4Header<'a>,
        tcph: etherparse::TcpHeaderSlice<'a>,
        data: &'a [u8],
    ) -> io::Result<Option<Self>> {
        // zero-copy?
        let mut buf = [0u8; 1500];
        if !tcph.syn() {
            // only expected SYN
            return Ok(None);
        }

        let iss = 0;
        let mut c = Connection {
            state: State::SynRcvd,
            send: SendSequence {
                iss,
                una: iss,
                nxt: iss + 1,
                wnd: 10,
                up: false,

                wl1: 0,
                wl2: 0,
            },
            recv: RecvSequenceSpace {
                irs: tcph.sequence_number(),
                nxt: tcph.sequence_number() + 1,
                wnd: tcph.window_size(),
                up: false,
            },
            ip: etherparse::Ipv4Header::new(
                0,
                64,
                etherparse::IpTrafficClass::Tcp,
                [
                    iph.destination()[0],
                    iph.destination()[1],
                    iph.destination()[2],
                    iph.destination()[3],
                ],
                iph.source(),
            )?,
        };

        // keep track of sender window

        // decide on stuff we're sending them

        // We need to start establishing a connection
        let mut syn_ack = etherparse::TcpHeader::new(
            tcph.destination_port(),
            tcph.source_port(),
            self.iss,
            self.wnd,
        );

        syn_ack.acknowledgment_number = self.recv.nxt;
        syn_ack.syn = true;
        syn_ack.ack = true;
        c.ip.set_payload_len(syn_ack.header_len() as usize + 0);

        // We don't need this code since the kernel does this for us.
        //let checksum = syn_ack
        //    .calc_checksum_ipv4(&ip, &[])
        //    .expect("failed to compute checksum");

        // write out the headers
        let unwritten = {
            let mut unwritten = &mut buf[..];
            c.ip.write(&mut unwritten);
            syn_ack.write(&mut unwritten);
            unwritten.len()
        };
        nic.send(&buf[..unwritten])?;

        Ok(Some(c))
    }

    pub fn on_packet<'a>(
        &mut self,
        nic: &mut tun_tap::Iface,
        iph: etherparse::Ipv4Header<'a>,
        tcph: etherparse::TcpHeaderSlice<'a>,
        data: &'a [u8],
    ) -> io::Result<()> {
        // acceptable ack check
        // SND.UNA < SEG.ACK <= SND.NXT

        if !(self.send.una < tcph.acknowledgment_number()
            && tcph.acknowledgment_number() <= self.send.nxt)
        {
            return Ok(());
        }
        match self.state {
            State::SynRcvd => {
                // expect to get an ACK for our SYN
                Ok(())
            }
            State::Estab => {
                unimplemented!();
            }
        }
    }
}
