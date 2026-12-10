//! [`LoopbackRadio`], the receiving node in process: a radio
//! (`transport::ieee802154::Radio`) every test and every box without an
//! 802.15.4 radio drives.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use net::ieee802154::Heard;
use transport::Waiting;
use transport::error::Result;
use transport::ieee802154::Radio;
use xcore::lock::Locked;

use crate::datagram::{Datagram, Reassembly};
use crate::lowpan::Lowpan;

/// The receiving node in-process: what the sender transmits, the node puts
/// back together, and the datagram is held until taken.
#[derive(Debug, Default)]
pub struct LoopbackRadio {
    reassembly: Mutex<Reassembly>,
    arrived: Mutex<VecDeque<Datagram>>,
}

impl LoopbackRadio {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The next datagram the node took whole.
    #[must_use]
    pub fn take(&self) -> Option<Datagram> {
        self.arrived.locked().pop_front()
    }
}

impl Radio for LoopbackRadio {
    fn name(&self) -> &'static str {
        "loopback"
    }

    /// The node takes every frame, whatever short address it names: it is
    /// the one node on its air.
    fn transmit(&self, _destination: u16, payload: &[u8]) -> Result<()> {
        let whole = self.reassembly.locked().take(Lowpan::decode(payload)?)?;
        if let Some(bytes) = whole {
            self.arrived.locked().push_back(Datagram::decode(&bytes)?);
        }
        Ok(())
    }

    fn receive(&self, _timeout: Duration) -> Result<Option<Heard>> {
        // A node on this radio only sends; nothing comes back down.
        Ok(None)
    }

    fn waiting(&self) -> Waiting {
        Waiting::Polled("a read of the loopback radio returns at once")
    }
}
