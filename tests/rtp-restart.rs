use std::time::Duration;

use str0m::media::MediaKind;
use str0m::rtp::{RtpWrite, Ssrc};
use str0m::{Event, RtcError};

mod common;
use common::{connect_l_r, init_crypto_default, init_log, progress};

/// Sends 100..110, then 100..105 again with the same SSRC, and returns the numbers received.
fn restart(accept: bool) -> Result<Vec<u64>, RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "aud".into();
    let ssrc: Ssrc = 42.into();
    l.direct_api().declare_media(mid, MediaKind::Audio);
    l.direct_api().declare_stream_tx(ssrc, None, mid, None);
    r.direct_api().declare_media(mid, MediaKind::Audio);
    r.direct_api().expect_stream_rx(ssrc, None, mid, None);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;
    let pt = l.params_opus().pt();

    for (n, seq) in (100_u64..110).chain(100..105).enumerate() {
        if n == 10 && accept {
            r.direct_api().stream_rx(&ssrc).unwrap().accept_restart();
        }
        let wallclock = l.start + l.duration();
        let mut direct = l.direct_api();
        let stream = direct.stream_tx(&ssrc).unwrap();
        stream.write_rtp(RtpWrite::new(
            pt,
            seq.into(),
            n as u32 * 960,
            wallclock,
            vec![n as u8],
        ));
        let until = l.duration() + Duration::from_millis(100);
        while l.duration() < until {
            progress(&mut l, &mut r)?;
        }
    }

    Ok(r.events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::RtpPacket(p) => Some(*p.seq_no),
            _ => None,
        })
        .collect())
}

#[test]
pub fn restarted_numbers_are_replays() -> Result<(), RtcError> {
    assert_eq!(restart(false)?, (100..110).collect::<Vec<_>>());
    Ok(())
}

#[test]
pub fn accepts_an_announced_restart() -> Result<(), RtcError> {
    assert_eq!(
        restart(true)?,
        (100..110).chain(100..105).collect::<Vec<_>>()
    );
    Ok(())
}
