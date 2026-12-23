use std::time::{Duration, Instant};

use tokio_enet::{Event, Host, HostConfig, Packet, PacketMode};

/// Every packet arrives when unreliable ones, whole and in fragments, are sent after reliable ones.
#[tokio::test]
async fn unreliable_packets_arrive_after_reliable_ones() {
    use PacketMode::{ReliableSequenced, UnreliableFragment, UnreliableSequenced};
    let host = |peer_count| {
        let config = HostConfig {
            peer_count,
            channel_limit: 1,
            ..Default::default()
        };
        Host::bind("127.0.0.1:0".parse().unwrap(), config).unwrap()
    };
    let (mut server, mut client) = (host(4), host(1));
    let peer = client.connect(server.local_addr().unwrap(), 1, 0).unwrap();

    let step = Duration::from_millis(5);
    let mut connected = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while connected < 2 && Instant::now() < deadline {
        for host in [&mut client, &mut server] {
            if let Some(Event::Connect { .. }) = host.service(step).await.unwrap() {
                connected += 1;
            }
        }
    }
    assert_eq!(connected, 2);

    let packets = [
        (UnreliableSequenced, 10),
        (ReliableSequenced, 11),
        (UnreliableSequenced, 12),
        (UnreliableFragment, 4000),
        (ReliableSequenced, 13),
        (UnreliableFragment, 5000),
        (UnreliableSequenced, 14),
    ];
    let mut missing = Vec::new();
    for (index, (mode, size)) in packets.into_iter().enumerate() {
        let data = vec![index as u8; size];
        let to = client.peer_mut(peer).unwrap();
        to.send(0, Packet::new(&data, mode)).unwrap();
        client.flush().await.unwrap();
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut arrived = false;
        while !arrived && Instant::now() < deadline {
            if let Some(Event::Receive { packet, .. }) = server.service(step).await.unwrap() {
                assert_eq!(packet.data(), data);
                arrived = true;
            }
            client.service(step).await.unwrap();
        }
        if !arrived {
            missing.push((index, mode, size));
        }
    }
    assert!(missing.is_empty(), "lost: {missing:?}");
}
