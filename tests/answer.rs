//! One answer per request of io-free's network group: a coroutine over a
//! vocabulary embedding the group connects, writes, reads its echo and
//! closes, every request answered by `NetHost::answer`.

#![cfg(feature = "net")]

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    pin::pin,
    sync::mpsc,
    thread,
    time::Duration,
};

use io_free::{
    buffer::ReadBuffers,
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetProfile},
    pump::{Pump, PumpState},
    vocab,
};
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};

vocab! {
    App, AppYield, AppOutput {
        Net(group io_free::net_group),
    }
}

/// Echoes one line on the loopback, then waits for the client to close.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writer.write_all(line.as_bytes()).unwrap();

        let _ = reader.read_line(&mut line);
    });

    port
}

async fn echo(io: Io<App>, port: u16) -> Result<(Handle, Vec<u8>), NetError> {
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    let handle = io.connect(endpoint, NetProfile::default()).await?;
    io.write(handle, &[b"hello\n"]).await?;

    let line = io
        .read_until(handle, |mut view| {
            let data = view.data();
            let end = data.iter().position(|b| *b == b'\n')? + 1;
            let line = data[..end].to_vec();
            view.consume(end);
            Some(line)
        })
        .await?;

    io.close(handle).await?;
    Ok((handle, line))
}

#[test]
fn every_request_of_the_group_is_answered() {
    let port = serve();
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let mut buffers = ReadBuffers::new(64, 1024);

    let coroutine = pin!(echo(Io::new(), port));
    let mut pump = Pump::<App, _, _>::new(coroutine, &mut buffers);

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                answer,
            } => match ask {
                AppYield::Net(ask) => host.answer(ask, answer),
            },
            PumpState::Complete(output) => break output,
        }
    };

    let (handle, line) = output.unwrap();
    assert_eq!(line, b"hello\n");
    assert!(host.close(handle).is_err());
}

/// Reads one byte of `handle`, asking no timeout.
async fn read_one(io: Io<App>, port: u16) -> Result<u8, NetError> {
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    let handle = io.connect(endpoint, NetProfile::default()).await?;

    io.read_until(handle, |mut view| {
        let byte = *view.data().first()?;
        view.consume(1);
        Some(byte)
    })
    .await
}

#[test]
fn a_read_asking_none_is_answered_under_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done, wait) = mpsc::channel();

    thread::spawn(move || {
        let mut host = NetHost::new(Tls::default(), Proxy::None);
        host.set_read_timeout(Some(Duration::from_millis(100)));
        let mut buffers = ReadBuffers::new(64, 1024);

        let coroutine = pin!(read_one(Io::new(), port));
        let mut pump = Pump::<App, _, _>::new(coroutine, &mut buffers);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: AppYield::Net(ask),
                    answer,
                } => host.answer(ask, answer),
                PumpState::Complete(output) => break output,
            }
        };

        let _ = done.send(output);
    });

    let (_peer, _) = listener.accept().unwrap();
    let output = wait.recv_timeout(Duration::from_secs(5));

    let Ok(output) = output else {
        panic!("still reading 5 s past a read deadline of 100 ms");
    };

    assert!(matches!(output, Err(NetError::TimedOut)), "{output:?}");
}
